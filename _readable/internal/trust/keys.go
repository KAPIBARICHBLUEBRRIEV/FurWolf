package trust

import (
	"database/sql"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"strings"
)

type Status string

const (
	Invalid     Status = "invalid"
	Unknown     Status = "unknown"
	Trusted     Status = "trusted"
	Revoked     Status = "revoked"
	Unavailable Status = "registry-error"
)

const registrySQL = `CREATE TABLE IF NOT EXISTS grants(
 signer TEXT NOT NULL, kind TEXT NOT NULL, scope TEXT NOT NULL,
 revoked INTEGER NOT NULL CHECK(revoked IN (0,1)),
 PRIMARY KEY(signer,kind,scope)
) STRICT`

// RU: validGrant ограничивает доверие одним ключом, типом и коллекцией.
// EN: validGrant binds a grant to exactly one key, statement kind and collection.
func validGrant(signer, kind, scope string) bool {
	return hexID.MatchString(signer) && (kind == Observation || kind == "publication") && collection.MatchString(scope)
}

// RU: registry открывает отдельную базу профиля. Проверка не создаёт её.
// EN: registry opens a profile-specific database. Verification never creates it.
func registry(root string, write bool) (*sql.DB, error) {
	dir, err := filepath.Abs(filepath.Join(root, "trust"))
	if err != nil {
		return nil, err
	}
	path := filepath.Join(dir, "keys.sqlite")
	mode := "ro"
	if write {
		if err = os.MkdirAll(dir, 0700); err != nil {
			return nil, err
		}
		mode = "rwc"
	} else {
		if _, err = os.Stat(path); errors.Is(err, os.ErrNotExist) {
			return nil, nil
		} else if err != nil {
			return nil, err
		}
	}
	path = filepath.ToSlash(path)
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	location := url.URL{Scheme: "file", Path: path, RawQuery: "mode=" + mode}
	db, err := sql.Open("sqlite", location.String())
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	if write {
		if _, err = db.Exec(registrySQL); err != nil {
			db.Close()
			return nil, err
		}
	}
	return db, nil
}

// RU: SetGrant атомарно добавляет разрешение или постоянный отзыв в заданной области.
// EN: SetGrant atomically grants or permanently revokes access within the given scope.
func SetGrant(root, signer, kind, scope string, revoke bool) error {
	if !validGrant(signer, kind, scope) {
		return errors.New("invalid key, role or scope")
	}
	db, err := registry(root, true)
	if err != nil {
		return err
	}
	defer db.Close()
	result, err := db.Exec(`INSERT INTO grants(signer,kind,scope,revoked) VALUES(?,?,?,?)
 ON CONFLICT(signer,kind,scope) DO UPDATE SET revoked=excluded.revoked
 WHERE grants.revoked=0 OR excluded.revoked=1`, signer, kind, scope, revoke)
	if err != nil {
		return err
	}
	n, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return errors.New("grant previously revoked")
	}
	return nil
}

// RU: status перечитывает актуальную запись, не кэшируя доверие между запросами.
// EN: status rereads the current grant without caching trust between requests.
func status(root string, e Evidence) (Status, error) {
	db, err := registry(root, false)
	if err != nil {
		return Unavailable, err
	}
	if db == nil {
		return Unknown, nil
	}
	defer db.Close()
	var revoked int
	err = db.QueryRow("SELECT revoked FROM grants WHERE signer=? AND kind=? AND scope=?", e.Signer, e.Kind, e.Scope).Scan(&revoked)
	if errors.Is(err, sql.ErrNoRows) {
		return Unknown, nil
	}
	if err != nil {
		return Unavailable, err
	}
	switch revoked {
	case 0:
		return Trusted, nil
	case 1:
		return Revoked, nil
	default:
		return Unavailable, errors.New("invalid registry state")
	}
}

// RU: Granted читает актуальное разрешение для проверенной подписи без изменения реестра.
// EN: Granted reads the current grant for verified evidence without changing the registry.
func Granted(root, signer, kind, scope string) (bool, error) {
	if !validGrant(signer, kind, scope) {
		return false, errors.New("invalid grant")
	}
	state, err := status(root, Evidence{Signer: signer, Kind: kind, Scope: scope})
	return state == Trusted, err
}
