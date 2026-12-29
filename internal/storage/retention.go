package storage

import (
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/KAPIBARICHBLUEBRRIEV/FurWolf/internal/catalog"
	"github.com/KAPIBARICHBLUEBRRIEV/FurWolf/internal/store"
)

var ErrProtected = errors.New("object is protected or lacks a verified backup")

// RU: Keep проверяет копию под блокировкой записи. Нулевой срок закрепляет её бессрочно.
// EN: Keep checks the copy under a write lock. Zero expiry pins it indefinitely.
func Keep(root, hash, collection string, now, until time.Time) error {
	var expiry any
	if strings.TrimSpace(collection) == "" || now.IsZero() {
		return errors.New("invalid lease")
	}
	if !until.IsZero() {
		if until.Unix() <= now.Unix() {
			return errors.New("expired lease")
		}
		expiry = until.Unix()
	}
	db, err := catalog.OpenObjects(root, true)
	if err != nil {
		return err
	}
	defer db.Close()
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := verify(tx, root, hash); err != nil {
		return err
	}
	_, err = tx.Exec(`INSERT INTO leases(object_hash,collection,until_s,verified_s) VALUES(?,?,?,?)
 ON CONFLICT(object_hash,collection) DO UPDATE SET
 until_s=max(leases.until_s,excluded.until_s), verified_s=excluded.verified_s`, hash, collection, expiry, now.Unix())
	if err != nil {
		return err
	}
	return tx.Commit()
}

// RU: verify сверяет байты с записью той же транзакции, не открывая второе соединение.
// EN: verify checks bytes against the same transaction without another connection.
func verify(tx *sql.Tx, root, hash string) error {
	var size int64
	if err := tx.QueryRow("SELECT size FROM objects WHERE sha256=?", hash).Scan(&size); err != nil {
		return err
	}
	f, err := store.OpenVerified(root, hash, size)
	if err != nil {
		return err
	}
	return f.Close()
}

// RU: Active сверяет действующее обязательство с диском и обновляет время успешной проверки.
// EN: Active checks a current lease against disk and records successful verification.
func Active(root, hash, collection string, now time.Time) (bool, error) {
	db, err := catalog.OpenObjects(root, true)
	if err != nil {
		return false, err
	}
	defer db.Close()
	tx, err := db.Begin()
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	res, err := tx.Exec(`UPDATE leases SET verified_s=? WHERE object_hash=? AND collection=? AND (until_s IS NULL OR until_s>?)`, now.Unix(), hash, collection, now.Unix())
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil || n == 0 {
		return false, err
	}
	if err := verify(tx, root, hash); err != nil {
		if errors.Is(err, os.ErrNotExist) || errors.Is(err, store.ErrIntegrity) {
			return false, nil
		}
		return false, err
	}
	if err := tx.Commit(); err != nil {
		return false, err
	}
	return true, nil
}

// RU: ReleaseExpired удаляет только явно временный объект без снимков при наличии проверенной закреплённой копии.
// EN: ReleaseExpired removes only explicitly temporary, unreferenced bytes with a verified pinned backup.
func ReleaseExpired(root, backup, hash string, now time.Time) error {
	other, err := catalog.OpenObjects(backup, true)
	if err != nil {
		return err
	}
	defer other.Close()
	guard, err := other.Begin()
	if err != nil {
		return err
	}
	defer guard.Rollback()
	var pinned bool
	if err := guard.QueryRow("SELECT EXISTS(SELECT 1 FROM leases WHERE object_hash=? AND until_s IS NULL)", hash).Scan(&pinned); err != nil {
		return err
	}
	if !pinned {
		return ErrProtected
	}
	if err := verify(guard, backup, hash); err != nil {
		return err
	}
	db, err := catalog.OpenObjects(root, true)
	if err != nil {
		return err
	}
	defer db.Close()
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var removable bool
	err = tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM leases WHERE object_hash=?1)
 AND NOT EXISTS(SELECT 1 FROM leases WHERE object_hash=?1 AND (until_s IS NULL OR until_s>?2))
 AND NOT EXISTS(SELECT 1 FROM captures WHERE object_hash=?1)`, hash, now.Unix()).Scan(&removable)
	if err != nil {
		return err
	}
	if !removable {
		return ErrProtected
	}
	if err := verify(tx, root, hash); err != nil {
		return err
	}
	rel := filepath.Join("objects", hash[:2], hash)
	path := filepath.Join(root, rel)
	local, err := os.Lstat(path)
	if err != nil {
		return err
	}
	remote, err := os.Lstat(filepath.Join(backup, rel))
	if err != nil {
		return err
	}
	if !local.Mode().IsRegular() || !remote.Mode().IsRegular() || os.SameFile(local, remote) {
		return ErrProtected
	}
	if _, err := tx.Exec("DELETE FROM objects WHERE sha256=?", hash); err != nil {
		return err
	}
	if err := os.Remove(path); err != nil {
		return err
	}
	return tx.Commit()
}
