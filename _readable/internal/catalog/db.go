package catalog

import (
	"database/sql"
	_ "embed"
	"net/url"
	"path/filepath"
	"strings"
)

//go:embed 001_objects.sql
var objectsSQL string

//go:embed 002_captures.sql
var capturesSQL string

//go:embed 003_fts.sql
var searchSQL string

//go:embed 004_leases.sql
var leasesSQL string

//go:embed 005_deficits.sql
var deficitsSQL string

// RU: OpenObjects создаёт реестр при импорте. Чтение не создаёт новую базу.
// EN: OpenObjects initializes the registry on import. Reads never create a database.
func OpenObjects(root string, writable bool) (*sql.DB, error) {
	path, err := filepath.Abs(filepath.Join(root, "catalog.sqlite"))
	if err != nil {
		return nil, err
	}
	path = filepath.ToSlash(path)
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	location := url.URL{Scheme: "file", Path: path, RawQuery: "mode=ro"}
	if writable {
		location.RawQuery = "mode=rwc&_txlock=immediate&_pragma=foreign_keys(1)"
	}
	db, err := sql.Open("sqlite", location.String())
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	if writable {
		if _, err = db.Exec(objectsSQL + "\n" + capturesSQL + "\n" + searchSQL + "\n" + leasesSQL + "\n" + deficitsSQL); err != nil {
			db.Close()
			return nil, err
		}
	}
	return db, nil
}

// RU: Register фиксирует размер опубликованного объекта один раз.
// EN: Register records the published object's size once.
func Register(db *sql.Tx, id string, size int64) error {
	_, err := db.Exec("INSERT INTO objects(sha256,size) VALUES(?,?) ON CONFLICT(sha256) DO UPDATE SET size=excluded.size", id, size)
	return err
}

// RU: Size возвращает длину в байтах только для зарегистрированного объекта.
// EN: Size looks up the byte length of a registered object.
func Size(db *sql.DB, id string) (int64, error) {
	var size int64
	err := db.QueryRow("SELECT size FROM objects WHERE sha256=?", id).Scan(&size)
	return size, err
}
