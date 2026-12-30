package web

import (
	"bytes"
	"io"
	"net/http"
	"os"
	"time"

	"github.com/KAPIBARICHBLUEBRRIEV/FurWolf/internal/archive"
	"github.com/KAPIBARICHBLUEBRRIEV/FurWolf/internal/catalog"
	"github.com/KAPIBARICHBLUEBRRIEV/FurWolf/internal/store"
)

type Result struct {
	archive.Capture
	WACZ      string `json:"waczSHA256"`
	Unchanged bool   `json:"notModified"`
}

// RU: Нормализуем дату и исключаем непрозрачные идентификаторы слежения.
// EN: Normalize validator dates and avoid opaque tracking identifiers.
func date(value string) string {
	t, err := http.ParseTime(value)
	if err != nil || t.After(time.Now()) {
		return ""
	}
	return t.UTC().Format(http.TimeFormat)
}

// RU: Повторно используем только проверенную одиночную страницу. Стили и картинки меняются независимо.
// EN: Reuse only verified single pages. Styles and images may change independently.
func previous(root, source string) (Result, string) {
	db, err := catalog.OpenObjects(root, false)
	if err != nil {
		return Result{}, ""
	}
	defer db.Close()
	var id, hash, modified string
	err = db.QueryRow(`SELECT id,wacz,modified FROM web_exports JOIN captures USING(id)
 WHERE source=? ORDER BY captured_at DESC,id DESC LIMIT 1`, source).Scan(&id, &hash, &modified)
	if err != nil || date(modified) == "" {
		return Result{}, ""
	}
	c, err := archive.Lookup(root, id)
	if err != nil || c.Source != source {
		return Result{}, ""
	}
	page, err := archive.Read(root, id)
	if err != nil {
		return Result{}, ""
	}
	page.Close()
	f, err := store.Open(root, hash)
	if err != nil {
		return Result{}, ""
	}
	f.Close()
	return Result{c, hash, false}, date(modified)
}

// RU: Сохраняем пакет как отдельный объект. В историю и текстовый индекс входит только страница.
// EN: Store the bundle separately. Only the page enters history and full-text search.
func persist(root string, records []exchange, modified string) (Result, error) {
	data, err := bundle(records)
	if err != nil {
		return Result{}, err
	}
	hash, err := store.Put(root, bytes.NewReader(data))
	if err != nil {
		return Result{}, err
	}
	page := records[0]
	c, err := archive.SaveReader(root, page.address, bytes.NewReader(page.body), page.at)
	if err != nil {
		return Result{}, err
	}
	if len(records) > 1 {
		modified = ""
	}
	db, err := catalog.OpenObjects(root, true)
	if err != nil {
		return Result{}, err
	}
	defer db.Close()
	_, err = db.Exec("CREATE TABLE IF NOT EXISTS web_exports(id TEXT PRIMARY KEY,wacz TEXT NOT NULL,modified TEXT NOT NULL)")
	if err == nil {
		_, err = db.Exec("INSERT INTO web_exports VALUES(?,?,?)", c.ID, hash, modified)
	}
	if err != nil {
		return Result{}, err
	}
	return Result{c, hash, false}, nil
}

// RU: Проверяем SHA-256 перед экспортом. Не затираем файлы пользователя и удаляем неполный вывод.
// EN: Verify SHA-256 before exporting. Never overwrite existing files and remove partial output.
func Export(root, id, path string) error {
	db, err := catalog.OpenObjects(root, false)
	if err != nil {
		return err
	}
	defer db.Close()
	var hash string
	if err = db.QueryRow("SELECT wacz FROM web_exports WHERE id=?", id).Scan(&hash); err != nil {
		return err
	}
	f, err := store.Open(root, hash)
	if err != nil {
		return err
	}
	defer f.Close()
	out, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	_, err = io.Copy(out, f)
	if closeErr := out.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		os.Remove(path)
	}
	return err
}
