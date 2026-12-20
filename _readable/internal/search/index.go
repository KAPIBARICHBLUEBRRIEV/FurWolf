package search

import (
	"bytes"
	"database/sql"
	"errors"
	"io"
	"io/fs"
	"unicode/utf8"

	"github.com/KAPIBARICHBLUEBRRIEV/FurWolf/internal/catalog"
	"github.com/KAPIBARICHBLUEBRRIEV/FurWolf/internal/store"
)

const maxBytes = 16 << 20
const visible = "collection='local' AND rights='private' AND observer_key=''"

type Report struct {
	Indexed int `json:"indexed"`
	Skipped int `json:"skipped"`
	Missing int `json:"missing"`
}

// RU: Update добавляет новые тексты или атомарно перестраивает индекс из хранилища.
// EN: Update adds new texts or atomically rebuilds the index from stored objects.
func Update(root string, rebuild bool) (Report, error) {
	if err := store.RecoverPending(root); err != nil {
		return Report{}, err
	}
	db, err := catalog.OpenObjects(root, true)
	if err != nil {
		return Report{}, err
	}
	defer db.Close()
	tx, err := db.Begin()
	if err != nil {
		return Report{}, err
	}
	defer tx.Rollback()
	if rebuild {
		if _, err = tx.Exec("DELETE FROM capture_text"); err != nil {
			return Report{}, err
		}
	}
	hashes, err := pendingHashes(tx)
	if err != nil {
		return Report{}, err
	}
	var report Report
	for _, hash := range hashes {
		text, err := extract(tx, root, hash)
		switch {
		case errors.Is(err, fs.ErrNotExist), errors.Is(err, sql.ErrNoRows), errors.Is(err, store.ErrIntegrity):
			report.Missing++
		case err != nil:
			return Report{}, err
		case text == "":
			report.Skipped++
		default:
			report.Indexed++
		}
		if err != nil {
			continue
		}
		if _, err = tx.Exec("INSERT INTO capture_text(object_hash,body) VALUES(?,?)", hash, text); err != nil {
			return Report{}, err
		}
	}
	return report, tx.Commit()
}

// RU: pendingHashes выбирает один ключ на содержимое и закрывает курсор до записи.
// EN: pendingHashes selects one key per object and closes the cursor before writes.
func pendingHashes(tx *sql.Tx) ([]string, error) {
	rows, err := tx.Query("SELECT DISTINCT object_hash FROM captures WHERE " + visible +
		" AND object_hash NOT IN (SELECT object_hash FROM capture_text)")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var hashes []string
	for rows.Next() {
		var hash string
		if err = rows.Scan(&hash); err != nil {
			return nil, err
		}
		hashes = append(hashes, hash)
	}
	return hashes, rows.Err()
}

// RU: extract проверяет байты и возвращает пустую строку для неподдерживаемых файлов.
// EN: extract verifies bytes and returns an empty string for unsupported files.
func extract(tx *sql.Tx, root, hash string) (string, error) {
	var size int64
	if err := tx.QueryRow("SELECT size FROM objects WHERE sha256=?", hash).Scan(&size); err != nil {
		return "", err
	}
	if size > maxBytes {
		return "", nil
	}
	file, err := store.OpenVerified(root, hash, size)
	if err != nil {
		return "", err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, maxBytes+1))
	if err != nil {
		return "", err
	}
	if len(data) > maxBytes || !utf8.Valid(data) || bytes.IndexByte(data, 0) >= 0 {
		return "", nil
	}
	return string(data), nil
}
