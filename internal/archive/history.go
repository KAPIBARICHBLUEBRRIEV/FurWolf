package archive

import (
	"errors"
	"os"
	"time"

	"github.com/KAPIBARICHBLUEBRRIEV/FurWolf/internal/catalog"
	"github.com/KAPIBARICHBLUEBRRIEV/FurWolf/internal/store"
)

const fields = "SELECT id,source,captured_at,object_hash,size,collection,observer_key,rights,schema_version FROM captures "

// RU: Decode сверяет ID описания до показа или извлечения содержимого.
// EN: Decode verifies the metadata ID before display or retrieval.
func Decode(row interface{ Scan(...any) error }) (Capture, error) {
	var c Capture
	err := row.Scan(&c.ID, &c.Source, &c.Time, &c.Hash, &c.Size, &c.Collection, &c.Observer, &c.Rights, &c.Version)
	if err != nil {
		return Capture{}, err
	}
	id, err := c.identifier()
	if err != nil {
		return Capture{}, err
	}
	if id != c.ID {
		return Capture{}, errors.New("capture metadata mismatch")
	}
	return c, nil
}

// RU: Cutoff трактует календарную дату как конец суток UTC, а RFC3339 как точный момент.
// EN: Cutoff interprets a date as the end of a UTC day and RFC3339 as an exact instant.
func Cutoff(value string) (string, error) {
	t, err := time.Parse(time.DateOnly, value)
	if err == nil {
		t = t.Add(24*time.Hour - time.Nanosecond)
	} else {
		t, err = time.Parse(time.RFC3339Nano, value)
		if err != nil {
			return "", errors.New("expected YYYY-MM-DD or RFC3339")
		}
	}
	if t.UTC().Year() < 0 || t.UTC().Year() > 9999 {
		return "", errors.New("UTC year out of range")
	}
	return t.UTC().Format(timestamp), nil
}

// RU: History возвращает всю историю либо все снимки в последний подходящий момент.
// EN: History lists all observations or all ties at the latest eligible instant.
func History(root, source, when string) ([]Capture, error) {
	query := fields + "WHERE source=?"
	args := []any{source}
	if when != "" {
		limit, err := Cutoff(when)
		if err != nil {
			return nil, err
		}
		query += " AND captured_at=(SELECT max(captured_at) FROM captures WHERE source=? AND captured_at<=?)"
		args = append(args, source, limit)
	}
	db, err := catalog.OpenObjects(root, false)
	if err != nil {
		return nil, err
	}
	defer db.Close()
	rows, err := db.Query(query+" ORDER BY captured_at DESC,id", args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := []Capture{}
	for rows.Next() {
		c, err := Decode(rows)
		if err != nil {
			return nil, err
		}
		result = append(result, c)
	}
	return result, rows.Err()
}

// RU: Read разрешает точный ID снимка в проверенный объект. Дескриптор закрывает вызывающий код.
// EN: Read resolves an exact capture ID to a verified object. The caller closes the handle.
func Read(root, id string) (*os.File, error) {
	c, err := Lookup(root, id)
	if err != nil {
		return nil, err
	}
	return store.Open(root, c.Hash)
}

// RU: Lookup возвращает проверенное описание без чтения файла.
// EN: Lookup returns verified metadata without opening the stored bytes.
func Lookup(root, id string) (Capture, error) {
	db, err := catalog.OpenObjects(root, false)
	if err != nil {
		return Capture{}, err
	}
	defer db.Close()
	return Decode(db.QueryRow(fields+"WHERE id=?", id))
}
