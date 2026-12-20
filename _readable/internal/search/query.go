package search

import (
	"encoding/hex"
	"errors"
	"strings"
	"unicode"

	"github.com/KAPIBARICHBLUEBRRIEV/FurWolf/internal/archive"
	"github.com/KAPIBARICHBLUEBRRIEV/FurWolf/internal/catalog"
	"github.com/KAPIBARICHBLUEBRRIEV/FurWolf/internal/store"
)

type Filter struct{ Text, Source, Hash, From, To string }
type Result struct {
	archive.Capture
	Available bool `json:"available"`
}

// RU: phrase экранирует операторы FTS5. Звёздочка в конце расширяет последнее слово.
// EN: phrase quotes FTS5 operators. Only a trailing star expands the final token.
func phrase(input string) (string, error) {
	text := strings.TrimSpace(input)
	prefix := strings.HasSuffix(text, "*")
	text = strings.TrimSuffix(text, "*")
	if strings.ContainsAny(text, "*\x00") || !strings.ContainsFunc(text, unicode.IsLetter) && !strings.ContainsFunc(text, unicode.IsNumber) {
		return "", errors.New("expected words with an optional trailing *")
	}
	query := "\"" + strings.ReplaceAll(text, "\"", "\"\"") + "\""
	if prefix {
		query += "*"
	}
	return query, nil
}

// RU: statement связывает все параметры отдельно от SQL и вычисляет включительные границы UTC.
// EN: statement binds user input separately from SQL and computes inclusive UTC boundaries.
func statement(f Filter) (string, []any, error) {
	query := "SELECT id,source,captured_at,object_hash,size,collection,observer_key,rights,schema_version FROM captures WHERE " + visible
	var args []any
	if f.Text != "" {
		match, err := phrase(f.Text)
		if err != nil {
			return "", nil, err
		}
		query += " AND object_hash IN (SELECT object_hash FROM capture_text WHERE capture_text MATCH ?)"
		args = append(args, match)
	}
	if f.Source != "" {
		query += " AND source=?"
		args = append(args, f.Source)
	}
	if f.Hash != "" {
		if _, err := hex.DecodeString(f.Hash); err != nil || len(f.Hash) != 64 {
			return "", nil, errors.New("invalid object SHA-256")
		}
		query += " AND object_hash=?"
		args = append(args, strings.ToLower(f.Hash))
	}
	if len(f.From) == 10 {
		f.From += "T00:00:00Z"
	}
	var start string
	if f.From != "" {
		lower, err := archive.Cutoff(f.From)
		if err != nil {
			return "", nil, err
		}
		start = lower
		query += " AND captured_at>=?"
		args = append(args, start)
	}
	if f.To != "" {
		upper, err := archive.Cutoff(f.To)
		if err != nil {
			return "", nil, err
		}
		if start > upper {
			return "", nil, errors.New("from must not exceed to")
		}
		query += " AND captured_at<=?"
		args = append(args, upper)
	}
	if len(args) == 0 {
		return "", nil, errors.New("provide search text or a filter")
	}
	return query + " ORDER BY captured_at DESC,id", args, nil
}

// RU: Find раскрывает совпадения в снимки и проверяет доступность каждой копии один раз.
// EN: Find expands matching texts to captures and verifies each local object once.
func Find(root string, f Filter) ([]Result, error) {
	query, args, err := statement(f)
	if err != nil {
		return nil, err
	}
	if f.Text != "" {
		if _, err = Update(root, false); err != nil {
			return nil, err
		}
	}
	db, err := catalog.OpenObjects(root, false)
	if err != nil {
		return nil, err
	}
	defer db.Close()
	rows, err := db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	results := []Result{}
	for rows.Next() {
		record, err := archive.Decode(rows)
		if err != nil {
			return nil, err
		}
		results = append(results, Result{Capture: record})
	}
	if err = rows.Err(); err != nil {
		return nil, err
	}
	availability := make(map[string]bool)
	for i, r := range results {
		ok, known := availability[r.Hash]
		if !known {
			file, err := store.Open(root, r.Hash)
			ok = err == nil
			if ok {
				file.Close()
			}
			availability[r.Hash] = ok
		}
		results[i].Available = ok
	}
	return results, nil
}
