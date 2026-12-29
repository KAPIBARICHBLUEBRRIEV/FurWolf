package federation

import (
	"database/sql"
	"encoding/json"
	"github.com/KAPIBARICHBLUEBRRIEV/FurWolf/internal/trust"
)

// RU: insertPage обновляет полнотекстовый и адресный индексы в одной транзакции.
// EN: insertPage updates the text and URL indexes in one transaction.
func insertPage(tx *sql.Tx, publisher string, c Change, raw []byte) error {
	res, err := tx.Exec("INSERT INTO feed_text(publisher,capture,page,excerpt) VALUES(?,?,?,?)", publisher, c.Capture, string(raw), c.Excerpt)
	if err != nil {
		return err
	}
	row, err := res.LastInsertId()
	if err != nil {
		return err
	}
	return insertURL(tx, publisher, c, row)
}

// RU: insertURL сохраняет исходную метку без нормализации регистра, параметров и пути.
// EN: insertURL preserves the original label including case, query and path.
func insertURL(tx *sql.Tx, publisher string, c Change, row int64) error {
	var b trust.Bundle
	if err := json.Unmarshal(c.Bundle, &b); err != nil {
		return err
	}
	_, err := tx.Exec("INSERT INTO feed_urls VALUES(?,?,?,?)", publisher, c.Capture, b.Capture.Source, row)
	return err
}

// RU: backfill однократно переносит страницы 07.1 без повторного обращения к сети.
// EN: backfill migrates 07.1 pages once without fetching the feed again.
func backfill(db *sql.DB) error {
	var done bool
	if err := db.QueryRow("SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE name='by_url')").Scan(&done); err != nil || done {
		return err
	}
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	rows, err := tx.Query("SELECT rowid,publisher,page FROM feed_text WHERE rowid NOT IN (SELECT page_id FROM feed_urls)")
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var row int64
		var publisher string
		var raw []byte
		if err = rows.Scan(&row, &publisher, &raw); err != nil {
			return err
		}
		var p Page
		if err = json.Unmarshal(raw, &p); err != nil {
			return err
		}
		if err = insertURL(tx, publisher, p.Change, row); err != nil {
			return err
		}
	}
	if err = rows.Err(); err != nil {
		return err
	}
	if _, err = tx.Exec("CREATE INDEX IF NOT EXISTS by_url ON feed_urls(publisher,source)"); err != nil {
		return err
	}
	return tx.Commit()
}
