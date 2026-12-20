package catalog

import (
	"database/sql"
	"fmt"

	_ "modernc.org/sqlite"
)

// RU: ProbeFTS5 создаёт одноразовый индекс в памяти и сверяет найденную строку.
// EN: ProbeFTS5 builds a disposable in-memory index and verifies the matching row.
func ProbeFTS5() (string, error) {
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		return "", err
	}
	defer db.Close()
	// RU: Каждое соединение с :memory: видит собственную базу.
	// EN: Each :memory: connection sees its own database.
	db.SetMaxOpenConns(1)
	if _, err = db.Exec("CREATE VIRTUAL TABLE docs USING fts5(body, tokenize='unicode61')"); err != nil {
		return "", fmt.Errorf("create FTS5 index: %w", err)
	}
	if _, err = db.Exec("INSERT INTO docs(rowid,body) VALUES(1,?),(2,?)", "Старинная карта города", "Новая схема района"); err != nil {
		return "", fmt.Errorf("insert documents: %w", err)
	}
	var version string
	var count, id int
	err = db.QueryRow("SELECT sqlite_version(), count(*), coalesce(min(rowid),0) FROM docs WHERE docs MATCH ?", "КАРТА").Scan(&version, &count, &id)
	if err != nil {
		return "", fmt.Errorf("query FTS5: %w", err)
	}
	if count != 1 || id != 1 {
		return "", fmt.Errorf("unexpected FTS5 result: count=%d id=%d", count, id)
	}
	return version, nil
}
