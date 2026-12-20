package archive

import (
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/KAPIBARICHBLUEBRRIEV/FurWolf/internal/catalog"
)

// RU: saveText создаёт тестовый источник и удаляет его сразу после импорта.
// EN: saveText creates a test input and removes it immediately after import.
func saveText(t *testing.T, root, source, body, instant string) Capture {
	t.Helper()
	at, err := time.Parse(time.RFC3339Nano, instant)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(root, "input.txt")
	if err = os.WriteFile(path, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
	c, err := Save(root, source, path, at)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.Remove(path); err != nil {
		t.Fatal(err)
	}
	return c
}

// RU: TestHistory проверяет две редакции, копию, дедупликацию и границы времени.
// EN: TestHistory covers two revisions, a mirror, deduplication and time boundaries.
func TestHistory(t *testing.T) {
	root := t.TempDir()
	const a = "источник А & архив"
	first := saveText(t, root, a, "карта", "2026-01-01T23:00:00Z")
	mirror := saveText(t, root, "B", "карта", "2026-01-02T00:00:00Z")
	last := saveText(t, root, a, "схема", "2026-01-02T00:00:00.1Z")
	if first.Hash != mirror.Hash || first.ID == mirror.ID || first.Hash == last.Hash {
		t.Fatal("wrong identity")
	}
	db, err := catalog.OpenObjects(root, false)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var objects, captures int
	if err = db.QueryRow("SELECT (SELECT count(*) FROM objects),(SELECT count(*) FROM captures)").Scan(&objects, &captures); err != nil || objects != 2 || captures != 3 {
		t.Fatalf("objects=%d captures=%d err=%v", objects, captures, err)
	}
	for when, want := range map[string][]Capture{
		"": {last, first}, "2025-12-31": {}, "2026-01-01": {first},
		"2026-01-02T01:00:00+01:00": {first}, "2026-01-02T00:00:00.1Z": {last},
	} {
		got, err := History(root, a, when)
		if err != nil || got == nil || len(got) != len(want) {
			t.Fatalf("at %q: %+v %v", when, got, err)
		}
		for i, c := range got {
			if c != want[i] {
				t.Fatalf("at %q: %+v", when, c)
			}
		}
	}
	if _, err := History(root, a, "2026-02-30"); err == nil {
		t.Fatal("invalid date accepted")
	}
	file, err := Read(root, first.ID)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	data, err := io.ReadAll(file)
	if err != nil || string(data) != "карта" {
		t.Fatalf("read %q %v", data, err)
	}
}

// RU: TestTies проверяет совпадение времени, повтор снимка и подмену метаданных.
// EN: TestTies checks tied timestamps, idempotent imports and metadata tampering.
func TestTies(t *testing.T) {
	root := t.TempDir()
	const instant = "2026-03-10T12:00:00Z"
	a := saveText(t, root, "A", "one", instant)
	b := saveText(t, root, "A", "two", instant)
	same := saveText(t, root, "A", "one", "2026-03-10T13:00:00+01:00")
	got, err := History(root, "A", instant)
	if err != nil || len(got) != 2 || a != same || a.ID == b.ID || got[0].ID >= got[1].ID {
		t.Fatalf("ties: %+v %v", got, err)
	}
	db, err := catalog.OpenObjects(root, true)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err = db.Exec("UPDATE captures SET object_hash=? WHERE id=?", b.Hash, a.ID); err != nil {
		t.Fatal(err)
	}
	if _, err = Read(root, a.ID); err == nil {
		t.Fatal("tampered metadata accepted")
	}
}
