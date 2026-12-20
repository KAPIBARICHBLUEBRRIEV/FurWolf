package store

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/KAPIBARICHBLUEBRRIEV/FurWolf/internal/catalog"
)

// RU: TestRoundTrip проверяет изоляцию каталогов, размер, дубликаты и повреждение.
// EN: TestRoundTrip checks directory isolation, size, duplicates and corruption.
func TestRoundTrip(t *testing.T) {
	root := filepath.Join(t.TempDir(), "архив #1")
	other := filepath.Join(t.TempDir(), "other")
	data := []byte("Старинная карта\r\nВторая строка")
	id := fmt.Sprintf("%x", sha256.Sum256(data))
	for i := 0; i < 2; i++ {
		got, err := Put(root, bytes.NewReader(data))
		if err != nil || got != id {
			t.Fatalf("put: %q %v", got, err)
		}
	}
	db, err := catalog.OpenObjects(root, false)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var count, size int
	if err = db.QueryRow("SELECT count(*),sum(size) FROM objects").Scan(&count, &size); err != nil || count != 1 || size != len(data) {
		t.Fatalf("catalog: %d %d %v", count, size, err)
	}
	if _, err = Open(other, id); err == nil {
		t.Fatal("object leaked into other store")
	}
	if _, err = os.Stat(other); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("read created a store")
	}
	file, err := Open(root, id)
	if err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(file)
	file.Close()
	if err != nil || !bytes.Equal(got, data) {
		t.Fatalf("read: %q %v", got, err)
	}
	data[0] ^= 1
	if err = os.WriteFile(filepath.Join(root, "objects", id[:2], id), data, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = Open(root, id); err == nil {
		t.Fatal("accepted damaged file")
	}
}

// RU: TestInterruptedImport обрывает чтение после первых байтов и проверяет очистку.
// EN: TestInterruptedImport injects a read failure after a prefix and checks cleanup.
func TestInterruptedImport(t *testing.T) {
	root := t.TempDir()
	src := io.MultiReader(strings.NewReader("partial"), iotest.ErrReader(io.ErrUnexpectedEOF))
	if _, err := Put(root, src); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(filepath.Join(root, "staging"))
	if err != nil || len(entries) != 0 {
		t.Fatalf("staging: %v %v", entries, err)
	}
	if _, err = os.Stat(filepath.Join(root, "objects")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("published incomplete object")
	}
}
