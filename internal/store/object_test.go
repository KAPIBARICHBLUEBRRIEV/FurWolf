package store

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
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

// RU: TestCrashRecovery прерывает дочерний процесс между публикацией и фиксацией.
// EN: TestCrashRecovery exits a child between file publication and database commit.
func TestCrashRecovery(t *testing.T) {
	const payload = "interrupted"
	id := fmt.Sprintf("%x", sha256.Sum256([]byte(payload)))
	if root := os.Getenv("FURWOLF_TEST_CRASH_DIR"); root != "" {
		db, err := catalog.OpenObjects(root, true)
		if err != nil {
			t.Fatal(err)
		}
		tx, err := db.Begin()
		if err != nil {
			t.Fatal(err)
		}
		staged := filepath.Join(root, "staging", "import-123")
		dest := filepath.Join(root, "objects", id[:2], id)
		for _, file := range []string{staged, dest} {
			if err = os.MkdirAll(filepath.Dir(file), 0700); err != nil {
				t.Fatal(err)
			}
		}
		if err = os.WriteFile(staged, []byte(payload), 0600); err != nil {
			t.Fatal(err)
		}
		if err = os.Link(staged, dest); err != nil {
			t.Fatal(err)
		}
		if err = catalog.Register(tx, id, int64(len(payload))); err != nil {
			t.Fatal(err)
		}
		os.Exit(42)
	}
	root := t.TempDir()
	child := exec.Command(os.Args[0], "-test.run=^TestCrashRecovery$")
	child.Env = append(os.Environ(), "FURWOLF_TEST_CRASH_DIR="+root)
	output, err := child.CombinedOutput()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 42 {
		t.Fatalf("child: %v %s", err, output)
	}
	f, err := Open(root, id)
	if err != nil {
		t.Fatal(err)
	}
	f.Close()
	if _, err = os.Stat(filepath.Join(root, "staging", "import-123")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("staging not cleaned")
	}
	r, err := Reconcile(root)
	if err != nil || r != (Report{Healthy: 1}) {
		t.Fatalf("second scan: %+v %v", r, err)
	}
}

// RU: TestDiskFull имитирует ENOSPC после частичной записи без заполнения диска.
// EN: TestDiskFull simulates ENOSPC after a partial write without filling a disk.
func TestDiskFull(t *testing.T) {
	root := t.TempDir()
	// RU: Сначала записываем один байт, затем возвращаем ошибку устройства.
	// EN: Write one byte before returning the device error.
	fail := func(dst io.Writer, src io.Reader) (int64, error) {
		n, err := io.CopyN(dst, src, 1)
		if err != nil {
			return n, err
		}
		return n, syscall.ENOSPC
	}
	_, err := put(root, strings.NewReader("abc"), fail)
	if !errors.Is(err, syscall.ENOSPC) {
		t.Fatalf("write error: %v", err)
	}
	if r, err := Reconcile(root); err != nil || r != (Report{}) {
		t.Fatalf("partial import: %+v %v", r, err)
	}
	if _, err = Put(root, strings.NewReader("abc")); err != nil {
		t.Fatal(err)
	}
}

// RU: TestRepair проверяет карантин, пропажу файла и восстановление базы.
// EN: TestRepair covers quarantine, missing bytes and registry reconstruction.
func TestRepair(t *testing.T) {
	root := t.TempDir()
	id, err := Put(root, strings.NewReader("good"))
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(root, "objects", id[:2], id)
	if err = os.WriteFile(path, []byte("oops"), 0600); err != nil {
		t.Fatal(err)
	}
	if r, err := Reconcile(root); err != nil || r.Damaged != 1 {
		t.Fatalf("damage: %+v %v", r, err)
	}
	if _, err = Put(root, strings.NewReader("good")); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(filepath.Join(root, "quarantine"))
	if err != nil || len(entries) != 1 {
		t.Fatalf("quarantine: %v %v", entries, err)
	}
	data, err := os.ReadFile(filepath.Join(root, "quarantine", entries[0].Name()))
	if err != nil || string(data) != "oops" {
		t.Fatal("original corruption not preserved")
	}
	if err = os.Remove(filepath.Join(root, "catalog.sqlite")); err != nil {
		t.Fatal(err)
	}
	file, err := Open(root, id)
	if err != nil {
		t.Fatal(err)
	}
	file.Close()
	if err = os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if r, err := Reconcile(root); err != nil || r.Missing != 1 {
		t.Fatalf("missing: %+v %v", r, err)
	}
}

// RU: TestWriterLock проверяет, что сверка не удалит файл действующего импорта.
// EN: TestWriterLock checks that a scan cannot remove an active import.
func TestWriterLock(t *testing.T) {
	root := t.TempDir()
	db, err := catalog.OpenObjects(root, true)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	tx, err := db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	dir := filepath.Join(root, "staging")
	if err = os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "import-1234")
	if err = os.WriteFile(path, []byte("active"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = Reconcile(root); err == nil {
		t.Fatal("scan acquired active writer lock")
	}
	if _, err = os.Stat(path); err != nil {
		t.Fatal(err)
	}
}
