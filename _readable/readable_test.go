package furwolf_test

import (
	"bytes"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const mirror = "_readable"

// RU: isSource выбирает файлы проекта, для которых нужна копия с пояснениями.
// EN: isSource selects project files that need a documented copy.
func isSource(path string) bool {
	switch strings.ToLower(filepath.Ext(path)) {
	case ".go", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".py",
		".sh", ".ps1", ".cmd", ".bat", ".sql", ".html", ".css", ".wasmtext", ".wat", ".yml", ".yaml":
		return true
	}
	return filepath.Base(path) == "workload.json" || filepath.Base(path) == "host.json.in" || filepath.Base(path) == "manifest.json" || filepath.Base(path) == "signatures.json" || filepath.Base(path) == "search.json" || strings.HasSuffix(path, ".schema.json") || filepath.Base(path) == "go.mod" || filepath.Base(path) == "go.sum" || filepath.Base(path) == "defaults.toml"
}

// RU: TestReadableCopies сверяет каждую пару в обоих направлениях.
// Обход папки копий также выявляет файлы, чей оригинал уже удалён.
// EN: TestReadableCopies checks pairs in both directions. Walking the
// mirror also detects copies left behind after their source was deleted.
func TestReadableCopies(t *testing.T) {
	// RU: Для каждого файла определяем путь к паре относительно корня проекта.
	// EN: Resolve each file's counterpart relative to the project root.
	err := filepath.WalkDir(".", func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			switch entry.Name() {
			case ".git", "vendor", "node_modules", "bin", "dist", "profiles", "data", "staging", ".furwolf":
				return filepath.SkipDir
			}
			return nil
		}
		if !isSource(path) {
			return nil
		}

		original, isCopy := strings.CutPrefix(path, mirror+string(filepath.Separator))
		if isCopy {
			if _, err := os.Lstat(original); err != nil {
				t.Errorf("%s has no readable original: %v", path, err)
			}
			return nil
		}

		copyPath := filepath.Join(mirror, path)
		source, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		duplicate, err := os.ReadFile(copyPath)
		if err != nil {
			t.Error(err)
		} else if !bytes.Equal(source, duplicate) {
			t.Errorf("update %s to match %s", copyPath, path)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
