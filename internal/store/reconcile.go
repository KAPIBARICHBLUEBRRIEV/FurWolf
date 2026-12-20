package store

import (
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"

	"github.com/KAPIBARICHBLUEBRRIEV/FurWolf/internal/catalog"
)

type Report struct {
	Healthy, Restored, Damaged, Missing, Cleaned int
}

var stagedName = regexp.MustCompile(`^import-[0-9]+(\.repair)?$`)
var objectName = regexp.MustCompile(`^[0-9a-f]{64}$`)

// RU: pending выбирает только обычные временные файлы, созданные по схеме импорта.
// EN: pending selects only regular files matching the import naming convention.
func pending(root string) ([]string, error) {
	dir := filepath.Join(root, "staging")
	info, err := os.Lstat(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return nil, errors.New("invalid staging directory")
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var paths []string
	for _, e := range entries {
		if e.Type().IsRegular() && stagedName.MatchString(e.Name()) {
			paths = append(paths, filepath.Join(dir, e.Name()))
		}
	}
	return paths, nil
}

// RU: recoverPending запускает сверку при незавершённом импорте или утрате базы.
// EN: recoverPending scans when staging files remain or the database is missing.
func recoverPending(root string) error {
	paths, err := pending(root)
	if err != nil {
		return err
	}
	if len(paths) == 0 {
		if _, err = os.Stat(filepath.Join(root, "catalog.sqlite")); !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		if _, err = os.Stat(filepath.Join(root, "objects")); errors.Is(err, fs.ErrNotExist) {
			return nil
		} else if err != nil {
			return err
		}
	}
	_, err = Reconcile(root)
	return err
}

// RU: Reconcile получает блокировку записи до проверки staging. Изменения реестра
// фиксируются до очистки, чтобы прерванную сверку можно было безопасно повторить.
// EN: Reconcile locks writers before inspecting staging. Commit registry changes
// before cleanup so an interrupted scan can be retried.
func Reconcile(root string) (Report, error) {
	var report Report
	if _, err := os.Stat(filepath.Join(root, "catalog.sqlite")); errors.Is(err, fs.ErrNotExist) {
		info, err := os.Lstat(filepath.Join(root, "objects"))
		if err != nil || !info.IsDir() {
			return report, errors.New("not a FurWolf store")
		}
	}
	db, err := catalog.OpenObjects(root, true)
	if err != nil {
		return report, err
	}
	defer db.Close()
	tx, err := db.Begin()
	if err != nil {
		return report, err
	}
	defer tx.Rollback()
	paths, err := pending(root)
	if err != nil {
		return report, err
	}
	if err = scanObjects(root, tx, &report); err != nil {
		return report, err
	}
	if err = tx.Commit(); err != nil {
		return report, err
	}
	for _, path := range paths {
		if err = os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return report, err
		}
		report.Cleaned++
	}
	return report, nil
}

// RU: scanObjects восстанавливает записи по проверенным байтам. Отсутствующие
// объекты остаются в реестре, чтобы не потерять их идентификаторы.
// EN: scanObjects restores rows from verified bytes and retains missing IDs.
func scanObjects(root string, tx *sql.Tx, report *Report) error {
	rows, err := tx.Query("SELECT sha256,size FROM objects")
	if err != nil {
		return err
	}
	defer rows.Close()
	known := make(map[string]int64)
	for rows.Next() {
		var id string
		var size int64
		if err = rows.Scan(&id, &size); err != nil {
			return err
		}
		known[id] = size
	}
	if err = rows.Err(); err != nil {
		return err
	}
	base := filepath.Join(root, "objects")
	// RU: Обход принимает только канонические пути и не следует по ссылкам.
	// EN: Walk only canonical object paths without following symlinks.
	err = filepath.WalkDir(base, func(path string, e fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			if path == base && errors.Is(walkErr, fs.ErrNotExist) {
				return nil
			}
			return walkErr
		}
		if e.IsDir() {
			return nil
		}
		id := e.Name()
		if !objectName.MatchString(id) || path != filepath.Join(base, id[:2], id) {
			return nil
		}
		if !e.Type().IsRegular() {
			return fmt.Errorf("unexpected object type: %s", id)
		}
		size, registered := known[id]
		delete(known, id)
		info, err := e.Info()
		if err != nil {
			return err
		}
		file, err := checkedFile(path, id, info.Size())
		if errors.Is(err, errIntegrity) {
			report.Damaged++
			return nil
		}
		if err != nil {
			return err
		}
		file.Close()
		if !registered || size != info.Size() {
			if err = catalog.Register(tx, id, info.Size()); err != nil {
				return err
			}
			report.Restored++
		} else {
			report.Healthy++
		}
		return nil
	})
	report.Missing = len(known)
	return err
}
