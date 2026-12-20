package store

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/KAPIBARICHBLUEBRRIEV/FurWolf/internal/catalog"
)

// RU: Put пишет во временный файл, не загружая весь документ в память.
// EN: Put streams the input to a temporary file without buffering the entire document.
func Put(root string, src io.Reader) (string, error) {
	return put(root, src, io.Copy)
}

// RU: put принимает операцию копирования для воспроизводимой имитации ошибок записи.
// EN: put accepts a copy operation so tests can reproduce write failures.
func put(root string, src io.Reader, copyData func(io.Writer, io.Reader) (int64, error)) (string, error) {
	staging := filepath.Join(root, "staging")
	if err := os.MkdirAll(staging, 0700); err != nil {
		return "", err
	}
	if err := RecoverPending(root); err != nil {
		return "", err
	}
	db, err := catalog.OpenObjects(root, true)
	if err != nil {
		return "", err
	}
	defer db.Close()

	tx, err := db.Begin()
	if err != nil {
		return "", err
	}
	defer tx.Rollback()
	tmp, err := os.CreateTemp(staging, "import-*")
	if err != nil {
		return "", err
	}
	published := false
	// RU: После публикации оставляем маркер до успешной фиксации в SQLite.
	// EN: Once published, keep the marker until SQLite commits successfully.
	defer func() {
		if !published {
			os.Remove(tmp.Name())
		}
	}()
	h := sha256.New()
	size, err := copyData(io.MultiWriter(tmp, h), src)
	if err == nil {
		err = tmp.Sync()
	}
	closeErr := tmp.Close()
	if err != nil {
		return "", err
	}
	if closeErr != nil {
		return "", closeErr
	}
	id := fmt.Sprintf("%x", h.Sum(nil))
	path := filepath.Join(root, "objects", id[:2], id)
	if err = os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return "", err
	}
	// RU: Жёсткая ссылка публикует готовые байты без перезаписи существующей копии.
	// EN: A hard link publishes complete bytes without overwriting an existing copy.
	if err = os.Link(tmp.Name(), path); err != nil {
		if !errors.Is(err, os.ErrExist) {
			return "", err
		}
		info, err := os.Lstat(path)
		if err != nil {
			return "", err
		}
		if !info.Mode().IsRegular() {
			return "", errors.New("invalid object type")
		}
		existing, err := checkedFile(path, id, size)
		switch {
		case errors.Is(err, ErrIntegrity):
			if err = replaceDamaged(root, path, tmp.Name(), id, size); err != nil {
				return "", err
			}
		case err != nil:
			return "", err
		default:
			existing.Close()
		}
	}
	published = true
	if err = catalog.Register(tx, id, size); err != nil {
		return "", err
	}
	if err = tx.Commit(); err != nil {
		return "", err
	}
	published = false
	return id, nil
}

// RU: checkedFile проверяет размер и хеш до выдачи и перематывает тот же дескриптор.
// EN: checkedFile checks size and digest before release and rewinds the same handle.
func checkedFile(path, id string, size int64) (*os.File, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	h := sha256.New()
	n, err := io.Copy(h, file)
	if err == nil && (n != size || fmt.Sprintf("%x", h.Sum(nil)) != id) {
		err = fmt.Errorf("%w: %s", ErrIntegrity, id)
	}
	if err == nil {
		_, err = file.Seek(0, io.SeekStart)
	}
	if err != nil {
		file.Close()
		return nil, err
	}
	return file, nil
}

// RU: Open проверяет идентификатор до построения пути. Файл закрывает вызывающая сторона.
// EN: Open validates the identifier before path construction. The caller closes the file.
func Open(root, id string) (*os.File, error) {
	if !objectName.MatchString(id) {
		return nil, errors.New("expected lowercase SHA-256")
	}
	if err := RecoverPending(root); err != nil {
		return nil, err
	}
	db, err := catalog.OpenObjects(root, false)
	if err != nil {
		return nil, err
	}
	defer db.Close()
	size, err := catalog.Size(db, id)
	if err != nil {
		return nil, err
	}
	return OpenVerified(root, id, size)
}

// RU: OpenVerified проверяет файл по данным открытой транзакции без второго соединения с SQLite.
// EN: OpenVerified uses metadata from an active transaction without a second SQLite connection.
func OpenVerified(root, id string, size int64) (*os.File, error) {
	if !objectName.MatchString(id) {
		return nil, errors.New("expected lowercase SHA-256")
	}
	return checkedFile(filepath.Join(root, "objects", id[:2], id), id, size)
}

var ErrIntegrity = errors.New("integrity check failed")

// RU: replaceDamaged сохраняет повреждённые байты в карантине перед заменой.
// EN: replaceDamaged preserves damaged bytes in quarantine before replacement.
func replaceDamaged(root, path, tmp, id string, size int64) error {
	file, err := checkedFile(tmp, id, size)
	if err != nil {
		return err
	}
	file.Close()
	dir := filepath.Join(root, "quarantine")
	if err = os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	if err = os.Link(path, filepath.Join(dir, id+"-"+filepath.Base(tmp))); err != nil {
		return err
	}
	replacement := tmp + ".repair"
	if err = os.Link(tmp, replacement); err != nil {
		return err
	}
	defer os.Remove(replacement)
	return os.Rename(replacement, path)
}
