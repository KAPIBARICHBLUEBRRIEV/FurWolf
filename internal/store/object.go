package store

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/KAPIBARICHBLUEBRRIEV/FurWolf/internal/catalog"
)

// RU: Put пишет во временный файл, не загружая весь документ в память.
// EN: Put streams the input to a temporary file without buffering the entire document.
func Put(root string, src io.Reader) (string, error) {
	staging := filepath.Join(root, "staging")
	if err := os.MkdirAll(staging, 0700); err != nil {
		return "", err
	}
	tmp, err := os.CreateTemp(staging, "import-*")
	if err != nil {
		return "", err
	}
	defer os.Remove(tmp.Name())
	h := sha256.New()
	size, err := io.Copy(io.MultiWriter(tmp, h), src)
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
	id := hex.EncodeToString(h.Sum(nil))
	path := filepath.Join(root, "objects", id[:2], id)
	if err = os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return "", err
	}
	db, err := catalog.OpenObjects(root, true)
	if err != nil {
		return "", err
	}
	defer db.Close()

	// RU: Жёсткая ссылка публикует готовые байты без перезаписи существующей копии.
	// EN: A hard link publishes complete bytes without overwriting an existing copy.
	if err = os.Link(tmp.Name(), path); err != nil {
		if !errors.Is(err, os.ErrExist) {
			return "", err
		}
		existing, err := checkedFile(path, id, size)
		if err != nil {
			return "", err
		}
		existing.Close()
	}
	if err = catalog.Register(db, id, size); err != nil {
		return "", err
	}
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
	if err == nil && (n != size || hex.EncodeToString(h.Sum(nil)) != id) {
		err = fmt.Errorf("integrity check failed for %s", id)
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
	if len(id) != sha256.Size*2 || strings.ToLower(id) != id {
		return nil, errors.New("expected lowercase SHA-256")
	}
	if _, err := hex.DecodeString(id); err != nil {
		return nil, errors.New("invalid SHA-256")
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
	return checkedFile(filepath.Join(root, "objects", id[:2], id), id, size)
}
