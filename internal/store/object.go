package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"math"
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
	return publish(context.Background(), root, src, copyData, "", 0, math.MaxInt64)
}

// RU: PutExpected читает максимум на байт больше ожидаемого и запрещает публикацию несовпадающего объекта.
// EN: PutExpected reads at most one extra byte and prevents publication of a mismatched object.
func PutExpected(ctx context.Context, root string, src io.Reader, id string, size int64) error {
	return PutReplica(ctx, root, src, id, size, math.MaxInt64)
}

var ErrQuota = errors.New("replica quota exceeded")

// RU: CheckQuota выполняет предварительную проверку до обращения к поставщику.
// EN: CheckQuota performs a preflight check before contacting a provider.
func CheckQuota(root, hash string, size, quota int64) error {
	if quota == math.MaxInt64 {
		return nil
	}
	db, err := catalog.OpenObjects(root, true)
	if err != nil {
		return err
	}
	defer db.Close()
	return checkQuota(db, hash, size, quota)
}

// RU: checkQuota исключает уже учтённый хеш при замене повреждённой копии.
// EN: checkQuota excludes the existing digest when replacing a damaged replica.
func checkQuota(q interface{ QueryRow(string, ...any) *sql.Row }, hash string, size, quota int64) error {
	if quota == math.MaxInt64 {
		return nil
	}
	if size < 0 || quota < size {
		return ErrQuota
	}
	var used int64
	if err := q.QueryRow("SELECT coalesce(sum(size),0) FROM objects WHERE sha256<>?", hash).Scan(&used); err != nil {
		return err
	}
	if used > quota-size {
		return ErrQuota
	}
	return nil
}

// RU: PutReplica ограничивает суммарный размер объектов в транзакции публикации.
// EN: PutReplica limits aggregate object bytes within the publication transaction.
func PutReplica(ctx context.Context, root string, src io.Reader, id string, size, quota int64) error {
	if !objectName.MatchString(id) || size < 0 || size == math.MaxInt64 {
		return ErrIntegrity
	}
	_, err := publish(ctx, root, io.LimitReader(src, size+1), io.Copy, id, size, quota)
	return err
}

// RU: publish сверяет временную копию перед созданием ссылки и регистрацией в каталоге.
// EN: publish checks staged bytes before linking and registering them in the catalog.
func publish(ctx context.Context, root string, src io.Reader, copyData func(io.Writer, io.Reader) (int64, error), expected string, length, quota int64) (string, error) {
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
	if err := checkQuota(tx, expected, length, quota); err != nil {
		return "", err
	}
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
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if expected != "" && (id != expected || size != length) {
		return "", ErrIntegrity
	}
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
