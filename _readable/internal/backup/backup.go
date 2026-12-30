// RU: Перенос остановленного профиля через ZIP с внешней контрольной суммой.
// EN: Transfer a stopped profile using ZIP and an independently retained digest.
package backup

import (
	"archive/zip"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/KAPIBARICHBLUEBRRIEV/FurWolf/internal/catalog"
)

const registry = "trust/keys.sqlite"
const database = "catalog.sqlite"

var digest = regexp.MustCompile("^[0-9a-f]{64}$")
var invalid = errors.New("incomplete, changed or invalid FurWolf snapshot")

// RU: Сверяем структуру SQLite и внешние ключи до копирования и после распаковки.
// EN: Check SQLite integrity and foreign keys before copying and after extraction.
func check(db *sql.DB) error {
	var result string
	if err := db.QueryRow("PRAGMA integrity_check").Scan(&result); err != nil {
		return err
	}
	if result != "ok" {
		return invalid
	}
	var violations int
	if err := db.QueryRow("SELECT count(*) FROM pragma_foreign_key_check").Scan(&violations); err != nil {
		return err
	}
	if violations != 0 {
		return invalid
	}
	return nil
}

// RU: Допускаем только базы и зарегистрированные объекты. Не включаем ключи подключения и временные файлы.
// EN: Allow only databases and registered objects. Exclude connection keys and transient files.
func inventory(root string) (map[string]int64, error) {
	files := map[string]int64{}
	for _, name := range []string{database, registry} {
		path := filepath.Join(root, name)
		for _, suffix := range []string{"-wal", "-shm", "-journal"} {
			if _, err := os.Lstat(path + suffix); !os.IsNotExist(err) {
				return nil, errors.New("stop writers and finish SQLite recovery first")
			}
		}
		if name == registry {
			dir, err := os.Lstat(filepath.Dir(path))
			if os.IsNotExist(err) {
				continue
			}
			if err != nil || !dir.IsDir() {
				return nil, invalid
			}
		}
		info, err := os.Lstat(path)
		if name == registry && os.IsNotExist(err) {
			continue
		}
		if err != nil || !info.Mode().IsRegular() || info.Size() == 0 {
			return nil, invalid
		}
		files[name] = info.Size()
		if name == registry {
			path = filepath.ToSlash(path)
			if !strings.HasPrefix(path, "/") {
				path = "/" + path
			}
			u := url.URL{Scheme: "file", Path: path, RawQuery: "mode=ro"}
			db, err := sql.Open("sqlite", u.String())
			if err != nil {
				return nil, err
			}
			defer db.Close()
			if err = check(db); err != nil {
				return nil, err
			}
			var n int
			if err = db.QueryRow("SELECT count(*) FROM grants WHERE revoked NOT IN (0,1)").Scan(&n); err != nil || n != 0 {
				return nil, invalid
			}
		}
	}
	db, err := catalog.OpenObjects(root, false)
	if err != nil {
		return nil, err
	}
	defer db.Close()
	if err = check(db); err != nil {
		return nil, err
	}
	var n int
	if err = db.QueryRow("SELECT count(*) FROM captures c LEFT JOIN objects o ON c.object_hash=o.sha256 WHERE o.size IS NULL OR c.size<>o.size").Scan(&n); err != nil || n != 0 {
		return nil, invalid
	}
	if err = db.QueryRow("SELECT count(*) FROM sqlite_master WHERE name='web_exports'").Scan(&n); err != nil {
		return nil, err
	}
	if n > 0 {
		if err = db.QueryRow("SELECT count(*) FROM web_exports w LEFT JOIN objects o ON o.sha256=w.wacz WHERE o.size IS NULL").Scan(&n); err != nil || n != 0 {
			return nil, invalid
		}
	}
	rows, err := db.Query("SELECT sha256,size FROM objects ORDER BY sha256")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var hash string
		var size int64
		if err = rows.Scan(&hash, &size); err != nil || !digest.MatchString(hash) || size < 0 {
			return nil, invalid
		}
		files["objects/"+hash[:2]+"/"+hash] = size
	}
	return files, rows.Err()
}

// RU: Одновременно копируем и считаем SHA-256 всего потока.
// EN: Copy and hash the complete stream in one pass.
func transfer(dst io.Writer, src io.Reader) (string, int64, error) {
	hash := sha256.New()
	n, err := io.Copy(io.MultiWriter(dst, hash), src)
	return fmt.Sprintf("%x", hash.Sum(nil)), n, err
}

// RU: Запрещаем ссылки на всех уровнях пути внутри профиля.
// EN: Reject links at every path component within the profile.
func copyFile(root *os.Root, name string, dst io.Writer, size int64) (string, error) {
	path := ""
	for _, part := range strings.Split(name, "/") {
		path = filepath.Join(path, part)
		info, err := root.Lstat(path)
		if err != nil || info.Mode()&os.ModeSymlink != 0 {
			return "", invalid
		}
		if path == filepath.FromSlash(name) && !info.Mode().IsRegular() {
			return "", invalid
		}
	}
	f, err := root.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	sum, n, err := transfer(dst, f)
	if err != nil {
		return "", err
	}
	if n != size || strings.HasPrefix(name, "objects/") && sum != filepath.Base(name) {
		return "", invalid
	}
	return sum, nil
}

// RU: Создаём новый файл без перезаписи. Изменение базы во время обхода отменяет снимок.
// EN: Create exclusively. Abort if database contents change during the walk.
func Save(root, path string) (string, error) {
	root, err := filepath.Abs(root)
	if err != nil {
		return "", err
	}
	dir, err := os.OpenRoot(root)
	if err != nil {
		return "", err
	}
	defer dir.Close()
	files, err := inventory(root)
	if err != nil {
		return "", err
	}
	out, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return "", err
	}
	complete := false
	// RU: Удаляем только собственный незавершённый файл.
	// EN: Remove only the partial file created by this operation.
	defer func() {
		out.Close()
		if !complete {
			os.Remove(path)
		}
	}()
	hash := sha256.New()
	z := zip.NewWriter(io.MultiWriter(out, hash))
	z.SetComment("furwolf-profile-v1")
	sums := map[string]string{}
	for _, name := range slices.Sorted(maps.Keys(files)) {
		w, err := z.CreateHeader(&zip.FileHeader{Name: name, Method: zip.Store})
		if err != nil {
			return "", err
		}
		sum, err := copyFile(dir, name, w, files[name])
		if err != nil {
			return "", err
		}
		if !strings.HasPrefix(name, "objects/") {
			sums[name] = sum
		}
	}
	again, err := inventory(root)
	if err != nil || !maps.Equal(files, again) {
		return "", invalid
	}
	for name, want := range sums {
		got, err := copyFile(dir, name, io.Discard, files[name])
		if err != nil || got != want {
			return "", invalid
		}
	}
	if err = z.Close(); err != nil {
		return "", err
	}
	if err = out.Sync(); err != nil {
		return "", err
	}
	if err = out.Close(); err != nil {
		return "", err
	}
	complete = true
	return fmt.Sprintf("%x", hash.Sum(nil)), nil
}

// RU: Разрешаем только точные имена формата v1, включая префикс SHA-256.
// EN: Accept only exact v1 paths, including the correct SHA-256 shard.
func permitted(name string) bool {
	if name == database || name == registry {
		return true
	}
	id := filepath.Base(name)
	return digest.MatchString(id) && name == "objects/"+id[:2]+"/"+id
}

// RU: Извлекаем один обычный файл с проверкой размера, CRC и адреса объекта.
// EN: Extract a regular file and verify size, CRC and content address.
func unpack(root string, entry *zip.File) error {
	path := filepath.Join(root, entry.Name)
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	in, err := entry.Open()
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	sum, n, err := transfer(out, in)
	if err == nil {
		err = out.Sync()
	}
	if closeErr := out.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	if uint64(n) != entry.UncompressedSize64 || strings.HasPrefix(entry.Name, "objects/") && sum != filepath.Base(path) {
		return invalid
	}
	return nil
}

// RU: Перед распаковкой требуем сохранённый отдельно хеш. Существующий профиль не изменяем.
// EN: Require an independently retained hash before extraction. Never replace an existing profile.
func Restore(path, want, target string) error {
	if !digest.MatchString(want) {
		return invalid
	}
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return invalid
	}
	got, size, err := transfer(io.Discard, file)
	if err != nil || got != want {
		return invalid
	}
	z, err := zip.NewReader(file, size)
	if err != nil || z.Comment != "furwolf-profile-v1" {
		return invalid
	}
	entries := map[string]int64{}
	for _, e := range z.File {
		if _, ok := entries[e.Name]; ok || !permitted(e.Name) || !e.Mode().IsRegular() || e.Method != zip.Store || e.UncompressedSize64 > uint64(size) {
			return invalid
		}
		entries[e.Name] = int64(e.UncompressedSize64)
	}
	if entries[database] == 0 {
		return invalid
	}
	target, err = filepath.Abs(target)
	if err != nil {
		return err
	}
	if err = os.Mkdir(target, 0700); err != nil {
		return err
	}
	complete := false
	// RU: При ошибке убираем созданный каталог, чтобы его не приняли за рабочий профиль.
	// EN: Clean up failed restores so the new directory cannot be mistaken for a working profile.
	defer func() {
		if !complete {
			os.RemoveAll(target)
		}
	}()
	for _, e := range z.File {
		if err = unpack(target, e); err != nil {
			return err
		}
	}
	// RU: Повторно сверяем источник до открытия извлечённых баз.
	// EN: Recheck the input before opening extracted databases.
	got, _, err = transfer(io.Discard, io.NewSectionReader(file, 0, size))
	if err != nil || got != want {
		return invalid
	}
	files, err := inventory(target)
	if err != nil || !maps.Equal(entries, files) {
		return invalid
	}
	complete = true
	return nil
}
