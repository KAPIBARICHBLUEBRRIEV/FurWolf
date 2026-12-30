// RU: Проверка локального выпуска без установки и без доступа к сети.
// EN: Verify a local release without installing it or contacting a network.
package update

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/theupdateframework/go-tuf/v2/metadata"
	"github.com/theupdateframework/go-tuf/v2/metadata/config"
	"github.com/theupdateframework/go-tuf/v2/metadata/trustedmetadata"
	"github.com/theupdateframework/go-tuf/v2/metadata/updater"
	_ "modernc.org/sqlite"
)

const base = "https://offline.invalid/"
const target = "FurWolf.zip"
const limit = 128 << 20
const Installed = 114

var ErrRollback = errors.New("release is older than the accepted floor or reuses a release number")
var filename = regexp.MustCompile(`^([1-9][0-9]*\.)?(root|snapshot|targets|timestamp)\.json$`)

type Result struct {
	Release int64  `json:"release"`
	SHA256  string `json:"sha256"`
	Size    int64  `json:"size"`
}

type cache struct{ tx *sql.Tx }

// RU: Отсутствие сохранённой роли отличается от ошибки чтения базы.
// EN: Distinguish missing cached roles from database errors.
func (c cache) Load(ctx context.Context, role string) ([]byte, error) {
	var data []byte
	err := c.tx.QueryRowContext(ctx, "SELECT data FROM roles WHERE role=?", role).Scan(&data)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, os.ErrNotExist
	}
	return data, err
}

// RU: Все изменения ролей и номера выпуска фиксируются одной транзакцией.
// EN: Commit all role updates and the release number in one transaction.
func (c cache) Persist(ctx context.Context, role string, data []byte) error {
	_, err := c.tx.ExecContext(ctx, "INSERT OR REPLACE INTO roles VALUES(?,?)", role, data)
	return err
}

type directory struct{ root *os.Root }

// RU: Клиент получает только файлы верхнего уровня из выбранного каталога, без HTTP.
// EN: Supply top-level metadata exclusively from the selected directory, without HTTP.
func (d directory) DownloadFile(address string, max int64, _ time.Duration) ([]byte, error) {
	name, ok := strings.CutPrefix(address, base)
	if !ok || !filename.MatchString(name) || max <= 0 || max > 5000000 {
		return nil, errors.New("invalid metadata path or length")
	}
	data, err := read(d.root, name, max)
	if errors.Is(err, os.ErrNotExist) {
		return nil, &metadata.ErrDownloadHTTP{StatusCode: 404, URL: address}
	}
	return data, err
}

// RU: Отклоняем ссылки, специальные файлы и превышение лимита даже при росте файла.
// EN: Reject links, special files and oversized input even if the file grows.
func read(root *os.Root, name string, max int64) ([]byte, error) {
	info, err := root.Lstat(name)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > max {
		return nil, errors.New("invalid update file")
	}
	f, err := root.Open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, max+1))
	if int64(len(data)) > max {
		return nil, errors.New("update file too large")
	}
	return data, err
}

// RU: Используем отдельную базу и блокировку писателя до чтения номера выпуска.
// EN: Lock a dedicated database for writing before reading its release floor.
func open(state string) (*sql.DB, error) {
	p, err := filepath.Abs(filepath.Join(state, "updates.sqlite"))
	if err != nil {
		return nil, err
	}
	path := filepath.ToSlash(p)
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	u := url.URL{Scheme: "file", Path: path, RawQuery: "mode=rw&_txlock=immediate"}
	return sql.Open("sqlite", u.String())
}

// RU: Доверенный SHA-256 поступает независимо от репозитория. Повторная инициализация запрещена.
// EN: Pin an independently obtained digest. Never reinitialize existing state.
func Init(state, path, pin string) error {
	data, err := pinned(path, pin)
	if err != nil {
		return err
	}
	if err = os.Mkdir(state, 0700); err != nil {
		return err
	}
	complete := false
	// RU: Убираем только созданное здесь незавершённое состояние.
	// EN: Remove only incomplete state created in this call.
	defer func() {
		if !complete {
			os.RemoveAll(state)
		}
	}()
	file, err := os.OpenFile(filepath.Join(state, "updates.sqlite"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	if err = file.Close(); err != nil {
		return err
	}
	db, err := open(state)
	if err != nil {
		return err
	}
	defer db.Close()
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.Exec("CREATE TABLE roles(role TEXT PRIMARY KEY,data BLOB NOT NULL); CREATE TABLE accepted(id INTEGER PRIMARY KEY,release INTEGER NOT NULL,digest TEXT NOT NULL)"); err != nil {
		return err
	}
	if _, err = tx.Exec("INSERT INTO accepted VALUES(1,?,'')", Installed); err != nil {
		return err
	}
	if err = (cache{tx}).Persist(context.Background(), "root", data); err != nil {
		return err
	}
	if err = tx.Commit(); err != nil {
		return err
	}
	complete = true
	return nil
}

// RU: Проверяем цепочку TUF, подписанный номер сборки и точные байты пакета. Ничего не запускаем.
// EN: Verify the TUF chain, signed build sequence and exact package bytes. Never execute payloads.
func Check(state, repo string) (Result, error) {
	dir, err := os.OpenRoot(repo)
	if err != nil {
		return Result{}, err
	}
	defer dir.Close()
	if err = rotate(state, dir); err != nil {
		return Result{}, err
	}
	db, err := open(state)
	if err != nil {
		return Result{}, err
	}
	defer db.Close()
	tx, err := db.Begin()
	if err != nil {
		return Result{}, err
	}
	defer tx.Rollback()
	var floor int64
	var previous string
	if err = tx.QueryRow("SELECT release,digest FROM accepted WHERE id=1").Scan(&floor, &previous); err != nil {
		return Result{}, err
	}
	store := cache{tx}
	root, err := store.Load(context.Background(), "root")
	if err != nil {
		return Result{}, err
	}
	cfg, err := config.New(base, root)
	if err != nil {
		return Result{}, err
	}
	cfg.Fetcher = directory{dir}
	cfg.MetadataStore = store
	cfg.MaxRootRotations = 0
	client, err := updater.New(cfg)
	if err != nil {
		return Result{}, err
	}
	if err = client.Refresh(); err != nil {
		return Result{}, err
	}
	item := client.GetTopLevelTargets()[target]
	var custom struct {
		Release int64 `json:"release"`
	}
	if item == nil || item.Custom == nil || json.Unmarshal(*item.Custom, &custom) != nil || item.Length < 1 || item.Length > limit || len(item.Hashes["sha256"]) != 32 {
		return Result{}, errors.New("missing or invalid signed FurWolf.zip description")
	}
	if custom.Release <= Installed || custom.Release < floor {
		return Result{}, ErrRollback
	}
	data, err := read(dir, target, item.Length)
	if err != nil {
		return Result{}, err
	}
	if err = item.VerifyLengthHashes(data); err != nil {
		return Result{}, err
	}
	sum := fmt.Sprintf("%x", sha256.Sum256(data))
	if custom.Release == floor && sum != previous {
		return Result{}, ErrRollback
	}
	if _, err = tx.Exec("UPDATE accepted SET release=?,digest=? WHERE id=1", custom.Release, sum); err != nil {
		return Result{}, err
	}
	if err = tx.Commit(); err != nil {
		return Result{}, err
	}
	return Result{custom.Release, sum, item.Length}, nil
}

// RU: Проверяем отпечаток, самоподпись и срок действия внешнего корня.
// EN: Verify the fingerprint, self-signature and lifetime of an external root.
func pinned(path, pin string) ([]byte, error) {
	parent, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	defer parent.Close()
	data, err := read(parent, filepath.Base(path), 512000)
	if err != nil {
		return nil, err
	}
	if fmt.Sprintf("%x", sha256.Sum256(data)) != pin {
		return nil, errors.New("root fingerprint mismatch")
	}
	trusted, err := trustedmetadata.New(data)
	if err != nil {
		return nil, err
	}
	if trusted.Root.Signed.IsExpired(time.Now()) {
		return nil, errors.New("expired pinned root")
	}
	return data, nil
}
