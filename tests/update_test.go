package tests

import (
	"archive/zip"
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/KAPIBARICHBLUEBRRIEV/FurWolf/internal/update"
	"github.com/sigstore/sigstore/pkg/signature"
	"github.com/theupdateframework/go-tuf/v2/metadata"
)

type releaseKeys map[string]signature.Signer

// RU: Генерируем изолированные ключи четырёх ролей только в памяти теста.
// EN: Generate separate keys for the four roles only in test memory.
func newRoot(t *testing.T, dir string) (releaseKeys, string) {
	t.Helper()
	keys := releaseKeys{}
	root := metadata.Root(time.Now().Add(24 * time.Hour))
	root.Signed.ConsistentSnapshot = false
	for _, role := range []string{"root", "timestamp", "snapshot", "targets"} {
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		key, err := metadata.KeyFromPublicKey(pub)
		if err != nil {
			t.Fatal(err)
		}
		if err = root.Signed.AddKey(key, role); err != nil {
			t.Fatal(err)
		}
		keys[role], err = signature.LoadSigner(priv, crypto.Hash(0))
		if err != nil {
			t.Fatal(err)
		}
	}
	if _, err := root.Sign(keys["root"]); err != nil {
		t.Fatal(err)
	}
	raw, err := root.ToBytes(false)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(dir, "root.json"), raw, 0600); err != nil {
		t.Fatal(err)
	}
	return keys, fmt.Sprintf("%x", sha256.Sum256(raw))
}

// RU: Создаём безвредный ZIP с текстом и подписываем три уровня метаданных.
// EN: Build a harmless text ZIP and sign the three online metadata roles.
func (k releaseKeys) publish(t *testing.T, dir string, version, release int64, expires time.Time, body string) {
	t.Helper()
	var buf bytes.Buffer
	z := zip.NewWriter(&buf)
	file, err := z.Create("notice.txt")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = file.Write([]byte(body)); err != nil {
		t.Fatal(err)
	}
	if err = z.Close(); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(dir, "FurWolf.zip"), buf.Bytes(), 0600); err != nil {
		t.Fatal(err)
	}
	item, err := metadata.TargetFile().FromBytes("FurWolf.zip", buf.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	raw := json.RawMessage(fmt.Sprintf(`{"release":%d}`, release))
	item.Custom = &raw
	targets := metadata.Targets(time.Now().Add(time.Hour))
	targets.Signed.Version = version
	targets.Signed.Targets["FurWolf.zip"] = item
	if _, err = targets.Sign(k["targets"]); err != nil {
		t.Fatal(err)
	}
	if err = targets.ToFile(filepath.Join(dir, "targets.json"), false); err != nil {
		t.Fatal(err)
	}
	snap := metadata.Snapshot(time.Now().Add(time.Hour))
	snap.Signed.Version = version
	snap.Signed.Meta["targets.json"].Version = version
	if _, err = snap.Sign(k["snapshot"]); err != nil {
		t.Fatal(err)
	}
	if err = snap.ToFile(filepath.Join(dir, "snapshot.json"), false); err != nil {
		t.Fatal(err)
	}
	stamp := metadata.Timestamp(expires)
	stamp.Signed.Version = version
	stamp.Signed.Meta["snapshot.json"].Version = version
	if _, err = stamp.Sign(k["timestamp"]); err != nil {
		t.Fatal(err)
	}
	if err = stamp.ToFile(filepath.Join(dir, "timestamp.json"), false); err != nil {
		t.Fatal(err)
	}
}

// RU: Проверяем отказ от чужой подписи, истечения, порчи, отката и повторного использования номера.
// EN: Exercise foreign signatures, expiry, corruption, rollback and release-number reuse.
func TestUpdate(t *testing.T) {
	repo := t.TempDir()
	state := filepath.Join(t.TempDir(), "state")
	keys, pin := newRoot(t, repo)
	root := filepath.Join(repo, "root.json")
	if update.Init(state, root, "wrong") == nil {
		t.Fatal("accepted wrong pin")
	}
	if err := update.Init(state, root, pin); err != nil {
		t.Fatal(err)
	}
	if update.Init(state, root, pin) == nil {
		t.Fatal("reset allowed")
	}
	future := time.Now().Add(time.Hour)
	past := time.Now().Add(-time.Hour)
	// RU: Независимо открываем состояние при каждой проверке.
	// EN: Reopen persistent state independently on each check.
	check := func(label string, want bool) error {
		t.Helper()
		result, err := update.Check(state, repo)
		if (err == nil) != want {
			t.Fatalf("%s: %v %v", label, result, err)
		}
		t.Log(label, result.Release, err)
		return err
	}
	keys.publish(t, repo, 1, 115, past, "test")
	check("expired", false)
	other, _ := newRoot(t, t.TempDir())
	signer := keys["targets"]
	keys["targets"] = other["targets"]
	keys.publish(t, repo, 1, 115, future, "test")
	check("foreign signer", false)
	keys["targets"] = signer
	keys.publish(t, repo, 2, 116, future, "test")
	path := filepath.Join(repo, "FurWolf.zip")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	data[5] ^= 1
	if err = os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	check("modified", false)
	keys.publish(t, repo, 1, 115, future, "good")
	check("valid", true)
	check("same bytes", true)
	keys.publish(t, repo, 2, 115, future, "different")
	if !errors.Is(check("reused", false), update.ErrRollback) {
		t.Fatal("wrong error")
	}
	keys.publish(t, repo, 2, 116, future, "new")
	check("new release", true)
	keys.publish(t, repo, 1, 115, future, "good")
	check("old metadata", false)
	keys.publish(t, repo, 3, 115, future, "good")
	if !errors.Is(check("old release with fresh metadata", false), update.ErrRollback) {
		t.Fatal("wrong error")
	}
}

// RU: Собираем очередной корень с заданным набором подписей и возвращаем отпечаток файла.
// EN: Build the next root with the selected signers and return its file fingerprint.
func writeRoot(t *testing.T, source, path string, version int64, signers ...releaseKeys) string {
	t.Helper()
	root, err := metadata.Root().FromFile(filepath.Join(source, "root.json"))
	if err != nil {
		t.Fatal(err)
	}
	root.Signed.Version = version
	root.ClearSignatures()
	for _, keys := range signers {
		if _, err = root.Sign(keys["root"]); err != nil {
			t.Fatal(err)
		}
	}
	raw, err := root.ToBytes(false)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	return fmt.Sprintf("%x", sha256.Sum256(raw))
}

// RU: Два независимых клиента меняют ключи штатно и после имитации компрометации.
// EN: Exercise normal rollover and simulated compromise on two independent clients.
func TestUpdateRotation(t *testing.T) {
	repo, source := t.TempDir(), t.TempDir()
	old, pin := newRoot(t, repo)
	next, _ := newRoot(t, source)
	a, b := filepath.Join(t.TempDir(), "a"), filepath.Join(t.TempDir(), "b")
	future := time.Now().Add(time.Hour)
	old.publish(t, repo, 8, 116, future, "previous")
	for _, state := range []string{a, b} {
		if err := update.Init(state, filepath.Join(repo, "root.json"), pin); err != nil {
			t.Fatal(err)
		}
		if _, err := update.Check(state, repo); err != nil {
			t.Fatal(err)
		}
	}
	path := filepath.Join(repo, "2.root.json")
	for _, single := range []releaseKeys{old, next} {
		writeRoot(t, source, path, 2, single)
		if update.Rotate(a, repo) == nil {
			t.Fatal("accepted single signature")
		}
	}
	wrong := writeRoot(t, source, path, 1, next)
	if update.Recover(b, pin, path, wrong) == nil {
		t.Fatal("same root version")
	}
	reused := writeRoot(t, repo, path, 2, old)
	if update.Recover(b, pin, path, reused) == nil {
		t.Fatal("old key reused")
	}
	fresh := writeRoot(t, source, path, 2, next)
	if update.Recover(b, "wrong", path, fresh) == nil || update.Recover(b, pin, path, "wrong") == nil {
		t.Fatal("bad pin")
	}
	if err := update.Recover(b, pin, path, fresh); err != nil {
		t.Fatal(err)
	}
	both := writeRoot(t, source, path, 2, old, next)
	next.publish(t, repo, 9, 117, future, "new")
	if err := os.WriteFile(filepath.Join(repo, "FurWolf.zip"), []byte("broken"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := update.Check(a, repo); err == nil {
		t.Fatal("broken package")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	for state, want := range map[string]string{a: both, b: fresh} {
		status, err := update.Inspect(state)
		if err != nil || status.Fingerprint != want || status.Version != 2 || status.Floor != 116 {
			t.Fatal(status, err)
		}
		old.publish(t, repo, 10, 117, future, "obsolete")
		if _, err = update.Check(state, repo); err == nil {
			t.Fatal("retired signer")
		}
	}
	next.publish(t, repo, 1, 116, future, "previous")
	if _, err := update.Check(b, repo); !errors.Is(err, update.ErrRollback) {
		t.Fatal("recovery floor", err)
	}
	next.publish(t, repo, 11, 117, future, "new")
	for _, state := range []string{a, b} {
		if _, err := update.Check(state, repo); err != nil {
			t.Fatal(err)
		}
	}
}

// RU: По явному запросу готовим одноразовые каталоги для двух машин без экспорта закрытых ключей.
// EN: On request, export disposable two-machine fixtures without writing private keys.
func TestUpdateLab(t *testing.T) {
	base := os.Getenv("FURWOLF_UPDATE_LAB")
	if base == "" {
		t.Skip("set FURWOLF_UPDATE_LAB to a new directory")
	}
	if err := os.Mkdir(base, 0700); err != nil {
		t.Fatal(err)
	}
	first := filepath.Join(base, "initial")
	normal := filepath.Join(base, "rotation")
	rescue := filepath.Join(base, "recovery")
	for _, dir := range []string{first, normal, rescue} {
		if err := os.Mkdir(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	old, pin := newRoot(t, first)
	source := t.TempDir()
	next, _ := newRoot(t, source)
	writeRoot(t, source, filepath.Join(normal, "2.root.json"), 2, old, next)
	emergency := writeRoot(t, source, filepath.Join(rescue, "root.json"), 2, next)
	expires := time.Now().Add(time.Hour)
	old.publish(t, first, 1, update.Installed+1, expires, "Initial lab package")
	next.publish(t, normal, 2, update.Installed+2, expires, "Rotated lab package")
	t.Logf("initial=%s recovery=%s expires=%s", pin, emergency, expires.UTC().Format(time.RFC3339))
}
