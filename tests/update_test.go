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
	keys.publish(t, repo, 1, 114, past, "test")
	check("expired", false)
	other, _ := newRoot(t, t.TempDir())
	signer := keys["targets"]
	keys["targets"] = other["targets"]
	keys.publish(t, repo, 1, 114, future, "test")
	check("foreign signer", false)
	keys["targets"] = signer
	keys.publish(t, repo, 2, 115, future, "test")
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
	keys.publish(t, repo, 1, 114, future, "good")
	check("valid", true)
	check("same bytes", true)
	keys.publish(t, repo, 2, 114, future, "different")
	if !errors.Is(check("reused", false), update.ErrRollback) {
		t.Fatal("wrong error")
	}
	keys.publish(t, repo, 2, 115, future, "new")
	check("new release", true)
	keys.publish(t, repo, 1, 114, future, "good")
	check("old metadata", false)
	keys.publish(t, repo, 3, 114, future, "good")
	if !errors.Is(check("old release with fresh metadata", false), update.ErrRollback) {
		t.Fatal("wrong error")
	}
}
