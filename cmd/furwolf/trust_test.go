package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/KAPIBARICHBLUEBRRIEV/FurWolf/internal/archive"
	"github.com/KAPIBARICHBLUEBRRIEV/FurWolf/internal/store"
)

// RU: TestTrustCLI проверяет полный обмен между двумя каталогами без сетевого доступа.
// EN: TestTrustCLI exercises a complete two-profile exchange without network access.
func TestTrustCLI(t *testing.T) {
	a, b := t.TempDir(), t.TempDir()
	data := []byte("старая статья")
	file := filepath.Join(a, "article")
	if err := os.WriteFile(file, data, 0600); err != nil {
		t.Fatal(err)
	}
	c, err := archive.Save(a, "source", file, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer := hex.EncodeToString(pub)
	// RU: Каждый вызов открывает реестр заново и отдельно захватывает stdout и stderr.
	// EN: Each invocation reopens the registry and captures stdout and stderr separately.
	invoke := func(code int, input []byte, args ...string) []byte {
		t.Helper()
		var out, diag bytes.Buffer
		if got := runTrust(args, bytes.NewReader(input), &out, &diag); got != code {
			t.Fatalf("%s: got %d: %s", args[0], got, diag.String())
		}
		if code != 0 && args[0] == "read-trusted" && out.Len() != 0 {
			t.Fatal("released bytes")
		}
		return out.Bytes()
	}
	invoke(2, key.Seed(), "attest", c.ID, a)
	raw := invoke(0, key.Seed(), "attest", "--allow-private", c.ID, a)
	if !bytes.HasPrefix(invoke(1, raw, "check", c.ID, b), []byte("unknown ")) {
		t.Fatal("unknown")
	}
	invoke(1, raw, "read-trusted", c.ID, b)
	invoke(0, nil, "trust-key", signer, "observation", "local", b)
	invoke(0, raw, "check", c.ID, b)
	invoke(1, raw, "read-trusted", c.ID, b)
	hash, err := store.Put(b, bytes.NewReader(data))
	if err != nil || hash != c.Hash {
		t.Fatal(err)
	}
	if !bytes.Equal(invoke(0, raw, "read-trusted", c.ID, b), data) {
		t.Fatal("wrong bytes")
	}
	invoke(1, raw, "read-trusted", c.ID, a)
	path := filepath.Join(b, "objects", hash[:2], hash)
	if err = os.WriteFile(path, bytes.Repeat([]byte("!"), len(data)), 0600); err != nil {
		t.Fatal(err)
	}
	invoke(1, raw, "read-trusted", c.ID, b)
	if _, err = store.Put(b, bytes.NewReader(data)); err != nil {
		t.Fatal(err)
	}
	invoke(0, nil, "revoke-key", signer, "observation", "local", b)
	invoke(1, nil, "trust-key", signer, "observation", "local", b)
	if !bytes.HasPrefix(invoke(1, raw, "check", c.ID, b), []byte("revoked ")) {
		t.Fatal("revoked")
	}
	invoke(1, raw, "read-trusted", c.ID, b)
	local, err := archive.Read(a, c.ID)
	if err != nil {
		t.Fatal(err)
	}
	local.Close()
}
