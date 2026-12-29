package trust

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/KAPIBARICHBLUEBRRIEV/FurWolf/internal/archive"
)

// RU: TestVector сравнивает подпись с независимым вектором Python для учебных байтов 0..31.
// EN: TestVector compares against an independent Python vector for public test bytes 0..31.
func TestVector(t *testing.T) {
	raw, err := os.ReadFile("../../testdata/signatures.json")
	if err != nil {
		t.Fatal(err)
	}
	var ref Evidence
	if err = json.Unmarshal(raw, &ref); err != nil {
		t.Fatal(err)
	}
	seed := make([]byte, 32)
	for i := range seed {
		seed[i] = byte(i)
	}
	at, err := time.Parse(timestamp, ref.ObservedAt)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := Sign(seed, ref.CaptureID, Observation, "local", at)
	if err != nil || signed != ref {
		t.Fatalf("vector mismatch %v", err)
	}
	if err = Verify(ref, ref.CaptureID, Observation, "local"); err != nil {
		t.Fatal(err)
	}
	for _, size := range []int{0, 31, 33, 64} {
		if _, err = Sign(make([]byte, size), ref.CaptureID, Observation, "local", at); err == nil {
			t.Fatal("bad seed accepted")
		}
	}
	for _, field := range []string{"version", "id", "kind", "scope", "date", "signer", "signature", "length"} {
		bad := ref
		switch field {
		case "version":
			bad.Version++
		case "id":
			bad.CaptureID = strings.Repeat("c", 64)
		case "kind":
			bad.Kind = "publication"
		case "scope":
			bad.Scope = "other"
		case "date":
			bad.ObservedAt = "2026-01-02T03:04:06.000000000Z"
		case "signer":
			bad.Signer = strings.Repeat("a", 64)
		case "signature":
			bad.Signature = strings.Repeat("c", 128)
		case "length":
			bad.Signer = "abc"
		}
		if Verify(bad, bad.CaptureID, bad.Kind, bad.Scope) == nil {
			t.Fatal("accepted mutation", field)
		}
	}
	if Verify(ref, ref.CaptureID, "publication", "local") == nil || Verify(ref, ref.CaptureID, Observation, "other") == nil {
		t.Fatal("wrong binding")
	}
}

// RU: TestStrictBundle проверяет отказ от неявного экспорта и неоднозначных документов.
// EN: TestStrictBundle rejects implicit export and ambiguous documents.
func TestStrictBundle(t *testing.T) {
	root := t.TempDir()
	file := filepath.Join(root, "file")
	if err := os.WriteFile(file, []byte("hello"), 0600); err != nil {
		t.Fatal(err)
	}
	c, err := archive.Save(root, "source", file, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	seed := make([]byte, 32)
	if _, err = Export(c, false, seed, time.Now()); err == nil {
		t.Fatal("implicit export")
	}
	raw, err := Export(c, true, seed, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	b, state, err := Check(root, raw, c.ID)
	if err != nil || state != Unknown {
		t.Fatal(state, err)
	}
	if _, err = os.Stat(filepath.Join(root, "trust")); !os.IsNotExist(err) {
		t.Fatal("auto-registration")
	}
	if _, state, _ = Check(root, raw, strings.Repeat("0", 64)); state != Invalid {
		t.Fatal("wrong ID")
	}
	for i, bad := range [][]byte{
		append([]byte(`{"version":1,`), raw[1:]...),
		append([]byte(`{"unexpected":0,`), raw[1:]...),
		bytes.Replace(raw, []byte(`"version":1`), []byte(`"version":2`), 1),
		bytes.Replace(raw, []byte(`"source":"source"`), []byte(`"source":"bad"`), 1),
		bytes.Replace(raw, []byte(c.Hash), []byte(strings.Repeat("c", 64)), 1),
		append(bytes.Clone(raw), ' '), bytes.Repeat([]byte(" "), MaxBundle+1), nil,
	} {
		if _, s, err := Check(root, bad, c.ID); err == nil || s != Invalid {
			t.Fatalf("bad bundle %d", i)
		}
	}
	b.Evidence, err = Sign(seed, c.ID, Observation, "other", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	wrong, err := canonical(b)
	if err != nil {
		t.Fatal(err)
	}
	if _, state, err = Check(root, wrong, c.ID); err == nil || state != Invalid {
		t.Fatal("wrong signed scope")
	}
}

// RU: TestRegistryFailure проверяет изоляцию ролей и отказ при повреждении реестра.
// EN: TestRegistryFailure checks role isolation and rejection of a broken registry.
func TestRegistryFailure(t *testing.T) {
	root := t.TempDir()
	e := Evidence{Signer: strings.Repeat("a", 64), Kind: Observation, Scope: "local"}
	for _, kind := range []string{"publication", "publication"} {
		if err := SetGrant(root, e.Signer, kind, e.Scope, false); err != nil {
			t.Fatal(err)
		}
	}
	if state, err := status(root, e); state != Unknown || err != nil {
		t.Fatal(state, err)
	}
	if err := os.WriteFile(filepath.Join(root, "trust", "keys.sqlite"), []byte("broken"), 0600); err != nil {
		t.Fatal(err)
	}
	if state, err := status(root, e); err == nil || state != Unavailable {
		t.Fatal(state, err)
	}
	blocked := t.TempDir()
	if err := os.WriteFile(filepath.Join(blocked, "trust"), []byte("occupied"), 0600); err != nil {
		t.Fatal(err)
	}
	if SetGrant(blocked, e.Signer, e.Kind, e.Scope, false) == nil {
		t.Fatal("ignored storage failure")
	}
}
