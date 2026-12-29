package tests

import (
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/KAPIBARICHBLUEBRRIEV/FurWolf/internal/archive"
	"github.com/KAPIBARICHBLUEBRRIEV/FurWolf/internal/search"
	"github.com/KAPIBARICHBLUEBRRIEV/FurWolf/internal/storage"
	"github.com/KAPIBARICHBLUEBRRIEV/FurWolf/internal/store"
	"github.com/KAPIBARICHBLUEBRRIEV/FurWolf/internal/transport"
	"github.com/KAPIBARICHBLUEBRRIEV/FurWolf/internal/trust"
)

// RU: putText создаёт проверяемый объект без ссылки из истории.
// EN: putText creates a test object without a history reference.
func putText(t *testing.T, root, text string) string {
	t.Helper()
	hash, err := store.Put(root, strings.NewReader(text))
	if err != nil {
		t.Fatal(err)
	}
	return hash
}

// RU: TestRetention проверяет пересекающиеся сроки, бессрочное закрепление и защиту снимков.
// EN: TestRetention checks overlapping leases, permanent pins and capture protection.
func TestRetention(t *testing.T) {
	a, b := t.TempDir(), t.TempDir()
	now := time.Unix(1700000000, 0)
	id := putText(t, a, "wolf")
	putText(t, b, "wolf")
	// RU: Все сроки отсчитываются от одной фиксированной точки.
	// EN: Anchor all leases to one deterministic instant.
	keep := func(root, collection string, until time.Time) {
		t.Helper()
		if err := storage.Keep(root, id, collection, now, until); err != nil {
			t.Fatal(err)
		}
	}
	keep(a, "alpha", now.Add(time.Minute))
	keep(a, "beta", now.Add(2*time.Minute))
	keep(a, "beta", now.Add(time.Minute))
	later := now.Add(2 * time.Minute)
	if err := storage.ReleaseExpired(a, b, id, later); !errors.Is(err, storage.ErrProtected) {
		t.Fatal("uncommitted backup", err)
	}
	keep(b, "archive", time.Time{})
	keep(b, "archive", now.Add(time.Minute))
	if err := storage.ReleaseExpired(a, b, id, now.Add(time.Minute)); !errors.Is(err, storage.ErrProtected) {
		t.Fatal("lost beta", err)
	}
	if err := storage.ReleaseExpired(a, b, id, later); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(a, "objects", id[:2], id)); !os.IsNotExist(err) {
		t.Fatal("expired bytes remain")
	}
	if ok, err := storage.Active(b, id, "archive", later); err != nil || !ok {
		t.Fatal("lost pin", err)
	}
	path := filepath.Join(a, "input")
	if err := os.WriteFile(path, []byte("wolf"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := archive.Save(a, "source", path, now); err != nil {
		t.Fatal(err)
	}
	keep(a, "alpha", now.Add(time.Minute))
	if err := storage.ReleaseExpired(a, b, id, later); !errors.Is(err, storage.ErrProtected) {
		t.Fatal("lost capture", err)
	}
}

// RU: TestRepair восстанавливает вторую реплику после паузы и проверяет потерю всех байтов.
// EN: TestRepair restores a second replica after a delay and checks total byte loss.
func TestRepair(t *testing.T) {
	now := time.Unix(1700000000, 0)
	a, b, c := t.TempDir(), t.TempDir(), t.TempDir()
	path := filepath.Join(a, "original")
	if err := os.WriteFile(path, []byte("wolf"), 0600); err != nil {
		t.Fatal(err)
	}
	item, err := archive.Save(a, "source", path, now)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	seed := make([]byte, 32)
	raw, err := trust.Export(item, true, seed, now)
	if err != nil {
		t.Fatal(err)
	}
	signer := hex.EncodeToString(ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey))
	for _, root := range []string{a, b, c} {
		if err := trust.SetGrant(root, signer, trust.Observation, "local", false); err != nil {
			t.Fatal(err)
		}
	}
	putText(t, b, "wolf")
	putText(t, c, "x")
	for _, root := range []string{a, b} {
		if err := storage.Keep(root, item.Hash, "local", now, time.Time{}); err != nil {
			t.Fatal(err)
		}
	}
	direct, stop := serve(t, transport.ShareOne(a, item.Hash))
	peers := []storage.Member{
		{ID: "A", Online: true, Root: a, Quota: 4, Provider: direct},
		{ID: "B", Online: true, Root: b, Quota: 4},
		{ID: "C", Online: true, Root: c, Quota: 4},
	}
	monitor := storage.Monitor{ID: item.ID, Bundle: raw, Target: 2, Grace: time.Minute, Duration: time.Hour}
	// RU: Сдвигаем часы модели без реального ожидания.
	// EN: Advance simulated time without sleeping.
	tick := func(seconds int) storage.Report {
		t.Helper()
		report, err := monitor.Tick(t.Context(), now.Add(time.Duration(seconds)*time.Second), peers)
		if err != nil {
			t.Fatal(err)
		}
		return report
	}
	if r := tick(0); r.Missing != 0 || len(r.Verified) != 2 {
		t.Fatal(r)
	}
	peers[1].Online = false
	if r := tick(1); !r.Waiting || r.Missing != 1 {
		t.Fatal(r)
	}
	if r := tick(60); !r.Waiting || len(r.Restored) != 0 {
		t.Fatal(r)
	}
	if r := tick(61); r.Waiting || r.Missing != 1 || strings.Join(r.Full, "") != "C" {
		t.Fatal(r)
	}
	peers[2].Quota = 5
	if r := tick(62); r.Missing != 0 || strings.Join(r.Restored, "") != "C" {
		t.Fatal(r)
	}
	stop()
	if r := tick(63); r.Missing != 0 || len(r.Restored) != 0 {
		t.Fatal(r)
	}
	peers[1].Root = c
	peers[1].Online = true
	if _, err := monitor.Tick(t.Context(), now, peers); err == nil {
		t.Fatal("duplicate profile")
	}
	peers[1].Root = b
	for _, root := range []string{a, b, c} {
		if err := os.Remove(filepath.Join(root, "objects", item.Hash[:2], item.Hash)); err != nil {
			t.Fatal(err)
		}
	}
	if r := tick(64); r.Missing != 2 || len(r.Verified) != 0 {
		t.Fatal(r)
	}
	if r := tick(124); r.Missing != 2 || r.Waiting {
		t.Fatal(r)
	}
	results, err := search.Find(a, search.Filter{Hash: item.Hash})
	if err != nil || len(results) != 1 || results[0].Available {
		t.Fatal(results, err)
	}
}

// RU: TestDamagedBackup не позволяет очистить последнюю целую копию и проверяет квоту при ремонте.
// EN: TestDamagedBackup protects the last intact copy and checks quota during repair.
func TestDamagedBackup(t *testing.T) {
	a, b := t.TempDir(), t.TempDir()
	now := time.Unix(1700000000, 0)
	hash := putText(t, a, "wolf")
	putText(t, b, "wolf")
	if err := storage.Keep(a, hash, "temp", now, now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if err := storage.Keep(b, hash, "local", now, time.Time{}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(b, "objects", hash[:2], hash), []byte("xxxx"), 0600); err != nil {
		t.Fatal(err)
	}
	if ok, err := storage.Active(b, hash, "local", now); err != nil || ok {
		t.Fatal(ok, err)
	}
	if err := storage.ReleaseExpired(a, b, hash, now.Add(time.Minute)); !errors.Is(err, store.ErrIntegrity) {
		t.Fatal(err)
	}
	f, err := store.Open(a, hash)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := store.PutReplica(t.Context(), b, strings.NewReader("wolf"), hash, 4, 3); !errors.Is(err, store.ErrQuota) {
		t.Fatal(err)
	}
	if err := store.PutReplica(t.Context(), b, f, hash, 4, 4); err != nil {
		t.Fatal(err)
	}
	if ok, err := storage.Active(b, hash, "local", now); err != nil || !ok {
		t.Fatal(ok, err)
	}
}
