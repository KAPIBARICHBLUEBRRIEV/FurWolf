package tests

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/KAPIBARICHBLUEBRRIEV/FurWolf/internal/archive"
	"github.com/KAPIBARICHBLUEBRRIEV/FurWolf/internal/federation"
	"github.com/KAPIBARICHBLUEBRRIEV/FurWolf/internal/storage"
	"github.com/KAPIBARICHBLUEBRRIEV/FurWolf/internal/transport"
	"github.com/KAPIBARICHBLUEBRRIEV/FurWolf/internal/trust"
)

// RU: publicKey получает идентификатор тестового ключа без передачи закрытого материала в каталог.
// EN: publicKey derives a test identity without placing secret material in the catalog.
func publicKey(seed []byte) string {
	return hex.EncodeToString(ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey))
}

// RU: TestFederation находит раннюю редакцию по одной фразе после удаления источника и профиля A.
// EN: TestFederation locates an old revision by phrase alone after removing the original and A.
func TestFederation(t *testing.T) {
	a, b, c := t.TempDir(), t.TempDir(), t.TempDir()
	at := time.Now().UTC()
	observer, author, other := make([]byte, 32), bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32)
	pub, alt := publicKey(author), publicKey(other)
	for _, root := range []string{b, c} {
		if err := trust.SetGrant(root, publicKey(observer), trust.Observation, "local", false); err != nil {
			t.Fatal(err)
		}
	}
	for _, key := range []string{pub, alt} {
		if err := trust.SetGrant(c, key, "publication", "catalog-v1", false); err != nil {
			t.Fatal(err)
		}
	}
	const phrase = "старый маяк"
	const body = "Записки экспедиции. Старый маяк на холме. Конец."
	// RU: При переносе на B передаём только объект и отдельно подписанное описание.
	// EN: Move only the object and separately signed metadata to B.
	capture := func(text string, when time.Time) (archive.Capture, []byte) {
		t.Helper()
		path := filepath.Join(a, "document")
		if err := os.WriteFile(path, []byte(text), 0600); err != nil {
			t.Fatal(err)
		}
		item, err := archive.Save(a, "https://gone.invalid/history", path, when)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := trust.Export(item, true, observer, when)
		if err != nil {
			t.Fatal(err)
		}
		putText(t, b, text)
		return item, raw
	}
	old, oldRaw := capture(body, at)
	latest, newRaw := capture("Новая редакция", at.Add(time.Second))
	if err := os.RemoveAll(a); err != nil {
		t.Fatal(err)
	}
	if _, _, err := federation.Publish(b, federation.Head{}, old.ID, oldRaw, body, false, author, at); err == nil {
		t.Fatal("no consent")
	}
	if _, _, err := federation.Publish(b, federation.Head{}, old.ID, oldRaw, "invented", true, author, at); err == nil {
		t.Fatal("invented excerpt")
	}
	first, h1, err := federation.Publish(b, federation.Head{}, old.ID, oldRaw, "Старый маяк на холме", true, author, at)
	if err != nil {
		t.Fatal(err)
	}
	second, h2, err := federation.Publish(b, h1, latest.ID, newRaw, "Новая редакция", true, author, at)
	if err != nil {
		t.Fatal(err)
	}
	if err := storage.Keep(b, old.Hash, "local", at, time.Time{}); err != nil {
		t.Fatal(err)
	}
	server, reader := identity(t), identity(t)
	srv, err := storage.ServeLease(b, oldRaw, old.ID, server, reader.Leaf)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.Handle("/catalog/", federation.Serve([][]byte{first, second}))
	mux.Handle("/objects/", srv.Handler)
	srv.Handler = mux
	endpoint, stop := listen(t, srv, server.Leaf)
	src := federation.Source{Publisher: pub, Session: transport.Session{Peer: endpoint, Local: reader}}
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	if err := federation.Sync(ctx, c, src, 10); err == nil {
		t.Fatal("transfer limit")
	}
	if _, err := federation.Apply(c, pub, second); !errors.Is(err, federation.ErrSequence) {
		t.Fatal("gap", err)
	}
	forged := bytes.Replace(first, []byte("маяк"), []byte("волк"), 1)
	if _, err := federation.Apply(c, pub, forged); err == nil {
		t.Fatal("forgery")
	}
	if _, err := federation.Apply(c, alt, first); err == nil {
		t.Fatal("wrong publisher")
	}
	result, err := federation.Refresh(ctx, c, phrase, []federation.Source{src}, 1<<20)
	if err != nil || result.Incomplete || len(result.Hits) != 1 {
		t.Fatal(result, err)
	}
	hit := result.Hits[0]
	if hit.ID != old.ID || hit.Available || hit.Local || len(hit.Publishers) != 1 || hit.Publishers[0] != pub {
		t.Fatal(hit)
	}
	expired, cancelExpired := context.WithDeadline(ctx, time.Now().Add(-time.Second))
	defer cancelExpired()
	cached, err := federation.Refresh(expired, c, phrase, []federation.Source{src}, 1<<20)
	if err != nil || !cached.Incomplete || len(cached.Hits) != 1 {
		t.Fatal("deadline fallback", cached, err)
	}
	if err := federation.Download(ctx, c, hit.ID, src, 1<<20); err != nil {
		t.Fatal(err)
	}
	stop()
	offline, err := federation.Refresh(ctx, c, phrase, []federation.Source{src}, 1<<20)
	if err != nil || !offline.Incomplete || len(offline.Hits) != 1 || !offline.Hits[0].Available {
		t.Fatal(offline, err)
	}
	f, err := federation.Open(ctx, c, hit.Publishers[0], hit.ID)
	if err != nil {
		t.Fatal(err)
	}
	data, err := io.ReadAll(f)
	f.Close()
	if err != nil || string(data) != body {
		t.Fatal(err)
	}
	if _, err := federation.Apply(c, pub, first); !errors.Is(err, federation.ErrSequence) {
		t.Fatal("rollback", err)
	}
	if h, err := federation.Apply(c, pub, second); err != nil || h != h2 {
		t.Fatal(h, err)
	}
	alternate, _, err := federation.Publish(b, h1, old.ID, oldRaw, "Старый маяк", true, author, at)
	if err != nil {
		t.Fatal(err)
	}
	if !errors.Is(federation.Compare(c, pub, second, alternate), federation.ErrSequence) {
		t.Fatal("fork")
	}
	mirror, _, err := federation.Publish(b, federation.Head{}, old.ID, oldRaw, "Старый маяк", true, other, at)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := federation.Apply(c, alt, mirror); err != nil {
		t.Fatal(err)
	}
	keys := []string{pub, alt, pub}
	merged, err := federation.Find(c, phrase, keys)
	if err != nil || len(merged.Hits) != 1 || len(merged.Hits[0].Publishers) != 2 {
		t.Fatal(merged, err)
	}
	removed, _, err := federation.Withdraw(h2, old.ID, author, at)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := federation.Apply(c, pub, removed); err != nil {
		t.Fatal(err)
	}
	if f, err := federation.Open(ctx, c, pub, hit.ID); err == nil {
		f.Close()
		t.Fatal("withdrawn listing opened")
	}
	remaining, err := federation.Find(c, phrase, keys)
	left, right := federation.Difference(remaining, pub, alt)
	if err != nil || len(left) != 0 || len(right) != 1 || right[0] != old.ID {
		t.Fatal(remaining, err)
	}
	if err := trust.SetGrant(c, alt, "publication", "catalog-v1", true); err != nil {
		t.Fatal(err)
	}
	revoked, err := federation.Find(c, phrase, keys)
	if err != nil || len(revoked.Hits) != 0 {
		t.Fatal(revoked, err)
	}
	if f, err := federation.Open(ctx, c, alt, hit.ID); err == nil {
		f.Close()
		t.Fatal("revoked publisher opened")
	}
	if f, err := trust.OpenTrusted(c, oldRaw, old.ID); err != nil {
		t.Fatal(err)
	} else {
		f.Close()
	}
}

// RU: TestCheckpoint проверяет компактную загрузку, отказ от подмены и продолжение по журналу.
// EN: TestCheckpoint checks compact bootstrap, tamper rejection and subsequent incremental sync.
func TestCheckpoint(t *testing.T) {
	a, b := t.TempDir(), t.TempDir()
	at := time.Now()
	seed := bytes.Repeat([]byte{4}, 32)
	pub := publicKey(seed)
	for _, root := range []string{a, b} {
		if err := trust.SetGrant(root, pub, "publication", "catalog-v1", false); err != nil {
			t.Fatal(err)
		}
		if err := trust.SetGrant(root, pub, trust.Observation, "local", false); err != nil {
			t.Fatal(err)
		}
	}
	path := filepath.Join(a, "fixture")
	if err := os.WriteFile(path, []byte("lighthouse beacon"), 0600); err != nil {
		t.Fatal(err)
	}
	c, err := archive.Save(a, "https://archive.example/page", path, at)
	if err != nil {
		t.Fatal(err)
	}
	bundle, err := trust.Export(c, true, seed, at)
	if err != nil {
		t.Fatal(err)
	}
	var head federation.Head
	var pages, points [][]byte
	var total int
	for i := 0; i < 257; i++ {
		var raw []byte
		if i%2 == 0 {
			raw, head, err = federation.Publish(a, head, c.ID, bundle, "beacon", true, seed, at)
		} else {
			raw, head, err = federation.Withdraw(head, c.ID, seed, at)
		}
		if err != nil {
			t.Fatal(err)
		}
		pages = append(pages, raw)
		total += len(raw)
	}
	// RU: Сохраняем каждую 64-ю позицию как вариант старта для нового читателя.
	// EN: Retain every 64th position as a possible bootstrap for a fresh reader.
	err = federation.Periodic(a, pub, pages, 64, seed, at, func(raw []byte) error {
		points = append(points, raw)
		return nil
	})
	if err != nil || len(points) != 4 {
		t.Fatal(err)
	}
	point := points[3]
	bad := bytes.Replace(point, []byte(`"cursor":256`), []byte(`"cursor":255`), 1)
	if _, err := federation.Bootstrap(b, pub, bad); err == nil {
		t.Fatal("forged checkpoint")
	}
	index, err := federation.Indexer(a, pub, pages, point)
	if err != nil {
		t.Fatal(err)
	}
	server, client := identity(t), identity(t)
	cfg, err := transport.TLSFor(server, client.Leaf)
	if err != nil {
		t.Fatal(err)
	}
	peer, _ := listen(t, transport.ReplicaServer(cfg, index), server.Leaf)
	src := federation.Source{Publisher: pub, Session: transport.Session{Peer: peer, Local: client}}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	budget := len(point) + 2*len(pages[256])
	if err := federation.Sync(ctx, b, src, int64(budget)); err != nil {
		t.Fatal(err)
	}
	if _, err := federation.Bootstrap(b, pub, points[0]); err == nil {
		t.Fatal("checkpoint rollback")
	}
	got, err := federation.Find(b, "beacon", []string{pub})
	if err != nil || len(got.Hits) != 1 {
		t.Fatal(got, err)
	}
	t.Logf("257 changes: log=%d checkpoint+tail+confirmation=%d", total, budget)
}
