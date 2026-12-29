package tests

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/KAPIBARICHBLUEBRRIEV/FurWolf/internal/archive"
	"github.com/KAPIBARICHBLUEBRRIEV/FurWolf/internal/node"
	"github.com/KAPIBARICHBLUEBRRIEV/FurWolf/internal/store"
	"github.com/KAPIBARICHBLUEBRRIEV/FurWolf/internal/transport"
	"github.com/KAPIBARICHBLUEBRRIEV/FurWolf/internal/trust"
)

// RU: serve запускает одноразовый локальный сервер с явной возможностью отключения.
// EN: serve starts a disposable loopback server with explicit shutdown.
func serve(t *testing.T, h http.Handler) (transport.Direct, func()) {
	t.Helper()
	s := httptest.NewServer(h)
	t.Cleanup(s.Close)
	return transport.Direct{Address: netip.MustParseAddrPort(s.Listener.Addr().String())}, s.Close
}

// RU: TestThreeNodes отделяет доставку подписанного описания от двух последовательных передач.
// EN: TestThreeNodes separates signed metadata delivery from two successive transfers.
func TestThreeNodes(t *testing.T) {
	ctx := t.Context()
	a, b, c := t.TempDir(), t.TempDir(), t.TempDir()
	path := filepath.Join(a, "original")
	data := bytes.Repeat([]byte("FurWolf!"), 131072)
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	item, err := archive.Save(a, "lab", path, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	seed := make([]byte, ed25519.SeedSize)
	signer := hex.EncodeToString(ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey))
	raw, err := trust.Export(item, true, seed, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	for _, root := range []string{b, c} {
		if err := trust.SetGrant(root, signer, trust.Observation, "local", false); err != nil {
			t.Fatal(err)
		}
	}
	first, stop := serve(t, transport.ShareOne(a, item.Hash))
	if err := node.Fetch(ctx, b, raw, item.ID, item.Size, first); err != nil {
		t.Fatal(err)
	}
	stop()
	if err := os.RemoveAll(a); err != nil {
		t.Fatal(err)
	}
	second, stopB := serve(t, transport.ShareOne(b, item.Hash))
	start := time.Now()
	if err := node.Fetch(ctx, c, raw, item.ID, item.Size, second); err != nil {
		t.Fatal(err)
	}
	t.Logf("B -> C: %d bytes in %v", item.Size, time.Since(start))
	fresh := t.TempDir()
	if err := trust.SetGrant(fresh, signer, trust.Observation, "local", false); err != nil {
		t.Fatal(err)
	}
	object := filepath.Join("objects", item.Hash[:2], item.Hash)
	if err := os.WriteFile(filepath.Join(b, object), bytes.Repeat([]byte("x"), len(data)), 0600); err != nil {
		t.Fatal(err)
	}
	if err := node.Fetch(ctx, fresh, raw, item.ID, item.Size, second); err == nil {
		t.Fatal("damaged B accepted")
	}
	stopB()
	if err := node.Fetch(ctx, c, raw, item.ID, item.Size, second); err != nil {
		t.Fatal("cache miss", err)
	}
	f, err := trust.OpenTrusted(c, raw, item.ID)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	got, err := io.ReadAll(f)
	if err != nil || !bytes.Equal(got, data) {
		t.Fatal("wrong bytes", err)
	}
}

// RU: TestRejected проверяет отказ до запроса и отсутствие следов подмены после ответа.
// EN: TestRejected checks preflight denials and ensures bad responses leave no objects.
func TestRejected(t *testing.T) {
	a, c := t.TempDir(), t.TempDir()
	path := filepath.Join(a, "sample")
	if err := os.WriteFile(path, []byte("abc"), 0600); err != nil {
		t.Fatal(err)
	}
	item, err := archive.Save(a, "test", path, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	raw, err := trust.Export(item, true, make([]byte, 32), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	bundle, _, err := trust.Check(c, raw, item.ID)
	if err != nil {
		t.Fatal(err)
	}
	var calls atomic.Int32
	// RU: Поставщик имитирует подмену, обрыв и лишние данные.
	// EN: Simulate substitution, truncation and excess bytes.
	peer, _ := serve(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		i := calls.Add(1)
		if i <= 3 {
			io.WriteString(w, []string{"xyz", "ab", "abcd"}[i-1])
		}
	}))
	ctx := t.Context()
	if node.Fetch(ctx, c, raw, item.ID, 3, peer) == nil {
		t.Fatal("unknown signer")
	}
	if err := trust.SetGrant(c, bundle.Evidence.Signer, trust.Observation, "local", false); err != nil {
		t.Fatal(err)
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if !errors.Is(node.Fetch(cancelled, c, raw, item.ID, 3, peer), context.Canceled) || node.Fetch(ctx, c, raw, item.ID, 2, peer) == nil || calls.Load() != 0 {
		t.Fatal("preflight failed")
	}
	for range 3 {
		if err := node.Fetch(ctx, c, raw, item.ID, 3, peer); !errors.Is(err, store.ErrIntegrity) {
			t.Fatal("expected integrity rejection", err)
		}
	}
	for _, dir := range []string{"objects", "staging"} {
		files, err := os.ReadDir(filepath.Join(c, dir))
		if len(files) != 0 || (err != nil && !os.IsNotExist(err)) {
			t.Fatal(dir, files, err)
		}
	}
}

// RU: TestLoopback исключает удалённые адреса и переход даже на второй локальный порт.
// EN: TestLoopback rejects remote addresses and redirects even to another local port.
func TestLoopback(t *testing.T) {
	digest := strings.Repeat("a", 64)
	remote := transport.Direct{Address: netip.MustParseAddrPort("192.0.2.1:80")}
	if _, err := remote.Open(t.Context(), digest); err == nil {
		t.Fatal("remote address")
	}
	var hits atomic.Int32
	// RU: Считаем нежелательные переходы.
	// EN: Count unwanted redirect requests.
	target, _ := serve(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
	peer, _ := serve(t, http.RedirectHandler("http://"+target.Address.String(), 302))
	if _, err := peer.Open(t.Context(), digest); err == nil || hits.Load() != 0 {
		t.Fatal("redirect followed")
	}
}

// RU: TestKuboRPC проверяет адрес, метод и привязку CID без установки Kubo.
// EN: TestKuboRPC checks address, method and CID binding without installing Kubo.
func TestKuboRPC(t *testing.T) {
	const cid = "bafybeifl4l2dysmqqdpjnmqdicwurldjhlxfknuctryxlrp7evzqaofhpq"
	digest := strings.Repeat("a", 64)
	var hits atomic.Int32
	// RU: Локальная заглушка принимает только запрос чтения выбранного CID.
	// EN: The local stub accepts only a read of the selected CID.
	peer, _ := serve(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.Method != http.MethodPost || r.URL.RequestURI() != "/api/v0/cat?arg="+cid {
			t.Error("unexpected RPC")
		}
		io.WriteString(w, "fixture")
	}))
	k := transport.Kubo{Address: peer.Address, CID: cid, Digest: digest}
	stream, err := k.Open(t.Context(), digest)
	if err != nil {
		t.Fatal(err)
	}
	data, err := io.ReadAll(stream)
	stream.Close()
	if err != nil || string(data) != "fixture" {
		t.Fatal("RPC read", err)
	}
	for _, bad := range []transport.Kubo{
		{Address: k.Address, CID: cid + "&arg=other", Digest: digest},
		{Address: k.Address, CID: cid, Digest: "another"},
		{Address: netip.MustParseAddrPort("192.0.2.1:1234"), CID: cid, Digest: digest},
	} {
		if _, err := bad.Open(t.Context(), digest); err == nil {
			t.Fatal("invalid mapping accepted")
		}
	}
	if hits.Load() != 1 {
		t.Fatal("unexpected calls")
	}
}
