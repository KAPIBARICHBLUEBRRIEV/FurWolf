package tests

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/KAPIBARICHBLUEBRRIEV/FurWolf/internal/archive"
	"github.com/KAPIBARICHBLUEBRRIEV/FurWolf/internal/storage"
	"github.com/KAPIBARICHBLUEBRRIEV/FurWolf/internal/transport"
	"github.com/KAPIBARICHBLUEBRRIEV/FurWolf/internal/trust"
)

type meter struct {
	net.Listener
	bytes atomic.Int64
}
type countedConn struct {
	net.Conn
	total *atomic.Int64
}

// RU: Accept оборачивает сокет до начала TLS, чтобы учитывать рукопожатие.
// EN: Accept wraps the socket below TLS to include handshake traffic.
func (m *meter) Accept() (net.Conn, error) {
	c, err := m.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &countedConn{c, &m.bytes}, nil
}

// RU: Read учитывает байты, принятые сервером из TCP.
// EN: Read counts bytes received from TCP by the server.
func (c *countedConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.total.Add(int64(n))
	return n, err
}

// RU: Write прибавляет только фактически отправленные байты.
// EN: Write adds only bytes actually sent.
func (c *countedConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	c.total.Add(int64(n))
	return n, err
}

// RU: TestAuditTraffic сопоставляет полный и компактный ответ, включая TLS, и проверяет отказ от повтора.
// EN: TestAuditTraffic compares full and compact replies including TLS and rejects replay.
func TestAuditTraffic(t *testing.T) {
	a, c := t.TempDir(), t.TempDir()
	now := time.Now()
	path := filepath.Join(a, "input")
	data := bytes.Repeat([]byte("FurWolf!"), 131072)
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	item, err := archive.Save(a, "audit", path, now)
	if err != nil {
		t.Fatal(err)
	}
	seed := make([]byte, 32)
	raw, err := trust.Export(item, true, seed, now)
	if err != nil {
		t.Fatal(err)
	}
	signer := hex.EncodeToString(ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey))
	for _, root := range []string{a, c} {
		if err := trust.SetGrant(root, signer, trust.Observation, "local", false); err != nil {
			t.Fatal(err)
		}
	}
	if err := storage.Keep(a, item.Hash, "local", now, time.Time{}); err != nil {
		t.Fatal(err)
	}
	server, client := identity(t), identity(t)
	srv, err := storage.ServeLease(a, raw, item.ID, server, client.Leaf)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	traffic := &meter{Listener: listener}
	done := make(chan error, 1)
	// RU: Слушаем только локальный адрес, ошибки передаём в очистку.
	// EN: Listen only on loopback and pass errors to cleanup.
	go func() { done <- srv.ServeTLS(traffic, "", "") }()
	// RU: Закрываем слушатель и дожидаемся остановки перед очисткой профиля.
	// EN: Close the listener and wait before profile cleanup.
	t.Cleanup(func() {
		srv.Close()
		if err := <-done; err != http.ErrServerClosed {
			t.Error(err)
		}
	})
	p := transport.Peer{Address: netip.MustParseAddrPort(listener.Addr().String()), Certificate: server.Leaf}
	r := storage.Receiver{Root: c, Identity: client, Peers: []transport.Peer{p}}
	m := storage.Monitor{ID: item.ID, Bundle: raw, Target: 1, Duration: time.Hour}
	if _, err := m.Audit(t.Context(), r); err == nil || traffic.bytes.Load() != 0 {
		t.Fatal("missing local reference")
	}
	putText(t, c, string(data))
	full, err := m.Poll(t.Context(), now, r)
	if err != nil || len(full.Verified) != 1 {
		t.Fatal(full, err)
	}
	fullBytes := traffic.bytes.Swap(0)
	report, err := m.Audit(t.Context(), r)
	compact := traffic.bytes.Load()
	if err != nil || report.ResponseBytes != 32 || len(report.Matched) != 1 || fullBytes < item.Size || compact <= 32 || compact >= fullBytes/10 {
		t.Fatal(report, err, fullBytes, compact)
	}
	t.Logf("TCP payload including TLS, both directions: full=%d audit=%d", fullBytes, compact)
	if ok, err := storage.Active(c, item.Hash, "local", now); ok || err != nil {
		t.Fatal("audit changed lease", err)
	}
	// RU: Для нового слушателя повторяем первый успешный ответ на следующий запрос.
	// EN: Replay the first successful reply on the next request to a fresh listener.
	replay, err := storage.ServeLease(a, raw, item.ID, server, client.Leaf)
	if err != nil {
		t.Fatal(err)
	}
	original := replay.Handler
	var saved atomic.Value
	// RU: Имитируем кеш поставщика, игнорирующий новый случайный параметр.
	// EN: Simulate a provider cache ignoring the fresh challenge.
	replay.Handler = http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if prior := saved.Load(); prior != nil {
			w.Header().Set("FurWolf-Response", "1")
			io.WriteString(w, prior.(string))
			return
		}
		recorder := httptest.NewRecorder()
		original.ServeHTTP(recorder, req)
		saved.Store(recorder.Body.String())
		w.Header().Set("FurWolf-Response", recorder.Header().Get("FurWolf-Response"))
		w.Write(recorder.Body.Bytes())
	})
	r.Peers[0], _ = listen(t, replay, server.Leaf)
	if got, err := m.Audit(t.Context(), r); err != nil || len(got.Matched) != 1 {
		t.Fatal(got, err)
	}
	if got, err := m.Audit(t.Context(), r); err != nil || len(got.Unavailable) != 1 || len(got.Matched) != 0 {
		t.Fatal(got, err)
	}
}
