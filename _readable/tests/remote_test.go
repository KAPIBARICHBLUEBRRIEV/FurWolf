package tests

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/KAPIBARICHBLUEBRRIEV/FurWolf/internal/archive"
	"github.com/KAPIBARICHBLUEBRRIEV/FurWolf/internal/storage"
	"github.com/KAPIBARICHBLUEBRRIEV/FurWolf/internal/transport"
	"github.com/KAPIBARICHBLUEBRRIEV/FurWolf/internal/trust"
)

// RU: identity выпускает одноразовый самоподписанный сертификат только для локального опыта.
// EN: identity creates an ephemeral self-signed certificate for loopback tests only.
func identity(t *testing.T) tls.Certificate {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, pub, priv)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv, Leaf: leaf}
}

// RU: listen запускает сервер на свободном порту и позволяет полностью отключить его в ходе проверки.
// EN: listen starts a server on a free port and supports a real shutdown during a test.
func listen(t *testing.T, srv *http.Server, cert *x509.Certificate) (transport.Peer, func()) {
	t.Helper()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	// RU: Передаём ошибку слушателя в основной поток проверки.
	// EN: Pass listener errors back to the test goroutine.
	go func() { done <- srv.ServeTLS(l, "", "") }()
	// RU: Ожидаем завершения сервера перед удалением временного профиля.
	// EN: Wait for shutdown before removing the temporary profile.
	stop := func() {
		srv.Close()
		if err, ok := <-done; ok {
			close(done)
			if err != http.ErrServerClosed {
				t.Error(err)
			}
		}
	}
	t.Cleanup(stop)
	return transport.Peer{Address: netip.MustParseAddrPort(l.Addr().String()), Certificate: cert}, stop
}

// RU: Передаём дочернему процессу только профиль C и временные параметры соединения.
// EN: The child receives only profile C and temporary connection parameters.
type pollInput struct {
	Root, ID                string
	Raw, Seed, Cert, Remote []byte
	Address                 netip.AddrPort
	Start                   time.Time
}

// RU: TestPollChild начинает отсчёт в отдельном процессе без путей к данным A и B.
// EN: TestPollChild starts the timer in a separate process without paths to A or B.
func TestPollChild(t *testing.T) {
	if os.Getenv("FURWOLF_POLL_CHILD") != "1" {
		t.Skip("subprocess only")
	}
	var in pollInput
	if err := json.NewDecoder(os.Stdin).Decode(&in); err != nil {
		t.Fatal(err)
	}
	peer, err := x509.ParseCertificate(in.Remote)
	if err != nil {
		t.Fatal(err)
	}
	receiver := storage.Receiver{Root: in.Root, Quota: 4, Identity: tls.Certificate{Certificate: [][]byte{in.Cert}, PrivateKey: ed25519.NewKeyFromSeed(in.Seed)}, Peers: []transport.Peer{{Address: in.Address, Certificate: peer}}}
	m := storage.Monitor{ID: in.ID, Bundle: in.Raw, Target: 2, Grace: time.Minute, Duration: time.Hour}
	report, err := m.Poll(t.Context(), in.Start, receiver)
	if err != nil || !report.Waiting || report.Missing != 1 {
		t.Fatal(report, err)
	}
}

// RU: TestRemoteRepair проверяет перезапуск, утрату поставщика, квоту и повторный дефицит.
// EN: TestRemoteRepair checks restart, provider loss, quota and a second shortfall.
func TestRemoteRepair(t *testing.T) {
	a, b, c := t.TempDir(), t.TempDir(), t.TempDir()
	now := time.Now().UTC().Truncate(time.Second)
	path := filepath.Join(a, "sample")
	if err := os.WriteFile(path, []byte("wolf"), 0600); err != nil {
		t.Fatal(err)
	}
	item, err := archive.Save(a, "sample", path, now)
	if err != nil {
		t.Fatal(err)
	}
	putText(t, b, "wolf")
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
	local := identity(t)
	// RU: Ограничиваем выдачу одним подписанным объектом и ключом получателя.
	// EN: Limit each server to one signed object and the receiver key.
	start := func(root string) (transport.Peer, func()) {
		if err := storage.Keep(root, item.Hash, "local", now, time.Time{}); err != nil {
			t.Fatal(err)
		}
		cert := identity(t)
		server, err := storage.ServeLease(root, raw, item.ID, cert, local.Leaf)
		if err != nil {
			t.Fatal(err)
		}
		return listen(t, server, cert.Leaf)
	}
	first, stopA := start(a)
	second, stopB := start(b)
	r := storage.Receiver{Root: c, Quota: 4, Identity: local, Peers: []transport.Peer{first, second}}
	m := storage.Monitor{ID: item.ID, Bundle: raw, Target: 2, Grace: time.Minute, Duration: time.Hour}
	// RU: Моделируем время опроса отдельно от реального срока сертификатов.
	// EN: Simulate poll time independently of real certificate validity.
	poll := func(seconds int) storage.Report {
		t.Helper()
		out, err := m.Poll(t.Context(), now.Add(time.Duration(seconds)*time.Second), r)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	if out := poll(0); out.Missing != 0 || len(out.Verified) != 2 {
		t.Fatal(out)
	}
	wrong := identity(t)
	if body, err := (transport.Session{Peer: first, Local: wrong}).Open(t.Context(), item.Hash); err == nil {
		body.Close()
		t.Fatal("unauthorized reader")
	}
	substitute := first
	substitute.Certificate = wrong.Leaf
	if body, err := (transport.Session{Peer: substitute, Local: local}).Open(t.Context(), item.Hash); err == nil {
		body.Close()
		t.Fatal("wrong responder")
	}
	if err := trust.SetGrant(b, signer, trust.Observation, "local", true); err != nil {
		t.Fatal(err)
	}
	if body, err := (transport.Session{Peer: second, Local: local}).Open(t.Context(), item.Hash); err == nil {
		body.Close()
		t.Fatal("revoked grant still serves bytes")
	}
	stopB()
	input := pollInput{Root: c, ID: item.ID, Raw: raw, Seed: local.PrivateKey.(ed25519.PrivateKey).Seed(), Cert: local.Leaf.Raw, Remote: first.Certificate.Raw, Address: first.Address, Start: now}
	data, err := json.Marshal(input)
	if err != nil {
		t.Fatal(err)
	}
	child := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestPollChild$")
	child.Env = append(os.Environ(), "FURWOLF_POLL_CHILD=1")
	child.Stdin = bytes.NewReader(data)
	if log, err := child.CombinedOutput(); err != nil {
		t.Fatal(err, string(log))
	}
	if out := poll(59); !out.Waiting || len(out.Unavailable) != 1 {
		t.Fatal(out)
	}
	r.Quota = 3
	if out := poll(60); out.Waiting || len(out.Full) != 1 {
		t.Fatal(out)
	}
	r.Quota = 4
	if out := poll(61); out.Missing != 0 || len(out.Restored) != 1 {
		t.Fatal(out)
	}
	stopA()
	if out := poll(62); !out.Waiting || out.Missing != 1 || len(out.Unavailable) != 2 {
		t.Fatal(out)
	}
	f, err := trust.OpenTrusted(c, raw, item.ID)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	got, err := io.ReadAll(f)
	if err != nil || string(got) != "wolf" {
		t.Fatal(err)
	}
	// RU: Правильный сертификат не даёт права подменять байты.
	// EN: A valid certificate does not authorize different bytes.
	forged := identity(t)
	cfg, err := transport.TLSFor(forged, local.Leaf)
	if err != nil {
		t.Fatal(err)
	}
	// RU: Имитируем поставщика, который возвращает другой объект той же длины.
	// EN: Simulate a provider returning another object of equal length.
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "fake") })
	fake, _ := listen(t, transport.ReplicaServer(cfg, handler), forged.Leaf)
	r.Peers = []transport.Peer{fake}
	if out := poll(63); len(out.Unavailable) != 1 || out.Missing != 1 {
		t.Fatal(out)
	}
	r.Peers = []transport.Peer{first, first}
	if _, err := m.Poll(t.Context(), now, r); err == nil {
		t.Fatal("duplicate peer")
	}
}
