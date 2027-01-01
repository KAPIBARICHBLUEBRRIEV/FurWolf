package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"time"

	"github.com/KAPIBARICHBLUEBRRIEV/FurWolf/internal/archive"
	"github.com/KAPIBARICHBLUEBRRIEV/FurWolf/internal/feeds"
	"github.com/KAPIBARICHBLUEBRRIEV/FurWolf/internal/transport"
)

type invitation struct {
	Version int
	IP      string
	Info    contact
}
type hostNode struct {
	activity *activity
	remote   string
	mu       sync.Mutex
	pending  *x509.Certificate
	approved *tls.Config
	identity tls.Certificate
	invite   invitation
	server   *http.Server
}
type readerNode struct {
	session transport.Session
	invite  invitation
	code    string
}

// RU: Ограничиваем стенд локальной петлёй и частными адресами IPv4.
// EN: Limit the lab to loopback and private IPv4 addresses.
func allowedIP(a netip.Addr) bool {
	return a.Is4() && (a.IsPrivate() || a == netip.MustParseAddr("127.0.0.1"))
}

// RU: Показываем только адреса активных интерфейсов, не опрашивая другие устройства.
// EN: List addresses of active interfaces without probing any devices.
func interfaces() map[string]string {
	result := map[string]string{"127.0.0.1": "Только этот компьютер"}
	all, _ := net.Interfaces()
	for _, iface := range all {
		if iface.Flags&net.FlagUp == 0 {
			continue
		}
		addresses, _ := iface.Addrs()
		for _, address := range addresses {
			prefix, err := netip.ParsePrefix(address.String())
			if err == nil && prefix.Addr().IsPrivate() && prefix.Addr().Is4() {
				result[prefix.Addr().String()] = iface.Name
			}
		}
	}
	return result
}

// RU: Сертификат сервера привязан к одному выбранному IP и действует два часа.
// EN: Bind the temporary server certificate to one IP for two hours.
func lanIdentity(ip netip.Addr) (tls.Certificate, error) {
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	now := time.Now()
	template := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(2 * time.Hour), IPAddresses: []net.IP{ip.AsSlice()}, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, template, template, pub, key)
	if err != nil {
		return tls.Certificate{}, err
	}
	leaf, err := x509.ParseCertificate(der)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}, err
}

// RU: Код на двух экранах связывает конкретное приглашение и ключ получателя.
// EN: Bind the two-screen comparison code to the invitation and the reader key.
func pairCode(inv invitation, leaf *x509.Certificate) string {
	raw, _ := json.Marshal(inv)
	digest := sha256.Sum256(append(raw, leaf.Raw...))
	return fmt.Sprintf("%X-%X-%X", digest[:2], digest[2:4], digest[4:6])
}

// RU: Изменять доступ можно только для показанного на экране запроса.
// EN: Approve only the request displayed on the host screen.
func (h *hostNode) approve(code string) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.pending == nil || h.approved != nil || code != pairCode(h.invite, h.pending) {
		return errors.New("Запрос изменился. Обновите панель.")
	}
	cfg, err := transport.TLSFor(h.identity, h.pending)
	if err != nil {
		return err
	}
	cfg.SessionTicketsDisabled = true
	h.approved = cfg
	return nil
}

// RU: После подтверждения все новые соединения требуют взаимной проверки.
// EN: Require mutual authentication on all new connections after approval.
func (h *hostNode) selectTLS(_ *tls.ClientHelloInfo) (*tls.Config, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.approved, nil
}

// RU: До подтверждения принимаем единственный открытый сертификат без доступа к архиву.
// EN: Before approval accept one public certificate and grant no archive access.
func (h *hostNode) register(w http.ResponseWriter, r *http.Request) {
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 2048))
	leaf, parseErr := x509.ParseCertificate(data)
	if err != nil || parseErr != nil || leaf.IsCA || leaf.PublicKeyAlgorithm != x509.Ed25519 || time.Now().After(leaf.NotAfter) || time.Now().Before(leaf.NotBefore) {
		w.WriteHeader(400)
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.approved != nil || h.pending != nil && !bytes.Equal(h.pending.Raw, data) {
		w.WriteHeader(409)
		return
	}
	h.pending = leaf
	h.remote = r.RemoteAddr
	w.WriteHeader(204)
}

// RU: Старое одностороннее соединение не получает доступа после смены режима TLS.
// EN: Never grant an existing one-way TLS connection access after enrollment.
func (h *hostNode) protect(mux *http.ServeMux) http.Handler {
	// RU: Проверяем цепочку и точный сертификат для каждого запроса данных.
	// EN: Check the chain and exact client leaf on every data request.
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "POST" && r.URL.Path == "/pair" {
			h.register(w, r)
			return
		}
		h.mu.Lock()
		log := h.activity
		ok := h.approved != nil && r.TLS != nil && len(r.TLS.VerifiedChains) > 0 && len(r.TLS.PeerCertificates) == 1 && bytes.Equal(h.pending.Raw, r.TLS.PeerCertificates[0].Raw)
		h.mu.Unlock()
		if !ok {
			w.WriteHeader(403)
			return
		}
		if log != nil {
			log.record(r.RemoteAddr, false)
		}
		mux.ServeHTTP(w, r)
	})
}

// RU: Поднимаем отдельный сервер только для двух проверенных снимков выбранного профиля.
// EN: Start a dedicated server for two verified captures from the selected profile.
func hostEditions(ip, root string, copies []archive.Capture) (*hostNode, error) {
	addr, err := netip.ParseAddr(ip)
	if err != nil || !allowedIP(addr) || len(copies) != 2 || copies[0].Hash == copies[1].Hash {
		return nil, errors.New("Нужны локальный адрес и две разные редакции.")
	}
	identity, err := lanIdentity(addr)
	if err != nil {
		return nil, err
	}
	pub, err := newPublisher(root, []string{root})
	if err != nil {
		return nil, err
	}
	mux := http.NewServeMux()
	l := lab{nodes: []node{{mux: mux}}, clients: []tls.Certificate{identity}, pubs: []*publisher{pub}}
	for _, c := range copies {
		if err = l.announce(0, c, "lighthouse"); err != nil {
			return nil, err
		}
	}
	if err = pub.refresh(); err != nil {
		return nil, err
	}
	mux.Handle("/catalog/", pub)
	ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: addr.AsSlice()})
	if err != nil {
		return nil, err
	}
	info := contact{Port: ln.Addr().(*net.TCPAddr).AddrPort().Port(), Certificate: identity.Leaf.Raw, Publisher: pub.id, Observer: hex.EncodeToString(pub.observer.Public().(ed25519.PublicKey))}
	h := &hostNode{identity: identity, invite: invitation{1, ip, info}}
	cfg := &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{identity}, SessionTicketsDisabled: true, GetConfigForClient: h.selectTLS}
	h.server = transport.ReplicaServer(cfg, h.protect(mux))
	h.server.MaxHeaderBytes = 8192
	go h.server.ServeTLS(ln, "", "")
	return h, nil
}

// RU: Проверяем адрес и самоподписанный сертификат приглашения до первого подключения.
// EN: Validate the invite address and self-signed certificate before connecting.
func enroll(ctx context.Context, raw []byte) (*readerNode, error) {
	var inv invitation
	if len(raw) > 8192 || json.Unmarshal(raw, &inv) != nil || inv.Version != 1 || inv.Info.Port == 0 {
		return nil, errors.New("Неверное приглашение FurWolf.")
	}
	addr, err := netip.ParseAddr(inv.IP)
	if err != nil || !allowedIP(addr) {
		return nil, errors.New("Разрешён только частный IPv4 или локальная петля.")
	}
	cert, err := x509.ParseCertificate(inv.Info.Certificate)
	if err != nil || cert.IsCA || cert.PublicKeyAlgorithm != x509.Ed25519 || cert.VerifyHostname(inv.IP) != nil || cert.CheckSignature(cert.SignatureAlgorithm, cert.RawTBSCertificate, cert.Signature) != nil {
		return nil, errors.New("Сертификат приглашения не подходит.")
	}
	for _, key := range []string{inv.Info.Publisher, inv.Info.Observer} {
		decoded, err := hex.DecodeString(key)
		if err != nil || len(decoded) != ed25519.PublicKeySize {
			return nil, errors.New("Повреждён открытый ключ.")
		}
	}
	client, err := feeds.DemoCert()
	if err != nil {
		return nil, err
	}
	cfg, err := transport.TLSFor(client, cert)
	if err != nil {
		return nil, err
	}
	dst := netip.AddrPortFrom(addr, inv.Info.Port)
	req, err := http.NewRequestWithContext(ctx, "POST", "https://"+dst.String()+"/pair", bytes.NewReader(client.Leaf.Raw))
	if err != nil {
		return nil, err
	}
	tr := &http.Transport{TLSClientConfig: cfg, DisableKeepAlives: true, MaxResponseHeaderBytes: 8192}
	resp, err := tr.RoundTrip(req)
	if err != nil {
		return nil, fmt.Errorf("Нет связи. Проверьте IP, Wi-Fi, часы и доступ через брандмауэр. %w", err)
	}
	resp.Body.Close()
	if resp.StatusCode != 204 {
		return nil, fmt.Errorf("Издатель отклонил запрос (HTTP %d). Создайте новое приглашение.", resp.StatusCode)
	}
	session := transport.Session{Local: client, Peer: transport.Peer{Address: dst, Certificate: cert}}
	return &readerNode{session: session, invite: inv, code: pairCode(inv, client.Leaf)}, nil
}
