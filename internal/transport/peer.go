package transport

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

// RU: Peer описывает заранее разрешённого участника закрытого опыта.
// EN: Peer describes a preauthorized participant in the private experiment.
type Peer struct {
	Address     netip.AddrPort
	Certificate *x509.Certificate
}

// RU: TLSFor ограничивает доверие заданным сертификатом и сохраняет стандартную проверку TLS.
// EN: TLSFor restricts trust to one certificate while retaining normal TLS verification.
func TLSFor(local tls.Certificate, remote *x509.Certificate) (*tls.Config, error) {
	if len(local.Certificate) == 0 || local.PrivateKey == nil || remote == nil || len(remote.Raw) == 0 {
		return nil, errors.New("missing peer credentials")
	}
	roots := x509.NewCertPool()
	roots.AddCert(remote)
	cfg := &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{local}, RootCAs: roots, ClientCAs: roots, ClientAuth: tls.RequireAndVerifyClientCert}
	// RU: Даже если сертификат допускает выпуск других, принимаем только указанного участника.
	// EN: Accept only the configured leaf even if the certificate can issue other certificates.
	cfg.VerifyConnection = func(s tls.ConnectionState) error {
		if len(s.PeerCertificates) != 1 || !bytes.Equal(s.PeerCertificates[0].Raw, remote.Raw) {
			return errors.New("unexpected peer certificate")
		}
		return nil
	}
	return cfg, nil
}

type Session struct {
	Peer  Peer
	Local tls.Certificate
}

// RU: Open запрашивает один объект по защищённому соединению без DNS, прокси и переходов.
// EN: Open requests one object over authenticated TLS without DNS, proxies or redirects.
func (s Session) Open(ctx context.Context, digest string) (io.ReadCloser, error) {
	return s.request(ctx, digest, nil)
}

// RU: Challenge передаёт случайное значение, не раскрывая ожидаемый ответ.
// EN: Challenge sends a fresh value without disclosing the expected response.
func (s Session) Challenge(ctx context.Context, digest string, nonce [32]byte) (io.ReadCloser, error) {
	return s.request(ctx, digest, nonce[:])
}

// RU: request применяет одни ограничения адреса и TLS к обоим видам чтения.
// EN: request applies the same endpoint and TLS restrictions to both reads.
func (s Session) request(ctx context.Context, digest string, nonce []byte) (io.ReadCloser, error) {
	path := "/objects/"
	if nonce != nil {
		path = "/checks/"
	}
	return s.get(ctx, path+digest, nonce)
}

// RU: Catalog загружает страницу по курсору без передачи поискового текста.
// EN: Catalog retrieves a page by cursor without sending search terms.
func (s Session) Catalog(ctx context.Context, after int64) (io.ReadCloser, error) {
	return s.get(ctx, "/catalog/v1/"+strconv.FormatInt(after, 10), nil)
}

// RU: get использует заданный адрес и сертификаты для всех типов запросов.
// EN: get uses the configured endpoint and certificates for all request types.
func (s Session) get(ctx context.Context, path string, nonce []byte) (io.ReadCloser, error) {
	return s.send(ctx, path, nonce, nil)
}

// RU: Query передаёт явно разрешённый запрос в теле POST, не включая фразу в URL.
// EN: Query sends an explicitly allowed POST body without putting terms in the URL.
func (s Session) Query(ctx context.Context, data []byte) (io.ReadCloser, error) {
	return s.send(ctx, "/catalog/v1/query", nil, data)
}

// RU: send сохраняет привязку сертификата и запрет переадресации для обоих методов.
// EN: send preserves certificate pinning and redirect restrictions for both methods.
func (s Session) send(ctx context.Context, path string, nonce, data []byte) (io.ReadCloser, error) {
	a := s.Peer.Address
	if a.Port() == 0 || (!a.Addr().IsLoopback() && !a.Addr().IsPrivate()) || a.Addr().Zone() != "" {
		return nil, errors.New("expected private lab address")
	}
	cfg, err := TLSFor(s.Local, s.Peer.Certificate)
	if err != nil {
		return nil, err
	}

	method := http.MethodGet
	var body io.Reader
	if data != nil {
		method = http.MethodPost
		body = strings.NewReader(string(data))
	}
	req, err := http.NewRequestWithContext(ctx, method, "https://"+a.String()+path, body)
	if err != nil {
		return nil, err
	}
	if nonce != nil {
		req.Header.Set("FurWolf-Challenge", hex.EncodeToString(nonce))
	}
	return requestPeer(req, cfg)
}

// RU: ReplicaServer создаёт ограниченный сервер без запуска слушателя.
// EN: ReplicaServer constructs a bounded server without binding a listener.
func ReplicaServer(cfg *tls.Config, handler http.Handler) *http.Server {
	return &http.Server{TLSConfig: cfg, Handler: handler, ReadTimeout: 5 * time.Second, WriteTimeout: 15 * time.Second, IdleTimeout: 5 * time.Second, MaxHeaderBytes: 8192}
}
