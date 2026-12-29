package transport

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net/http"
	"net/netip"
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
	a := s.Peer.Address
	if a.Port() == 0 || (!a.Addr().IsLoopback() && !a.Addr().IsPrivate()) || a.Addr().Zone() != "" {
		return nil, errors.New("expected private lab address")
	}
	cfg, err := TLSFor(s.Local, s.Peer.Certificate)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+a.String()+"/objects/"+digest, nil)
	if err != nil {
		return nil, err
	}
	return requestPeer(req, cfg)
}

// RU: ReplicaServer создаёт ограниченный сервер без запуска слушателя.
// EN: ReplicaServer constructs a bounded server without binding a listener.
func ReplicaServer(cfg *tls.Config, handler http.Handler) *http.Server {
	return &http.Server{TLSConfig: cfg, Handler: handler, ReadTimeout: 5 * time.Second, WriteTimeout: 15 * time.Second, IdleTimeout: 5 * time.Second, MaxHeaderBytes: 8192}
}
