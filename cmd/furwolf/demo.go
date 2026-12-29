package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"time"

	"github.com/KAPIBARICHBLUEBRRIEV/FurWolf/internal/archive"
	"github.com/KAPIBARICHBLUEBRRIEV/FurWolf/internal/federation"
	"github.com/KAPIBARICHBLUEBRRIEV/FurWolf/internal/storage"
	"github.com/KAPIBARICHBLUEBRRIEV/FurWolf/internal/transport"
	"github.com/KAPIBARICHBLUEBRRIEV/FurWolf/internal/trust"
)

const demoURL = "https://archive.example/lighthouse"

// RU: demoCert создаёт одноразовую пару для взаимного TLS на локальном интерфейсе.
// EN: demoCert creates an ephemeral mutual TLS identity for loopback only.
func demoCert() (tls.Certificate, error) {
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	now := time.Now()
	t := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(24 * time.Hour), IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}}
	der, err := x509.CreateCertificate(rand.Reader, t, t, pub, key)
	if err != nil {
		return tls.Certificate{}, err
	}
	leaf, err := x509.ParseCertificate(der)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}, err
}

// RU: demoFeed создаёт две редакции на временном узле, отдельном от профиля читателя.
// EN: demoFeed creates two revisions on a temporary node separate from the reader.
func demoFeed(dir, readerRoot string) (federation.Subscription, *http.Server, error) {
	var sub federation.Subscription
	host := filepath.Join(dir, "source")
	for _, path := range []string{host, readerRoot} {
		if err := os.MkdirAll(path, 0700); err != nil {
			return sub, nil, err
		}
	}
	server, err := demoCert()
	if err != nil {
		return sub, nil, err
	}
	client, err := demoCert()
	if err != nil {
		return sub, nil, err
	}
	observer, sign, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return sub, nil, err
	}
	publisher, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return sub, nil, err
	}
	pub := hex.EncodeToString(publisher)
	for _, root := range []string{host, readerRoot} {
		if err := trust.SetGrant(root, hex.EncodeToString(observer), trust.Observation, "local", false); err != nil {
			return sub, nil, err
		}
		if err := trust.SetGrant(root, pub, "publication", "catalog-v1", false); err != nil {
			return sub, nil, err
		}
	}
	var pages [][]byte
	var head federation.Head
	mux := http.NewServeMux()
	now := time.Now()
	for i, excerpt := range []string{"Старый маяк на холме", "Новый маяк в гавани"} {
		path := filepath.Join(dir, "note")
		text := excerpt + ".\n"
		if i == 0 {
			text += "В тумане капитан различил зелёный огонь."
		} else {
			text += "Навигация возобновилась в апреле."
		}
		if err := os.WriteFile(path, []byte(text), 0600); err != nil {
			return sub, nil, err
		}
		at := now.Add(time.Duration(i-1) * 24 * time.Hour)
		c, err := archive.Save(host, demoURL, path, at)
		if err != nil {
			return sub, nil, err
		}
		raw, err := trust.Export(c, true, sign.Seed(), at)
		if err != nil {
			return sub, nil, err
		}
		page, next, err := federation.Publish(host, head, c.ID, raw, excerpt, true, key.Seed(), now)
		if err != nil {
			return sub, nil, err
		}
		pages = append(pages, page)
		head = next
		if err = storage.Keep(host, c.Hash, "local", now, time.Time{}); err != nil {
			return sub, nil, err
		}
		lease, err := storage.ServeLease(host, raw, c.ID, server, client.Leaf)
		if err != nil {
			return sub, nil, err
		}
		mux.Handle("/objects/"+c.Hash, lease.Handler)
	}
	cp, err := federation.Checkpoint(host, pub, pages, key.Seed(), now)
	if err != nil {
		return sub, nil, err
	}
	index, err := federation.Indexer(host, pub, pages, cp)
	if err != nil {
		return sub, nil, err
	}
	mux.Handle("/catalog/", index)
	cfg, err := transport.TLSFor(server, client.Leaf)
	if err != nil {
		return sub, nil, err
	}
	srv := transport.ReplicaServer(cfg, mux)
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return sub, nil, err
	}
	sub.Topic = "Морской архив"
	sub.Source.Publisher = pub
	sub.Source.Session = transport.Session{Local: client, Peer: transport.Peer{Address: netip.MustParseAddrPort(listener.Addr().String()), Certificate: server.Leaf}}
	// RU: Запускаем только демонстрационный узел на обратной петле.
	// EN: Start only the loopback demonstration node.
	go srv.ServeTLS(listener, "", "")
	return sub, srv, nil
}
