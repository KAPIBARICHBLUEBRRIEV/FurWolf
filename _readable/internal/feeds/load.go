package feeds

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/netip"
	"os"
	"path/filepath"

	"github.com/KAPIBARICHBLUEBRRIEV/FurWolf/internal/federation"
	"github.com/KAPIBARICHBLUEBRRIEV/FurWolf/internal/transport"
)

type subscriptionConfig struct {
	Topic, Publisher, Address, ServerCert, ClientCert, ClientKey string
}

// RU: Load читает явный список доверенных соединений с диска. Ключи не передаются в браузер.
// EN: Load reads explicit peer settings from disk. Keys never go to the browser.
func Load(path, base string) ([]federation.Subscription, error) {
	if path == "" {
		return nil, nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var configs []subscriptionConfig
	if err = json.Unmarshal(data, &configs); err != nil {
		return nil, err
	}
	var feeds []federation.Subscription
	for _, cfg := range configs {
		key, err := hex.DecodeString(cfg.Publisher)
		if err != nil || len(key) != 32 || cfg.Topic == "" {
			return nil, errors.New("invalid publisher or topic")
		}
		address, err := netip.ParseAddrPort(cfg.Address)
		if err != nil {
			return nil, err
		}
		if base != "" {
			for _, file := range []*string{&cfg.ClientCert, &cfg.ClientKey, &cfg.ServerCert} {
				if !filepath.IsAbs(*file) {
					*file = filepath.Join(base, *file)
				}
			}
		}
		local, err := tls.LoadX509KeyPair(cfg.ClientCert, cfg.ClientKey)
		if err != nil {
			return nil, err
		}
		raw, err := os.ReadFile(cfg.ServerCert)
		if err != nil {
			return nil, err
		}
		block, _ := pem.Decode(raw)
		if block == nil {
			return nil, errors.New("missing server certificate")
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, err
		}
		session := transport.Session{Local: local, Peer: transport.Peer{Address: address, Certificate: cert}}
		feeds = append(feeds, federation.Subscription{Topic: cfg.Topic, Source: federation.Source{Publisher: cfg.Publisher, Session: session}})
	}
	return feeds, nil
}
