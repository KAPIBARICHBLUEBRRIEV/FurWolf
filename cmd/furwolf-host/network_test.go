package main

import (
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/KAPIBARICHBLUEBRRIEV/FurWolf/internal/feeds"
	"github.com/KAPIBARICHBLUEBRRIEV/FurWolf/internal/trust"
)

// RU: Настраиваем реальный формат подписки и проверяем обе роли при отзыве после поиска.
// EN: Exercise the on-disk subscription format and revoke each role after a successful search.
func TestNetworkGrants(t *testing.T) {
	for _, role := range []string{"publication", "observation"} {
		dir := t.TempDir()
		root := filepath.Join(dir, "reader")
		sub, srv, err := feeds.Demo(dir, root)
		if err != nil {
			t.Fatal(err)
		}
		defer srv.Close()
		peer := sub.Source.Session
		key, err := x509.MarshalPKCS8PrivateKey(peer.Local.PrivateKey)
		if err != nil {
			t.Fatal(err)
		}
		for name, block := range map[string]pem.Block{
			"client.key": {Type: "PRIVATE KEY", Bytes: key},
			"client.pem": {Type: "CERTIFICATE", Bytes: peer.Local.Certificate[0]},
			"server.pem": {Type: "CERTIFICATE", Bytes: peer.Peer.Certificate.Raw},
		} {
			if err = os.WriteFile(filepath.Join(root, name), pem.EncodeToMemory(&block), 0600); err != nil {
				t.Fatal(err)
			}
		}
		config, err := json.Marshal([]map[string]string{{
			"Topic": sub.Topic, "Publisher": sub.Source.Publisher, "Address": peer.Peer.Address.String(),
			"ServerCert": "server.pem", "ClientCert": "client.pem", "ClientKey": "client.key",
		}})
		if err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(filepath.Join(root, "subscriptions.json"), config, 0600); err != nil {
			t.Fatal(err)
		}
		var s session
		result := s.lookup(root, request{Value: feeds.DemoURL, Phrase: "зелёный огонь", Deep: true, Remote: role == "publication"})
		if result.Error != "" || len(result.Rows) != 1 || result.Incomplete {
			t.Fatal(result)
		}
		id := result.Rows[0].ID
		h := s.hits[id]
		pub := sub.Source.Publisher
		observer := result.Sources[id].Signers[pub]
		if observer == "" || !strings.Contains(h.Excerpt, "капитан") || !authorized(root, h) {
			t.Fatal("missing verified peer text")
		}
		raw, err := json.Marshal(result)
		if err != nil || strings.Contains(string(raw), "капитан") {
			t.Fatal("response contains full text")
		}
		if role == "publication" {
			err = trust.SetGrant(root, pub, role, "catalog-v1", true)
		} else {
			err = trust.SetGrant(root, observer, role, "local", true)
		}
		if err != nil {
			t.Fatal(err)
		}
		if authorized(root, h) || s.preview(root, id).Error == "" {
			t.Fatal("revoked source accepted")
		}
	}
}

// RU: Отсутствующие подписки и запросы вне текущей сессии не должны открывать доступ к объектам.
// EN: Missing feeds and out-of-session IDs never grant object access.
func TestNetworkIsolation(t *testing.T) {
	root := t.TempDir()
	var s session
	if s.lookup(root, request{Value: "маяк"}).Error == "" {
		t.Fatal("unexpected automatic fallback")
	}
	result := s.lookup(root, request{Value: feeds.DemoURL, Demo: true})
	if len(result.Rows) != 2 || s.preview(root, result.Rows[0].ID).Error == "" {
		t.Fatal("catalog-only page opened")
	}
	if s.preview(root, "unknown").Error == "" {
		t.Fatal("unknown ID accepted")
	}
	files, err := os.ReadDir(root)
	if err != nil || len(files) > 0 {
		t.Fatal("demo modified real profile")
	}
}
