package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/KAPIBARICHBLUEBRRIEV/FurWolf/internal/archive"
	"github.com/KAPIBARICHBLUEBRRIEV/FurWolf/internal/feeds"
)

// RU: Проверяем сопряжение, изоляцию до подтверждения и передачу через хранителя после отказа.
// EN: Verify enrollment, preapproval isolation and forwarding by the keeper after shutdown.
func TestCenterChain(t *testing.T) {
	root := t.TempDir()
	copies, err := seedProfile(root)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	for range 2 {
		host, err := hostEditions("127.0.0.1", root, copies)
		if err != nil {
			t.Fatal(err)
		}
		defer host.server.Close()
		raw, err := json.Marshal(host.invite)
		if err != nil {
			t.Fatal(err)
		}
		reader, err := enroll(ctx, raw)
		if err != nil {
			t.Fatal(err)
		}
		if body, err := reader.session.Query(ctx, []byte("{}")); err == nil {
			body.Close()
			t.Fatal("unapproved query")
		}
		if body, err := reader.session.Open(ctx, copies[0].Hash); err == nil {
			body.Close()
			t.Fatal("unapproved copy")
		}
		if host.approve("wrong") == nil {
			t.Fatal("wrong code accepted")
		}
		if _, err = enroll(ctx, raw); err == nil {
			t.Fatal("replaced pending peer")
		}
		if err = host.approve(reader.code); err != nil {
			t.Fatal(err)
		}
		stranger := reader.session
		stranger.Local, err = feeds.DemoCert()
		if err != nil {
			t.Fatal(err)
		}
		if body, err := stranger.Open(ctx, copies[0].Hash); err == nil {
			body.Close()
			t.Fatal("foreign certificate accepted")
		}
		receiver := center{folder: t.TempDir(), reader: reader}
		if err = receiver.download(ctx); err != nil {
			t.Fatal(err)
		}
		host.server.Close()
		if receiver.diag.Verified != 2 || receiver.diag.PayloadBytes != 42 {
			t.Fatal(receiver.diag)
		}
		root, copies = receiver.profile, receiver.copies
		data, err := texts(root, copies)
		if err != nil || len(data) != 2 {
			t.Fatal(err, data)
		}
		if err = receiver.report(); err != nil {
			t.Fatal(err)
		}
		log, err := os.ReadFile(filepath.Join(receiver.folder, "diagnostics.json"))
		if err != nil || strings.Contains(string(log), reader.code) || strings.Contains(string(log), "lighthouse") {
			t.Fatal("report disclosure")
		}
	}
}

// RU: Проверяем границы адресации, защиту действий и изоляцию гостевой выдачи.
// EN: Test address policy, dashboard action protection and guest isolation.
func TestCenterAccess(t *testing.T) {
	for _, s := range []string{"0.0.0.0", "::1", "203.0.113.3", "169.254.1.2", "224.0.0.1"} {
		if allowedIP(netip.MustParseAddr(s)) {
			t.Fatal(s)
		}
	}
	if !allowedIP(netip.MustParseAddr("192.168.1.1")) {
		t.Fatal("private address denied")
	}
	c := center{key: secretPath(), address: "127.0.0.1:7891", folder: t.TempDir()}
	for _, host := range []string{c.address, "example.invalid"} {
		req := httptest.NewRequest("POST", "http://"+host+c.key, nil)
		req.Header.Set("Origin", "http://example.invalid")
		w := httptest.NewRecorder()
		c.ServeHTTP(w, req)
		if w.Code != 403 && w.Code != 404 {
			t.Fatal(w.Code)
		}
	}
	var err error
	c.profile = t.TempDir()
	c.copies, err = seedProfile(c.profile)
	if err != nil {
		t.Fatal(err)
	}
	if err = c.startMobile("127.0.0.1"); err != nil {
		t.Fatal(err)
	}
	defer c.stop()
	for _, path := range []string{"", "report", "invite", "../"} {
		resp, err := http.Get(c.link + path)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if (path == "") != (resp.StatusCode == 200) {
			t.Fatal(path, resp.StatusCode)
		}
	}
	other := append([]archive.Capture(nil), c.copies...)
	other[0].Hash = other[1].Hash
	if _, err = hostEditions("127.0.0.1", c.profile, other); err == nil {
		t.Fatal("duplicate edition accepted")
	}
}
