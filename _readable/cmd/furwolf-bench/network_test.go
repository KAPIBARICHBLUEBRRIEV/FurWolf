package main

import (
	"bytes"
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
)

// RU: Даже корректное объявление не разрешает перенаправлять запросы на другой адрес.
// EN: Even a well-formed beacon cannot redirect enrollment to another address.
func TestBeaconScope(t *testing.T) {
	prefix := netip.MustParsePrefix("192.168.10.1/24")
	src := netip.MustParseAddr("192.168.10.11")
	inv := invitation{1, src.String(), contact{Port: 41234, Certificate: []byte("fixture")}}
	raw, err := json.Marshal(inv)
	if err != nil {
		t.Fatal(err)
	}
	packet := append([]byte(beaconHeader), raw...)
	item, ok := parseBeacon(packet, src, prefix)
	if !ok || !bytes.Equal(raw, item.raw) {
		t.Fatal("local announcement rejected")
	}
	if _, ok = parseBeacon(packet, prefix.Addr(), prefix); ok {
		t.Fatal("spoofed address")
	}
	if _, ok = parseBeacon(packet, src, netip.MustParsePrefix("10.1.1.2/24")); ok {
		t.Fatal("different network")
	}
	if _, ok = parseBeacon(append(packet, make([]byte, 1401)...), src, prefix); ok {
		t.Fatal("oversize")
	}
	if _, ok = parseBeacon(raw, src, prefix); ok {
		t.Fatal("missing protocol")
	}
}

// RU: Повторное открытие не восстанавливает сетевой доступ. Ошибка не заменяет текущий профиль.
// EN: Reopening never restores network access. Failure preserves the current profile.
func TestRestoreIntegrity(t *testing.T) {
	dir := t.TempDir()
	old := filepath.Join(dir, "FurWolf-session-100", "reader-33")
	if err := os.MkdirAll(old, 0700); err != nil {
		t.Fatal(err)
	}
	versions, err := seedProfile(old)
	if err != nil {
		t.Fatal(err)
	}
	c := center{folder: filepath.Join(dir, "FurWolf-session-200")}
	id := "FurWolf-session-100/reader-33"
	if err = c.restore(id); err != nil {
		t.Fatal(err)
	}
	if !c.diag.Restored || c.diag.Received || c.host != nil || c.reader != nil || c.mobile != nil || len(c.copies) != 2 {
		t.Fatal("unexpected restored state")
	}
	if c.restore("../"+id) == nil {
		t.Fatal("external path accepted")
	}
	hash := versions[0].Hash
	path := filepath.Join(old, "objects", hash[:2], hash)
	if err = os.Chmod(path, 0600); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(path, []byte("altered"), 0600); err != nil {
		t.Fatal(err)
	}
	c.profile = "previous"
	if c.restore(id) == nil || c.profile != "previous" {
		t.Fatal("corrupt copy accepted")
	}
	if _, err = texts(old, versions); err == nil {
		t.Fatal("damaged body served")
	}
}

// RU: Запросы отображаются локально, экспорт не включает сетевые адреса.
// EN: Display visits locally without exposing addresses in diagnostics.
func TestActivityPrivacy(t *testing.T) {
	c := center{folder: t.TempDir()}
	c.activity.record("192.168.4.5:3333", true)
	c.activity.record("192.168.4.5:3334", true)
	c.activity.record("192.168.4.6:1234", false)
	visits, peer, guest := c.activity.snapshot()
	if len(visits) != 2 || peer != 1 || guest != 2 {
		t.Fatal(visits, peer, guest)
	}
	if err := c.report(); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(c.folder, "diagnostics.json"))
	if err != nil || bytes.Contains(raw, []byte("192.168")) || c.diag.GuestReads != 2 || c.diag.PeerRequests != 1 {
		t.Fatal("unsafe or incomplete export")
	}
}
