package tests

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/KAPIBARICHBLUEBRRIEV/FurWolf/internal/archive"
	"github.com/KAPIBARICHBLUEBRRIEV/FurWolf/internal/backup"
	"github.com/KAPIBARICHBLUEBRRIEV/FurWolf/internal/federation"
	"github.com/KAPIBARICHBLUEBRRIEV/FurWolf/internal/search"
	"github.com/KAPIBARICHBLUEBRRIEV/FurWolf/internal/trust"
)

// RU: Уничтожаем исходный тестовый профиль, затем проверяем историю, отзыв и невозможность отката ленты.
// EN: Delete the fixture profile and check history, revocation and feed rollback resistance after restore.
func TestRecovery(t *testing.T) {
	dir := t.TempDir()
	root := filepath.Join(dir, "source")
	file := filepath.Join(dir, "backup.zip")
	restored := filepath.Join(dir, "restored")
	at := time.Now()
	author := bytes.Repeat([]byte{3}, 32)
	observer := bytes.Repeat([]byte{4}, 32)
	pub := publicKey(author)
	old, err := archive.SaveReader(root, "source", strings.NewReader("маяк"), at)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = archive.SaveReader(root, "source", strings.NewReader("вторая версия"), at.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if err = trust.SetGrant(root, pub, "publication", "catalog-v1", false); err != nil {
		t.Fatal(err)
	}
	if err = trust.SetGrant(root, publicKey(observer), trust.Observation, "local", false); err != nil {
		t.Fatal(err)
	}
	bundle, err := trust.Export(old, true, observer, at)
	if err != nil {
		t.Fatal(err)
	}
	page, _, err := federation.Publish(root, federation.Head{}, old.ID, bundle, "маяк", true, author, at)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = federation.Apply(root, pub, page); err != nil {
		t.Fatal(err)
	}
	if federation.ApplyWithdrawal(root, pub, page) == nil {
		t.Fatal("publication accepted as withdrawal")
	}
	removal, err := federation.PrepareWithdrawal(root, old.ID, author, at)
	if err != nil {
		t.Fatal(err)
	}
	if err = federation.ApplyWithdrawal(root, pub, removal); err != nil {
		t.Fatal(err)
	}
	revoked := publicKey(bytes.Repeat([]byte{8}, 32))
	if err = trust.SetGrant(root, revoked, trust.Observation, "local", true); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(root, "client.key"), []byte("private-secret-marker"), 0600); err != nil {
		t.Fatal(err)
	}
	sum, err := backup.Save(root, file)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = backup.Save(root, file); err == nil {
		t.Fatal("overwrote backup")
	}
	if err = os.RemoveAll(root); err != nil {
		t.Fatal(err)
	}
	if err = backup.Restore(file, sum, restored); err != nil {
		t.Fatal(err)
	}
	if backup.Restore(file, sum, restored) == nil {
		t.Fatal("overwrote destination")
	}
	if trust.SetGrant(restored, revoked, trust.Observation, "local", false) == nil {
		t.Fatal("revoked grant reactivated")
	}
	if _, err = federation.Apply(restored, pub, page); !errors.Is(err, federation.ErrSequence) {
		t.Fatal(err)
	}
	if err = federation.ApplyWithdrawal(restored, pub, removal); err != nil {
		t.Fatal(err)
	}
	if _, err = federation.PrepareWithdrawal(restored, old.ID, author, at); err == nil {
		t.Fatal("listing reappeared")
	}
	history, err := archive.History(restored, "source", "")
	if err != nil || len(history) != 2 || history[1].ID != old.ID {
		t.Fatal(history, err)
	}
	rows, err := search.Find(restored, search.Filter{Text: "маяк"})
	if err != nil || len(rows) != 1 || !rows[0].Available {
		t.Fatal(rows, err)
	}
	raw, err := os.ReadFile(file)
	if err != nil || bytes.Contains(raw, []byte("private-secret-marker")) {
		t.Fatal("unexpected backup content")
	}
	raw[len(raw)/2] ^= 1
	if err = os.WriteFile(file, raw, 0600); err != nil {
		t.Fatal(err)
	}
	if backup.Restore(file, sum, root) == nil {
		t.Fatal("accepted damaged ZIP")
	}
	if _, err = os.Stat(root); !os.IsNotExist(err) {
		t.Fatal("partial restore")
	}
}

// RU: Не выпускаем резервную копию при повреждении зарегистрированного объекта.
// EN: Do not publish a backup containing a damaged registered object.
func TestDamagedObjectBackup(t *testing.T) {
	root := t.TempDir()
	c, err := archive.SaveReader(root, "test", strings.NewReader("abc"), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(root, "objects", c.Hash[:2], c.Hash), []byte("bad"), 0600); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "bad.zip")
	if _, err = backup.Save(root, path); err == nil {
		t.Fatal("accepted damaged object")
	}
	if _, err = os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("partial archive")
	}
}
