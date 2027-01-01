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
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"time"

	"github.com/KAPIBARICHBLUEBRRIEV/FurWolf/internal/archive"
	"github.com/KAPIBARICHBLUEBRRIEV/FurWolf/internal/federation"
	"github.com/KAPIBARICHBLUEBRRIEV/FurWolf/internal/feeds"
	"github.com/KAPIBARICHBLUEBRRIEV/FurWolf/internal/transport"
	"github.com/KAPIBARICHBLUEBRRIEV/FurWolf/internal/trust"
)

const rehearsalStand = "loopback-abc-v1"
const rehearsalURL = "https://bench.example/abc"

type contact struct {
	RunID               string
	Port                uint16
	Certificate         []byte
	Publisher, Observer string
}
type receipt struct {
	Stand, RunID, Role         string
	Published, Verified, Bytes int
}
type summary struct {
	Stand, RunID string
	Roles        []receipt
}

// RU: Ограничиваем пример двумя заведомо разными редакциями одного адреса.
// EN: Restrict the exercise to two distinct revisions of one synthetic URL.
func fixture(version int) string {
	return fmt.Sprintf("lighthouse edition %d\n", version)
}

// RU: Публикуем готовое сообщение одним переименованием внутри каталога роли.
// EN: Publish a completed message by renaming it within the role directory.
func post(dir, role, name string, value any) error {
	raw, err := json.Marshal(value)
	if err != nil {
		return err
	}
	path := filepath.Join(dir, role, name)
	if err = os.WriteFile(path+".part", raw, 0600); err != nil {
		return err
	}
	return os.Rename(path+".part", path)
}

// RU: Читаем ограниченное сообщение без лишних полей и повторных ключей.
// EN: Read bounded canonical messages without extra fields or duplicate keys.
func readMessage(path string, value any) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, 8193))
	if err != nil || len(raw) > 8192 || json.Unmarshal(raw, value) != nil {
		return errors.New("invalid rehearsal message")
	}
	expected, err := json.Marshal(value)
	if err != nil || !bytes.Equal(raw, expected) {
		return errors.New("unexpected rehearsal fields or encoding")
	}
	return nil
}

// RU: Ожидаем только отсутствующий файл, отказываясь от повреждённого сообщения сразу.
// EN: Wait only for a missing file, rejecting malformed messages immediately.
func awaitMessage(ctx context.Context, dir, role, name string, value any) error {
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for {
		if _, err := os.Lstat(filepath.Join(dir, "STOP")); !os.IsNotExist(err) {
			return errors.New("exercise stopped")
		}
		err := readMessage(filepath.Join(dir, role, name), value)
		if !os.IsNotExist(err) {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}

// RU: Отчёт содержит только фиксированную схему, случайный номер и счётчики.
// EN: Only a fixed schema, a random identifier and counts may enter a receipt.
func (r receipt) valid(id, role string) bool {
	raw, err := hex.DecodeString(id)
	if err != nil || len(raw) != 16 || hex.EncodeToString(raw) != id || r.Stand != rehearsalStand || r.Role != role || r.RunID != id {
		return false
	}
	if r.Bytes != len(fixture(1))+len(fixture(2)) {
		return false
	}
	switch role {
	case "A":
		return r.Published == 2 && r.Verified == 0
	case "B":
		return r.Published == 2 && r.Verified == 2
	case "C":
		return r.Published == 0 && r.Verified == 2
	}
	return false
}

// RU: Собираем роли по фиксированным путям и запрещаем перезапись прошлой сводки.
// EN: Load fixed role paths and refuse to overwrite a previous summary.
func merge(dir, out string) error {
	var id string
	if err := readMessage(filepath.Join(dir, "A", "run.json"), &id); err != nil {
		return err
	}
	result := summary{Stand: rehearsalStand, RunID: id}
	for _, role := range []string{"A", "B", "C"} {
		var r receipt
		if err := readMessage(filepath.Join(dir, role, "report.json"), &r); err != nil {
			return err
		}
		if !r.valid(id, role) {
			return fmt.Errorf("inconsistent report for %s", role)
		}
		result.Roles = append(result.Roles, r)
	}
	f, err := os.OpenFile(out, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	enc := json.NewEncoder(f)
	enc.SetIndent("", "  ")
	err = enc.Encode(result)
	closed := f.Close()
	if err != nil || closed != nil {
		os.Remove(out)
		return errors.Join(err, closed)
	}
	return nil
}

// RU: Открываем узел для одного следующего читателя и объявляем только синтетические данные.
// EN: Serve just the next reader and advertise only the synthetic fixtures.
func provide(ctx context.Context, dir, root string, r *receipt, client tls.Certificate, copies []archive.Capture) error {
	next := "B"
	if r.Role == "B" {
		next = "C"
	}
	var hello contact
	if err := awaitMessage(ctx, dir, next, "client.json", &hello); err != nil {
		return err
	}
	if hello.RunID != r.RunID {
		return errors.New("different reader run")
	}
	leaf, err := x509.ParseCertificate(hello.Certificate)
	if err != nil {
		return err
	}
	n, err := serve(root, nil, []tls.Certificate{{Leaf: leaf}}, false)
	if err != nil {
		return err
	}
	defer n.server.Close()
	pub, err := newPublisher(root, []string{root})
	if err != nil {
		return err
	}
	l := lab{nodes: []node{n}, clients: []tls.Certificate{client}, pubs: []*publisher{pub}}
	for _, capture := range copies {
		if err = l.announce(0, capture, "lighthouse"); err != nil {
			return err
		}
		r.Published++
	}
	if err = pub.refresh(); err != nil {
		return err
	}
	n.mux.Handle("/catalog/", pub)
	peer := n.session.Peer
	info := contact{RunID: r.RunID, Port: peer.Address.Port(), Certificate: peer.Certificate.Raw, Publisher: pub.id, Observer: hex.EncodeToString(pub.observer.Public().(ed25519.PublicKey))}
	if err = post(dir, r.Role, "contact.json", info); err != nil {
		return err
	}
	var ack string
	if err = awaitMessage(ctx, dir, next, "received.json", &ack); err != nil {
		return err
	}
	if ack != r.RunID {
		return errors.New("different receipt run")
	}
	return n.server.Close()
}

// RU: По фразе и точному адресу находим две версии, сверяем подписи, хеши и байты.
// EN: Find two revisions by phrase and exact URL, checking signatures, hashes and bytes.
func receive(ctx context.Context, dir, root, from string, r *receipt, client tls.Certificate) ([]archive.Capture, error) {
	hello := contact{RunID: r.RunID, Certificate: client.Leaf.Raw}
	if err := post(dir, r.Role, "client.json", hello); err != nil {
		return nil, err
	}
	var info contact
	if err := awaitMessage(ctx, dir, from, "contact.json", &info); err != nil {
		return nil, err
	}
	if info.RunID != r.RunID || info.Port == 0 {
		return nil, errors.New("invalid contact")
	}
	leaf, err := x509.ParseCertificate(info.Certificate)
	if err != nil {
		return nil, err
	}
	addr := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), info.Port)
	session := transport.Session{Local: client, Peer: transport.Peer{Address: addr, Certificate: leaf}}
	copies, err := fetchEditions(ctx, root, info, session, r)
	if err != nil {
		return nil, err
	}
	return copies, post(dir, r.Role, "received.json", r.RunID)
}

// RU: Проверяем подписанные результаты обоих запросов и сохраняем только эталонные редакции.
// EN: Validate both signed lookups and store only the expected fixture revisions.
func fetchEditions(ctx context.Context, root string, info contact, session transport.Session, r *receipt) ([]archive.Capture, error) {
	if err := trust.SetGrant(root, info.Publisher, "publication", "catalog-v1", false); err != nil {
		return nil, err
	}
	if err := trust.SetGrant(root, info.Observer, trust.Observation, "local", false); err != nil {
		return nil, err
	}
	sub := federation.Subscription{Topic: "abc", Source: federation.Source{Publisher: info.Publisher, Session: session}}
	opts := federation.Options{Topics: []string{"abc"}, Remote: true, Budget: 1 << 20}
	found := map[string]bool{}
	var copies []archive.Capture
	for _, q := range []federation.Query{{Text: "lighthouse"}, {URL: rehearsalURL, Text: "lighthouse"}} {
		hits, err := federation.Lookup(ctx, root, q, []federation.Subscription{sub}, opts)
		if err != nil {
			return nil, err
		}
		if hits.Incomplete || len(hits.Hits) != 2 {
			return nil, errors.New("incomplete discovery")
		}
		for _, hit := range hits.Hits {
			if hit.Source != rehearsalURL || len(hit.Publishers) != 1 || hit.Publishers[0] != info.Publisher {
				return nil, errors.New("unexpected source")
			}
			if q.URL == "" {
				found[hit.Hash] = true
				continue
			}
			if !found[hit.Hash] {
				return nil, errors.New("revision mismatch")
			}
			delete(found, hit.Hash)
			body, err := session.Open(ctx, hit.Hash)
			if err != nil {
				return nil, err
			}
			data, err := io.ReadAll(io.LimitReader(body, 1024))
			body.Close()
			if err != nil {
				return nil, err
			}
			if int64(len(data)) != hit.Size || fmt.Sprintf("%x", sha256.Sum256(data)) != hit.Hash || (string(data) != fixture(1) && string(data) != fixture(2)) {
				return nil, errors.New("invalid replica")
			}
			at, err := time.Parse(time.RFC3339Nano, hit.Time)
			if err != nil {
				return nil, err
			}
			c, err := archive.SaveReader(root, rehearsalURL, bytes.NewReader(data), at)
			if err != nil {
				return nil, err
			}
			copies = append(copies, c)
			r.Verified++
			r.Bytes += len(data)
		}
	}
	return copies, nil
}

// RU: Каждая роль использует собственные временные ключи и профиль. C ждёт остановки A.
// EN: Each role owns ephemeral credentials and storage. C waits for A to shut down.
func operate(ctx context.Context, role, dir string) error {
	if role != "A" && role != "B" && role != "C" {
		return errors.New("expected A, B or C")
	}
	r := receipt{Role: role, Stand: rehearsalStand}
	if role == "A" {
		if err := os.Mkdir(dir, 0700); err != nil {
			return err
		}
	}
	if err := os.Mkdir(filepath.Join(dir, role), 0700); err != nil {
		return err
	}
	if role == "A" {
		var raw [16]byte
		if _, err := rand.Read(raw[:]); err != nil {
			return err
		}
		r.RunID = hex.EncodeToString(raw[:])
		if err := post(dir, "A", "run.json", r.RunID); err != nil {
			return err
		}
		fmt.Println("A ready", r.RunID)
	} else if err := awaitMessage(ctx, dir, "A", "run.json", &r.RunID); err != nil {
		return err
	}
	if role == "C" {
		var stopped receipt
		if err := awaitMessage(ctx, dir, "A", "report.json", &stopped); err != nil {
			return err
		}
		if !stopped.valid(r.RunID, "A") {
			return errors.New("invalid stop receipt")
		}
	}
	root, err := os.MkdirTemp("", "furwolf-abc-"+role+"-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(root)
	client, err := feeds.DemoCert()
	if err != nil {
		return err
	}
	var copies []archive.Capture
	if role == "A" {
		for v := 1; v <= 2; v++ {
			data := []byte(fixture(v))
			c, err := archive.SaveReader(root, rehearsalURL, bytes.NewReader(data), time.Now().Add(time.Duration(v-2)*time.Hour))
			if err != nil {
				return err
			}
			copies = append(copies, c)
			r.Bytes += len(data)
		}
	} else {
		from := "A"
		if role == "C" {
			from = "B"
		}
		copies, err = receive(ctx, dir, root, from, &r, client)
		if err != nil {
			return err
		}
	}
	if role != "C" {
		if err = provide(ctx, dir, root, &r, client, copies); err != nil {
			return err
		}
	}
	if !r.valid(r.RunID, role) {
		return errors.New("invalid final counts")
	}
	return post(dir, role, "report.json", r)
}

// RU: Запускаем три процесса тем же исполняемым файлом и отменяем остальные при сбое.
// EN: Launch three copies of the executable and cancel siblings on failure.
func rehearse(ctx context.Context, dir string) error {
	if _, err := os.Lstat(dir); !os.IsNotExist(err) {
		return errors.New("use a new rehearsal directory")
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(ctx)
	done := make(chan error, 3)
	active := 0
	// RU: При ошибке ждём завершения всех запущенных ролей перед возвратом.
	// EN: On failure, wait for all started roles before returning.
	defer func() {
		cancel()
		for active > 0 {
			<-done
			active--
		}
	}()
	for _, role := range []string{"A", "B", "C"} {
		cmd := exec.CommandContext(ctx, exe, "--role", role, dir)
		cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
		cmd.WaitDelay = 5 * time.Second
		// RU: Даём ролям время убрать временные профили перед принудительной остановкой.
		// EN: Give roles time to clean temporary profiles before forced termination.
		cmd.Cancel = func() error {
			stop, err := os.OpenFile(filepath.Join(dir, "STOP"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
			if os.IsExist(err) {
				return nil
			}
			if err != nil {
				return err
			}
			return stop.Close()
		}
		if err = cmd.Start(); err != nil {
			return err
		}
		active++
		// RU: Возвращаем статус дочернего процесса даже при отмене.
		// EN: Reap each child even if its context is cancelled.
		go func() { done <- cmd.Wait() }()
		if role == "A" {
			for {
				if _, err = os.Stat(filepath.Join(dir, "A", "run.json")); err == nil {
					break
				}
				select {
				case err = <-done:
					active--
					return fmt.Errorf("A startup failed: %w", err)
				case <-ctx.Done():
					return ctx.Err()
				case <-time.After(50 * time.Millisecond):
				}
			}
		}
	}
	for active > 0 {
		active--
		if err = <-done; err != nil {
			return err
		}
	}
	return merge(dir, filepath.Join(dir, "summary.json"))
}

// RU: Команды репетиции ограничены пятью минутами и не принимают сетевых адресов.
// EN: Bound the exercise to five minutes and accept no network endpoints.
func operatorCommand(args []string) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	switch {
	case len(args) == 2 && args[0] == "--rehearse":
		return rehearse(ctx, args[1])
	case len(args) == 3 && args[0] == "--role":
		return operate(ctx, args[1], args[2])
	case len(args) == 3 && args[0] == "--merge":
		return merge(args[1], args[2])
	}
	return errors.New("expected --rehearse NEW_DIR | --role A|B|C DIR | --merge DIR NEW_FILE")
}
