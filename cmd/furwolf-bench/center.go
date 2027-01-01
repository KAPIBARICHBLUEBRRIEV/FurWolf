package main

import (
	"bytes"
	"context"
	"crypto/rand"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"sync"
	"time"

	"github.com/KAPIBARICHBLUEBRRIEV/FurWolf/internal/archive"
	"github.com/KAPIBARICHBLUEBRRIEV/FurWolf/internal/store"
	"github.com/KAPIBARICHBLUEBRRIEV/FurWolf/internal/transport"
	qrcode "github.com/skip2/go-qrcode"
)

//go:embed center.html
var centerHTML string

var panel = template.Must(template.New("center").Parse(centerHTML))

type center struct {
	activity                                      activity
	silence                                       func()
	nearby                                        map[string]candidate
	mu                                            sync.Mutex
	address, key, folder, profile, selected, note string
	copies                                        []archive.Capture
	host                                          *hostNode
	reader                                        *readerNode
	mobile                                        *http.Server
	link                                          string
	diag                                          diagnostic
}
type diagnostic struct {
	Restored                                                 bool
	Searches, Announcements, Found, PeerRequests, GuestReads int
	DownloadMS                                               int64
	Version                                                  string
	Hosted, Paired, Received, MobileStarted                  bool
	Verified, PayloadBytes, Failures                         int
}
type view struct {
	Profiles                             []savedProfile
	Visits                               []visit
	Nearby                               map[string]candidate
	Remote                               string
	Advertising                          bool
	Key, IP, Note, Code, Link            string
	Networks                             map[string]string
	Hosting, Approved, Joining, Received bool
	Texts                                []string
}

// RU: Случайный путь разделяет временные ссылки панели и мобильного просмотра.
// EN: Use distinct random paths for the temporary dashboard and mobile reader.
func secretPath() string {
	var key [24]byte
	rand.Read(key[:])
	return fmt.Sprintf("/%x/", key)
}

// RU: Формируем синтетический архив только по явной команде издателя.
// EN: Build a synthetic archive only on an explicit publisher action.
func seedProfile(root string) ([]archive.Capture, error) {
	var captures []archive.Capture
	for i := 1; i <= 2; i++ {
		c, err := archive.SaveReader(root, rehearsalURL, bytes.NewBufferString(fixture(i)), time.Now().Add(time.Duration(i-2)*time.Hour))
		if err != nil {
			return nil, err
		}
		captures = append(captures, c)
	}
	return captures, nil
}

// RU: Перепроверяем объекты на диске, не подставляя текст генератора при ошибке.
// EN: Verify disk objects again without substituting generated text on failure.
func texts(root string, copies []archive.Capture) ([]string, error) {
	var out []string
	for _, c := range copies {
		f, err := store.Open(root, c.Hash)
		if err != nil {
			return nil, err
		}
		raw, err := io.ReadAll(io.LimitReader(f, 1024))
		f.Close()
		if err != nil || int64(len(raw)) != c.Size || (string(raw) != fixture(1) && string(raw) != fixture(2)) {
			return nil, errors.New("Повреждение тестовой копии.")
		}
		out = append(out, string(raw))
	}
	return out, nil
}

// RU: Гостевой сервер отдаёт только два текста по случайной ссылке без команд панели.
// EN: The guest endpoint serves just the two texts at an unguessable path, with no control routes.
func (c *center) startMobile(ip string) error {
	data, err := texts(c.profile, c.copies)
	if err != nil {
		return err
	}
	if len(data) != 2 || c.mobile != nil {
		return errors.New("Нужны две редакции и свободный гостевой сервер.")
	}
	ln, err := net.Listen("tcp4", ip+":0")
	if err != nil {
		return err
	}
	path := secretPath()
	c.link = "http://" + ln.Addr().String() + path
	// RU: Даже при знании пути разрешаем только чтение изолированного снимка.
	// EN: Even with the link only allow reads of the isolated snapshot.
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" || r.URL.Path != path {
			http.NotFound(w, r)
			return
		}
		c.activity.record(r.RemoteAddr, true)
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		fmt.Fprintf(w, "FurWolf · 11.6.1\n\n%s\n%s", data[0], data[1])
	})
	c.mobile = transport.ReplicaServer(nil, handler)
	c.mobile.MaxHeaderBytes = 8192
	go c.mobile.Serve(ln)
	c.diag.MobileStarted = true
	return nil
}

// RU: Закрываем сетевые порты, сохраняя возможность проверить полученные копии локально.
// EN: Close exposed ports but retain local access to the verified copies.
func (c *center) stop() {
	c.nearby = nil
	if c.silence != nil {
		c.silence()
		c.silence = nil
	}
	if c.host != nil {
		c.host.server.Close()
		c.host = nil
	}
	if c.mobile != nil {
		c.mobile.Close()
		c.mobile = nil
		c.link = ""
	}
	c.reader = nil
}

// RU: Каждая попытка получения использует чистый профиль, который выбирается только после полной проверки.
// EN: Use a clean destination per download and select it only after full verification.
func (c *center) download(ctx context.Context) error {
	root, err := os.MkdirTemp(c.folder, "reader-")
	if err != nil {
		return err
	}
	start := time.Now()
	var outcome receipt
	copies, err := fetchEditions(ctx, root, c.reader.invite.Info, c.reader.session, &outcome)
	if err != nil {
		os.RemoveAll(root)
		return fmt.Errorf("Проверьте разрешение на первом ПК и доступность издателя. %w", err)
	}
	c.profile, c.copies = root, copies
	c.diag.DownloadMS = time.Since(start).Milliseconds()
	c.diag.Received = true
	c.diag.Verified = outcome.Verified
	c.diag.PayloadBytes = outcome.Bytes
	c.reader = nil
	c.note = "Обе редакции проверены и сохранены. Издатель может отключиться."
	return nil
}

// RU: Изменяем состояние только локальными запросами с явным выбором действия.
// EN: Mutate the lab only through explicit local actions.
func (c *center) action(r *http.Request) error {
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	op := r.FormValue("op")
	if op == "host" || op == "mobile" || op == "search" {
		ip := r.FormValue("ip")
		if _, ok := interfaces()[ip]; !ok {
			return errors.New("Сетевой интерфейс недоступен.")
		}
		c.selected = ip
	}
	switch op {
	case "restore":
		return c.restore(r.FormValue("profile"))
	case "advertise":
		if c.host == nil || c.silence != nil || c.host.approved != nil {
			break
		}
		cancel, err := advertise(c.host.invite)
		if err != nil {
			return err
		}
		c.silence = cancel
		c.diag.Announcements++
		c.note = "Приглашение передаётся в выбранную сеть. На втором ПК запустите поиск."
		return nil
	case "quiet":
		if c.silence != nil {
			c.silence()
			c.silence = nil
		}
		c.note = "Объявления остановлены. Файл приглашения по-прежнему действует."
		return nil
	case "search":
		if c.host != nil || c.reader != nil || c.mobile != nil {
			break
		}
		c.diag.Searches++
		results, err := findHosts(c.selected)
		c.nearby = results
		if err != nil {
			return err
		}
		c.diag.Found += len(results)
		c.note = fmt.Sprintf("Найдено издателей — %d. Если список пуст, проверьте интерфейс и объявления или используйте файл.", len(results))
		return nil
	case "select":
		if c.host != nil || c.reader != nil || c.mobile != nil {
			break
		}
		peer, ok := c.nearby[r.FormValue("peer")]
		if !ok || !time.Now().Before(peer.expires) {
			return errors.New("Обновите поиск узлов.")
		}
		return c.connect(ctx, peer.raw)
	case "host":
		if c.host != nil || c.reader != nil {
			break
		}
		if len(c.copies) == 0 {
			root, err := os.MkdirTemp(c.folder, "source-")
			if err != nil {
				return err
			}
			copies, err := seedProfile(root)
			if err != nil {
				return err
			}
			c.profile, c.copies = root, copies
		}
		if _, err := texts(c.profile, c.copies); err != nil {
			return errors.New("Раздача отменена. Повреждённая копия не прошла проверку.")
		}
		h, err := hostEditions(c.selected, c.profile, c.copies)
		if err != nil {
			return err
		}
		h.mu.Lock()
		h.activity = &c.activity
		h.mu.Unlock()
		c.nearby = nil
		c.host = h
		c.diag.Hosted = true
		c.note = "Приглашение готово. Включите объявления или передайте файл."
		return nil
	case "approve":
		if c.host == nil {
			break
		}
		if err := c.host.approve(r.FormValue("code")); err != nil {
			return err
		}
		if c.silence != nil {
			c.silence()
			c.silence = nil
		}
		c.diag.Paired = true
		c.note = "Соединение разрешено. На втором ПК нажмите «Получить редакции»."
		return nil
	case "join":
		if c.host != nil || c.reader != nil || c.mobile != nil {
			break
		}
		f, _, err := r.FormFile("file")
		if err != nil {
			return errors.New("Выберите файл приглашения.")
		}
		defer f.Close()
		raw, err := io.ReadAll(io.LimitReader(f, 8193))
		if err != nil {
			return err
		}
		return c.connect(ctx, raw)
	case "get":
		if c.reader != nil {
			return c.download(ctx)
		}
	case "mobile":
		if c.reader != nil {
			break
		}
		if err := c.startMobile(c.selected); err != nil {
			return err
		}
		c.note = "Гостевая ссылка открывает только два тестовых текста."
		if c.selected == "127.0.0.1" {
			c.note = "Петля 127.0.0.1 доступна только здесь. Для телефона остановите связь и выберите адрес общей сети."
		}
		return nil
	case "stop":
		c.stop()
		c.note = "Связь остановлена. Сохранённые загрузки можно открыть после перезапуска."
		return nil
	}
	return errors.New("Действие недоступно. Обновите страницу.")
}

// RU: Выбранное объявление и файл проходят одинаковое сопряжение.
// EN: Apply the same pairing checks to a selected beacon and a local file.
func (c *center) connect(ctx context.Context, raw []byte) error {
	c.nearby = nil
	reader, err := enroll(ctx, raw)
	if err != nil {
		return err
	}
	c.reader = reader
	c.note = "Обновите панель издателя и сравните коды на обоих экранах."
	return nil
}

// RU: Пишем только разрешённые числовые и логические показатели в отдельный файл сеанса.
// EN: Persist only allowlisted counters and flags to the session report.
func (c *center) report() error {
	_, c.diag.PeerRequests, c.diag.GuestReads = c.activity.snapshot()
	raw, err := json.MarshalIndent(c.diag, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(c.folder, "diagnostics.json"), raw, 0600)
}

// RU: Проверяем точный Host, случайный путь и источник POST. Ответы не кешируются.
// EN: Require the exact host, random path and same-origin POST. Disable response caching.
func (c *center) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Host != c.address {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "same-origin")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; img-src 'self'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	c.mu.Lock()
	defer c.mu.Unlock()
	if r.Method == "POST" && r.URL.Path == c.key {
		if r.Header.Get("Origin") != "http://"+c.address {
			w.WriteHeader(403)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 16384)
		if err := c.action(r); err != nil {
			c.diag.Failures++
			c.note = err.Error()
		}
		if err := c.report(); err != nil {
			c.note += " Не удалось записать отчёт."
		}
		http.Redirect(w, r, c.key, http.StatusSeeOther)
		return
	}
	if r.Method != "GET" {
		w.WriteHeader(405)
		return
	}
	switch r.URL.Path {
	case c.key + "invite":
		if c.host != nil {
			w.Header().Set("Content-Disposition", "attachment; filename=FurWolf-invite.json")
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(c.host.invite)
			return
		}
	case c.key + "report":
		_, c.diag.PeerRequests, c.diag.GuestReads = c.activity.snapshot()
		w.Header().Set("Content-Disposition", "attachment; filename=FurWolf-diagnostics.json")
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(c.diag)
		return
	case c.key + "qr":
		if c.link != "" {
			png, err := qrcode.Encode(c.link, qrcode.Medium, 280)
			if err != nil {
				w.WriteHeader(500)
				return
			}
			w.Header().Set("Content-Type", "image/png")
			w.Write(png)
			return
		}
	case c.key:
		v := view{Key: c.key, IP: c.selected, Note: c.note, Networks: interfaces(), Hosting: c.host != nil, Joining: c.reader != nil, Link: c.link, Received: c.diag.Received || c.diag.Restored, Advertising: c.silence != nil}
		v.Visits, c.diag.PeerRequests, c.diag.GuestReads = c.activity.snapshot()
		if c.host == nil && c.reader == nil && c.mobile == nil {
			v.Profiles = savedProfiles(c.folder)
			v.Nearby = make(map[string]candidate)
			for id, item := range c.nearby {
				if time.Now().Before(item.expires) {
					v.Nearby[id] = item
				}
			}
		}
		if c.host != nil {
			h := c.host
			v.IP = h.invite.IP
			h.mu.Lock()
			if h.pending != nil {
				v.Code = pairCode(h.invite, h.pending)
				v.Remote = h.remote
			}
			v.Approved = h.approved != nil
			h.mu.Unlock()
		}
		if c.reader != nil {
			v.Code = c.reader.code
			v.Remote = c.reader.session.Peer.Address.String()
		}
		var err error
		v.Texts, err = texts(c.profile, c.copies)
		if err != nil {
			v.Note = err.Error()
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		panel.Execute(w, v)
		return
	}
	http.NotFound(w, r)
}

// RU: Открываем только локальную панель. Сеть включается оператором отдельно.
// EN: Launch only the local control panel. Network exposure needs a separate operator action.
func runCenter() error {
	folder, err := os.MkdirTemp(".", "FurWolf-session-")
	if err != nil {
		return err
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return err
	}
	c := &center{address: ln.Addr().String(), folder: folder, key: secretPath(), selected: "127.0.0.1", diag: diagnostic{Version: "lan-11.6.1"}}
	defer c.stop()
	server := transport.ReplicaServer(nil, c)
	server.WriteTimeout = 45 * time.Second
	target := "http://" + c.address + c.key
	fmt.Println(target)
	fmt.Println("Session:", folder, "  Ctrl+C to stop")
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt)
	defer cancel()
	done := make(chan error, 1)
	// RU: Передаём ошибку локального сервера управляющему процессу.
	// EN: Route any panel listener error back to the controller.
	go func() { done <- server.Serve(ln) }()
	if runtime.GOOS == "windows" {
		exec.Command(filepath.Join(os.Getenv("SystemRoot"), "System32", "rundll32.exe"), "url.dll,FileProtocolHandler", target).Run()
	}
	select {
	case <-ctx.Done():
		server.Close()
		c.mu.Lock()
		c.stop()
		c.report()
		c.mu.Unlock()
		return nil
	case err := <-done:
		return err
	}
}
