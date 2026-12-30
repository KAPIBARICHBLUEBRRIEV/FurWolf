package web

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/KAPIBARICHBLUEBRRIEV/FurWolf/internal/archive"
	"github.com/KAPIBARICHBLUEBRRIEV/FurWolf/internal/backup"
)

const origin = "https://archive.example"
const article = origin + "/news"

type fixture struct{ *httptest.Server }

// RU: Только внутри теста направляем разрешённый домен на локальный сервер с тестовым сертификатом.
// EN: Route the public hostname to a local TLS fixture exclusively inside this test.
func (f fixture) RoundTrip(req *http.Request) (*http.Response, error) {
	local := req.Clone(req.Context())
	local.URL.Host = f.Listener.Addr().String()
	return f.Client().Transport.RoundTrip(local)
}

// RU: Получаем две редакции и 404, выключаем сервер и проверяем старый текст и стиль.
// EN: Capture two versions and a 404, stop the server and verify historical text and CSS.
func TestOfflineWeb(t *testing.T) {
	var state atomic.Int32
	const old = `<link rel="stylesheet" href="/news.css"><p>Wolf archive</p><img src="/pixel.gif">`
	const modified = "Mon, 02 Jan 2006 15:04:05 GMT"
	// RU: Имитируем изменение, повторную проверку и удаление публикации.
	// EN: Simulate an edit, revalidation and deletion.
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Cookie") != "" || r.Header.Get("Authorization") != "" {
			t.Error("session leaked")
		}
		w.Header().Set("X-Private", "hidden-value")
		w.Header().Set("Cache-Control", "no-cache")
		if r.URL.Path == "/pixel.gif" {
			w.Header().Set("Content-Type", "image/gif")
			data, _ := base64.StdEncoding.DecodeString("R0lGODlhAQABAIAAAAAAAP///ywAAAAAAQABAAACAUwAOw==")
			w.Write(data)
			return
		}
		if r.URL.Path == "/news.css" {
			w.Header().Set("Content-Type", "text/css")
			fmt.Fprint(w, "p {color: rgb(1, 2, 3)}")
			return
		}
		w.Header().Set("Content-Type", "text/html")
		w.Header().Set("Last-Modified", modified)
		switch state.Load() {
		case 0:
			fmt.Fprint(w, old)
		case 1:
			if r.Header.Get("If-Modified-Since") == modified {
				w.WriteHeader(304)
				return
			}
			fmt.Fprint(w, "<p>Second edition</p>")
		default:
			http.Error(w, "hidden-value", 404)
		}
	}))
	defer server.Close()
	root := t.TempDir()
	// RU: Используем один и тот же URL для всех обращений.
	// EN: Use the same URL for every request.
	save := func() (Result, error) { return capture(t.Context(), fixture{server}, root, origin, article) }
	first, err := save()
	if err != nil {
		t.Fatal(err)
	}
	state.Store(1)
	second, err := save()
	if err != nil || second.ID == first.ID {
		t.Fatal(second, err)
	}
	same, err := save()
	if err != nil || !same.Unchanged || same.ID != second.ID {
		t.Fatal(same, err)
	}
	state.Store(2)
	if _, err = save(); err == nil || err.Error() != "page HTTP 404" {
		t.Fatal(err)
	}
	server.Close()
	snapshot := filepath.Join(t.TempDir(), "web.zip")
	sum, err := backup.Save(root, snapshot)
	if err != nil {
		t.Fatal(err)
	}
	root = filepath.Join(t.TempDir(), "restored")
	if err = backup.Restore(snapshot, sum, root); err != nil {
		t.Fatal(err)
	}
	history, err := archive.History(root, article, "")
	if err != nil || len(history) != 2 || history[1].ID != first.ID {
		t.Fatal(history, err)
	}
	f, err := archive.Read(root, first.ID)
	if err != nil {
		t.Fatal(err)
	}
	data, err := io.ReadAll(f)
	f.Close()
	if err != nil || string(data) != old {
		t.Fatal(err, string(data))
	}
	output := filepath.Join(root, "first.wacz")
	if path := os.Getenv("FURWOLF_TEST_WACZ"); path != "" {
		output = path
	}
	if err = Export(root, first.ID, output); err != nil {
		t.Fatal(err)
	}
	if Export(root, first.ID, output) == nil {
		t.Fatal("overwrote existing file")
	}
	z, err := zip.OpenReader(output)
	if err != nil {
		t.Fatal(err)
	}
	defer z.Close()
	file, err := z.Open("archive/data.warc.gz")
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	gz, err := gzip.NewReader(file)
	if err != nil {
		t.Fatal(err)
	}
	defer gz.Close()
	records, err := io.ReadAll(gz)
	if err != nil || !bytes.Contains(records, data) || !bytes.Contains(records, []byte("rgb(1, 2, 3)")) || bytes.Contains(records, []byte("hidden-value")) {
		t.Fatal("incorrect WARC", err)
	}
}

// RU: Проверяем, что запрещённый дочерний ресурс не оставляет даже частичного снимка.
// EN: Confirm a forbidden subresource leaves no partial snapshot.
func TestRefusals(t *testing.T) {
	root := t.TempDir()
	for _, ip := range []string{"127.0.0.1", "10.0.0.1", "100.64.0.1", "169.254.169.254", "::1", "::ffff:127.0.0.1"} {
		if public(netip.MustParseAddr(ip)) {
			t.Fatal(ip)
		}
	}
	for _, raw := range []string{article + "?secret=value", article + "#", article + "/token", origin + "@other.example/news", "https://user@archive.example/news", "https://archive.example:443/news"} {
		if allowed(origin, raw) {
			t.Fatal(raw)
		}
	}
	for _, pair := range [][2]string{{"Cache-Control", "private"}, {"Cache-Control", "no-store"}, {"Vary", "Cookie"}, {"Set-Cookie", "hidden-value"}, {"Authorization", "hidden-value"}} {
		// RU: Добавляем запрет только ко второму ответу.
		// EN: Apply the restriction only to the second response.
		server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/news" {
				w.Header().Set("Content-Type", "text/html")
				fmt.Fprint(w, `<img src="/photo">`)
				return
			}
			w.Header().Set("Content-Type", "image/png")
			w.Header().Add("Cache-Control", "public")
			w.Header().Add(pair[0], pair[1])
			fmt.Fprint(w, "hidden-value")
		}))
		_, err := capture(t.Context(), fixture{server}, root, origin, article)
		server.Close()
		if err == nil || strings.Contains(err.Error(), "hidden-value") {
			t.Fatal(pair, err)
		}
	}
	// RU: Проверяем секрет в теле даже при разрешённых заголовках.
	// EN: Reject a credential in the body even with otherwise permitted headers.
	private := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<a href="/?token=hidden-value">secret</a>`)
	}))
	defer private.Close()
	if _, err := capture(t.Context(), fixture{private}, root, origin, article); err != denied {
		t.Fatal(err)
	}
	if files, err := os.ReadDir(root); err != nil || len(files) != 0 {
		t.Fatal(files, err)
	}
}
