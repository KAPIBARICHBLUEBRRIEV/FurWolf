package main

import (
	"context"
	"crypto/rand"

	_ "embed"
	"encoding/hex"
	"encoding/json"

	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"

	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"time"

	"github.com/KAPIBARICHBLUEBRRIEV/FurWolf/internal/federation"
	"github.com/KAPIBARICHBLUEBRRIEV/FurWolf/internal/feeds"
)

//go:embed portal.html
var portalHTML []byte

//go:embed portal.js
var portalJS []byte

//go:embed portal.css
var portalCSS []byte

// RU: portalHandler обслуживает одну локальную вкладку по случайному пути и не принимает произвольных адресов узлов.
// EN: portalHandler serves a random local path and never accepts arbitrary peer endpoints.
func portalHandler(host, prefix, root string, feeds []federation.Subscription, budget int64, demo bool, port int) http.Handler {
	preview := previews{root: root, port: port, slots: make(chan struct{}, 2)}
	topics := []string{}
	seen := map[string]bool{}
	for _, f := range feeds {
		if !seen[f.Topic] {
			topics = append(topics, f.Topic)
			seen[f.Topic] = true
		}
	}
	sort.Strings(topics)
	// RU: Проверяем источник запроса и разрешаем только локальные ресурсы интерфейса.
	// EN: Verify the request origin and allow only local UI resources.
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'; object-src 'none'")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		if r.Host != host {
			http.NotFound(w, r)
			return
		}
		switch r.Method + " " + r.URL.Path {
		case "GET " + prefix:
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Write(portalHTML)
		case "GET " + prefix + "portal.css":
			w.Header().Set("Content-Type", "text/css; charset=utf-8")
			w.Write(portalCSS)
		case "GET " + prefix + "portal.js":
			w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
			w.Write(portalJS)
		case "GET " + prefix + "topics":
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(map[string]any{"topics": topics, "demo": demo})
		case "POST " + prefix + "search", "POST " + prefix + "preview":
			if r.Header.Get("Origin") != "http://"+host || r.Header.Get("Content-Type") != "application/json" {
				http.Error(w, "forbidden", 403)
				return
			}
			if r.URL.Path == prefix+"preview" {
				preview.serve(w, r)
				return
			}
			var req struct {
				Query        federation.Query
				Topics       []string
				Remote, Deep bool
			}
			if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
				http.Error(w, "Некорректный запрос", 400)
				return
			}
			ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
			defer cancel()
			result, err := federation.Lookup(ctx, root, req.Query, feeds, federation.Options{Topics: req.Topics, Remote: req.Remote, Deep: req.Deep, Budget: budget})
			if err != nil {
				http.Error(w, "Проверьте адрес, текст запроса и настройки каталогов.", 400)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			preview.remember(result)
			json.NewEncoder(w).Encode(result)
		default:
			http.NotFound(w, r)
		}
	})
}

// RU: runPortal запускает интерфейс по отдельной команде на случайном локальном порту.
// EN: runPortal starts the UI only by explicit command on an ephemeral loopback port.
func runPortal(args []string, out, diag io.Writer) int {
	flags := flag.NewFlagSet("portal", flag.ContinueOnError)
	flags.SetOutput(diag)
	root := flags.String("dir", ".furwolf", "archive directory")
	config := flags.String("feeds", "", "subscription JSON file")
	demo := flags.Bool("demo", false, "temporary loopback catalog")
	port := flags.Int("clamd", 0, "local clamd TCP port on 127.0.0.1 (0 disables scanning)")
	budget := flags.Int64("budget", 32<<20, "catalog bytes per publisher and separate total text budget")
	if err := flags.Parse(args); err != nil || *port < 0 || *port > 65535 || flags.NArg() != 0 || *root == "" || *budget <= 0 || *budget == 1<<63-1 {
		return 2
	}
	feeds, err := feeds.Load(*config, "")
	if *demo {
		if *config != "" {
			return 2
		}
		dir, e := os.MkdirTemp("", "furwolf-demo-*")
		if e != nil {
			fmt.Fprintln(diag, e)
			return 1
		}
		defer os.RemoveAll(dir)
		*root = filepath.Join(dir, "reader")
		sub, srv, e := demoFeed(dir, *root)
		if e != nil {
			fmt.Fprintln(diag, e)
			return 1
		}
		defer srv.Close()
		feeds = []federation.Subscription{sub}
		fmt.Fprintln(diag, "Демо ·", demoURL, "· Фраза в полном тексте — зелёный огонь")
	}
	if err == nil {
		err = os.MkdirAll(*root, 0700)
	}
	if err != nil {
		fmt.Fprintln(diag, err)
		return 1
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		fmt.Fprintln(diag, err)
		return 1
	}
	defer listener.Close()
	host := listener.Addr().String()
	var nonce [24]byte
	rand.Read(nonce[:])
	prefix := "/" + hex.EncodeToString(nonce[:]) + "/"
	srv := http.Server{Handler: portalHandler(host, prefix, *root, feeds, *budget, *demo, *port), ReadTimeout: 10 * time.Second, WriteTimeout: 60 * time.Second, IdleTimeout: 30 * time.Second}
	fmt.Fprintf(out, "http://%s%s\n", host, prefix)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	// RU: Остановка через Ctrl+C возвращает управление для удаления временного стенда.
	// EN: Ctrl+C returns control to deferred cleanup of the temporary lab.
	go func() { <-ctx.Done(); srv.Close() }()
	if err = srv.Serve(listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
		fmt.Fprintln(diag, err)
		return 1
	}
	return 0
}
