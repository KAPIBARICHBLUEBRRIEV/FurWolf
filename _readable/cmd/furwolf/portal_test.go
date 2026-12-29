package main

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/KAPIBARICHBLUEBRRIEV/FurWolf/internal/federation"
)

// RU: TestPortal проверяет пустой профиль, выбор темы, адрес, содержимое и недоступный узел.
// EN: TestPortal exercises a fresh profile, topic selection, exact URL, full text and peer outage.
func TestPortal(t *testing.T) {
	dir := t.TempDir()
	root := filepath.Join(dir, "reader")
	sub, srv, err := demoFeed(dir, root)
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	feeds := []federation.Subscription{sub}
	opt := federation.Options{Budget: 1 << 20}
	q := federation.Query{URL: demoURL}
	// RU: Каждый запрос использует одинаковое соединение с явно заданной политикой.
	// EN: Use the same configured peer and explicit policy for each query.
	lookup := func() federation.Results {
		t.Helper()
		r, err := federation.Lookup(ctx, root, q, feeds, opt)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	if r := lookup(); len(r.Hits) != 0 || r.Incomplete {
		t.Fatal(r)
	}
	opt.Topics = []string{sub.Topic}
	if r := lookup(); len(r.Hits) != 2 || r.Incomplete {
		t.Fatal(r)
	}
	q.URL += "?different=1"
	if r := lookup(); len(r.Hits) != 0 {
		t.Fatal("inexact URL")
	}
	q.URL = demoURL
	q.Text = "зелёный огонь"
	if r := lookup(); len(r.Hits) != 0 {
		t.Fatal("excerpt contains hidden text")
	}
	opt.Deep = true
	if r := lookup(); len(r.Hits) != 1 || !r.Hits[0].VerifiedText {
		t.Fatal(r)
	}
	opt.Remote = true
	if r := lookup(); len(r.Hits) != 1 || r.Incomplete {
		t.Fatal(r)
	}
	opt.Deep = false
	q = federation.Query{Text: "старый маяк"}
	if r := lookup(); len(r.Hits) != 1 || r.Incomplete {
		t.Fatal(r)
	}
	srv.Close()
	if r := lookup(); len(r.Hits) != 1 || !r.Incomplete {
		t.Fatal(r)
	}
}
