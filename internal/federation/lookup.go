package federation

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/KAPIBARICHBLUEBRRIEV/FurWolf/internal/search"
	"github.com/KAPIBARICHBLUEBRRIEV/FurWolf/internal/store"
	"github.com/KAPIBARICHBLUEBRRIEV/FurWolf/internal/trust"
)

type Query struct {
	URL  string
	Text string
}
type Subscription struct {
	Topic  string
	Source Source
}
type Options struct {
	Topics []string
	Remote bool
	Deep   bool
	Budget int64
}

// RU: validate принимает только явный HTTP(S) адрес без встроенных учётных данных.
// EN: validate accepts only explicit HTTP(S) URLs without embedded credentials.
func (q Query) validate() error {
	if q.URL != "" {
		u, err := url.Parse(q.URL)
		if err != nil || u.Hostname() == "" || u.User != nil || (u.Scheme != "http" && u.Scheme != "https") {
			return errors.New("invalid HTTP(S) URL")
		}
	} else if _, err := search.Phrase(q.Text); err != nil {
		return err
	}
	return nil
}

// RU: match сопоставляет адрес целиком, а фразу ищет без учёта регистра.
// EN: match compares the exact URL and looks for a case-insensitive phrase.
func (q Query) match(b trust.Bundle, excerpt string) bool {
	return (q.URL == "" || q.URL == b.Capture.Source) && strings.Contains(strings.ToLower(excerpt), strings.ToLower(q.Text))
}

type entry struct {
	page    json.RawMessage
	excerpt string
	bundle  trust.Bundle
}

// RU: Indexer готовит только явно опубликованные актуальные записи и закрывает запросы без взаимного TLS.
// EN: Indexer prepares only explicitly published active entries and requires mutual TLS.
func Indexer(root, publisher string, pages [][]byte, point []byte) (http.Handler, error) {
	active := map[string]entry{}
	head := Head{}
	for _, raw := range pages {
		p, err := decode(root, publisher, raw)
		if err != nil {
			return nil, err
		}
		c := p.Change
		if c.Cursor != head.Cursor+1 || c.Previous != head.Digest {
			return nil, ErrSequence
		}
		head = Head{c.Cursor, p.Proof.CaptureID}
		if c.Remove {
			delete(active, c.Capture)
			continue
		}
		var b trust.Bundle
		if err = json.Unmarshal(c.Bundle, &b); err != nil {
			return nil, err
		}
		active[c.Capture] = entry{raw, c.Excerpt, b}
	}
	if len(point) > 0 {
		var cp checkpoint
		if json.Unmarshal(point, &cp) != nil || cp.State.Head.Cursor < 1 || cp.State.Head.Cursor > head.Cursor || cp.Proof.Signer != publisher {
			return nil, ErrSequence
		}
		var anchor Page
		hash, err := stateID(cp.State)
		if err != nil || trust.Verify(cp.Proof, hash, "publication", scope) != nil || json.Unmarshal(pages[cp.State.Head.Cursor-1], &anchor) != nil || anchor.Proof.CaptureID != cp.State.Head.Digest {
			return nil, ErrSequence
		}
	}
	history := Serve(pages)
	// RU: POST ищет по опубликованным фрагментам. Обычная синхронизация не передаёт поисковую фразу.
	// EN: POST searches published passages. Regular synchronization sends no search terms.
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 {
			http.NotFound(w, r)
			return
		}
		if r.Method == "GET" && r.URL.Path == "/catalog/v1/0" && len(point) > 0 {
			w.Write(point)
			return
		}
		if r.Method != "POST" || r.URL.Path != "/catalog/v1/query" {
			history.ServeHTTP(w, r)
			return
		}
		var q Query
		raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, trust.MaxBundle))
		if err != nil || json.Unmarshal(raw, &q) != nil || q.validate() != nil {
			http.Error(w, "invalid query", 400)
			return
		}
		found := []json.RawMessage{}
		for _, e := range active {
			if r.Context().Err() != nil {
				return
			}
			if q.match(e.bundle, e.excerpt) {
				if _, err := decode(root, publisher, e.page); err != nil {
					http.Error(w, "index unavailable", 503)
					return
				}
				found = append(found, e.page)
			}
		}
		w.Header().Set("Cache-Control", "no-store")
		json.NewEncoder(w).Encode(found)
	}), nil
}

// RU: ask проверяет каждое совпадение отдельно и не заменяет локальный журнал частичной выдачей.
// EN: ask verifies each match and never replaces the local log with a partial result.
func ask(ctx context.Context, root string, q Query, s Source, budget int64) ([]json.RawMessage, error) {
	allowed, err := trust.Granted(root, s.Publisher, "publication", scope)
	if err != nil || !allowed {
		return nil, errors.New("untrusted index")
	}
	raw, err := json.Marshal(q)
	if err != nil {
		return nil, err
	}
	body, err := s.Session.Query(ctx, raw)
	if err != nil {
		return nil, err
	}
	defer body.Close()
	data, err := io.ReadAll(io.LimitReader(body, budget+1))
	if err != nil {
		return nil, err
	}
	var pages []json.RawMessage
	if int64(len(data)) > budget || json.Unmarshal(data, &pages) != nil || pages == nil {
		return nil, errors.New("invalid index response")
	}
	db, err := open(root)
	if err != nil {
		return nil, err
	}
	defer db.Close()
	head, err := current(db, s.Publisher)
	if err != nil {
		return nil, err
	}
	for _, page := range pages {
		p, err := decode(root, s.Publisher, page)
		if err != nil || p.Change.Remove {
			return nil, ErrSequence
		}
		if p.Change.Cursor <= head.Cursor {
			var prior []byte
			err = db.QueryRowContext(ctx, "SELECT page FROM feed_text WHERE publisher=? AND capture=?", s.Publisher, p.Change.Capture).Scan(&prior)
			if err != nil || !bytes.Equal(prior, page) {
				return nil, ErrSequence
			}
		}
	}
	return pages, nil
}

// RU: readVersion читает байты только по хешу через выбранных участников, никогда по исходному URL.
// EN: readVersion reads bytes by digest through selected peers, never by fetching the original URL.
func readVersion(ctx context.Context, root string, h Hit, sources map[string]Source, remaining *int64) ([]byte, error) {
	if h.Size > *remaining || h.Size > 16<<20 {
		return nil, errors.New("text budget exceeded")
	}
	var streams []string
	if h.Available {
		streams = append(streams, "")
	}
	streams = append(streams, h.Publishers...)
	for _, pub := range streams {
		if h.Size > *remaining {
			break
		}
		var body io.ReadCloser
		var err error
		if pub == "" {
			body, err = store.Open(root, h.Hash)
		} else if src, ok := sources[pub]; ok {
			body, err = src.Session.Open(ctx, h.Hash)
		} else {
			continue
		}
		if err != nil {
			continue
		}
		data, err := io.ReadAll(io.LimitReader(body, h.Size+1))
		body.Close()
		*remaining -= int64(len(data))
		digest := sha256.Sum256(data)
		if err == nil && int64(len(data)) == h.Size && hex.EncodeToString(digest[:]) == h.Hash && utf8.Valid(data) && bytes.IndexByte(data, 0) < 0 {
			return data, nil
		}
	}
	return nil, errors.New("no verified text")
}

// RU: Lookup выбирает подписки до соединения. Углублённый режим проверяет полные версии одного адреса.
// EN: Lookup selects subscriptions before connecting. Deep mode checks full versions of one address.
func Lookup(ctx context.Context, root string, q Query, subscriptions []Subscription, opt Options) (Results, error) {
	var out Results
	if err := q.validate(); err != nil {
		return out, err
	}
	if _, ok := ctx.Deadline(); !ok || opt.Budget <= 0 || opt.Budget >= 1<<63-1 || opt.Deep && q.URL == "" {
		return out, errors.New("expected deadline, budget and URL for deep mode")
	}
	topics := map[string]bool{}
	for _, name := range opt.Topics {
		topics[name] = true
	}
	sources := map[string]Source{}
	for _, sub := range subscriptions {
		if !topics[sub.Topic] {
			continue
		}
		if _, ok := sources[sub.Source.Publisher]; ok {
			return out, errors.New("duplicate publisher")
		}
		sources[sub.Source.Publisher] = sub.Source
	}
	indexQuery := q
	if opt.Deep {
		indexQuery.Text = ""
	}
	hits := map[string]*Hit{}
	f := search.Filter{Source: q.URL, Text: indexQuery.Text}
	if f.Source != "" {
		f.Text = ""
	}
	db, err := open(root)
	if err != nil {
		return out, err
	}
	db.Close()
	local, err := search.Find(root, f)
	if err != nil {
		return out, err
	}
	remaining := opt.Budget
	for _, row := range local {
		hit := &Hit{Capture: row.Capture, Local: true, Available: row.Available}
		if q.URL != "" && indexQuery.Text != "" {
			data, err := readVersion(ctx, root, *hit, nil, &remaining)
			if err != nil {
				out.Incomplete = true
				continue
			}
			if !indexQuery.match(trust.Bundle{Capture: hit.Capture}, string(data)) {
				continue
			}
		}
		hits[row.ID] = hit
	}
	var pubs []string
	for pub := range sources {
		pubs = append(pubs, pub)
	}
	sort.Strings(pubs)
	for _, pub := range pubs {
		src := sources[pub]
		var pages []json.RawMessage
		var failure error
		if opt.Remote {
			pages, failure = ask(ctx, root, indexQuery, src, opt.Budget)
		} else {
			failure = Sync(ctx, root, src, opt.Budget)
		}
		if failure != nil {
			out.Incomplete = true
			out.Unavailable = append(out.Unavailable, pub)
		}
		if !opt.Remote || failure != nil {
			pages, err = cachedPages(root, pub, indexQuery)
			if err != nil {
				return out, err
			}
		}
		seen := map[string]bool{}
		for _, raw := range pages {
			p, err := decode(root, pub, raw)
			if err != nil || p.Change.Remove {
				out.Incomplete = true
				continue
			}
			var b trust.Bundle
			if json.Unmarshal(p.Change.Bundle, &b) != nil || !indexQuery.match(b, p.Change.Excerpt) {
				continue
			}
			c := b.Capture
			if seen[c.ID] {
				continue
			}
			seen[c.ID] = true
			h := hits[c.ID]
			if h == nil {
				h = &Hit{Capture: c}
				if f, err := store.Open(root, c.Hash); err == nil {
					h.Available = true
					f.Close()
				}
				hits[c.ID] = h
			}
			h.Publishers = append(h.Publishers, pub)
			if h.Observers == nil {
				h.Observers = make(map[string]string)
			}
			h.Observers[pub] = b.Evidence.Signer
			if h.Excerpt == "" {
				h.Excerpt = p.Change.Excerpt
			}
		}
	}
	for _, h := range hits {
		out.Hits = append(out.Hits, *h)
	}
	// RU: Сначала проверяем свежие версии, чтобы порядок расхода бюджета был воспроизводимым.
	// EN: Check recent versions first to make budget consumption reproducible.
	sort.Slice(out.Hits, func(i, j int) bool {
		a, b := out.Hits[i], out.Hits[j]
		if a.Time == b.Time {
			return a.ID < b.ID
		}
		return a.Time > b.Time
	})
	if opt.Deep {
		selected := out.Hits[:0]
		for _, h := range out.Hits {
			data, err := readVersion(ctx, root, h, sources, &remaining)
			if err != nil {
				out.Incomplete = true
				out.Unchecked = append(out.Unchecked, h.ID)
				continue
			}
			if !q.match(trust.Bundle{Capture: h.Capture}, string(data)) {
				continue
			}
			h.VerifiedText = true
			h.Excerpt = string(data)
			selected = append(selected, h)
		}
		out.Hits = selected
	}
	return out, nil
}

// RU: cachedPages загружает кандидатов из локального индекса выбранного издателя.
// EN: cachedPages reads candidates from one selected publisher's local index.
func cachedPages(root, pub string, q Query) ([]json.RawMessage, error) {
	db, err := open(root)
	if err != nil {
		return nil, err
	}
	defer db.Close()
	sql := "SELECT page FROM feed_text WHERE publisher=?"
	args := []any{pub}
	if q.URL != "" {
		sql += " AND rowid IN (SELECT page_id FROM feed_urls WHERE publisher=? AND source=?)"
		args = append(args, pub, q.URL)
	} else {
		phrase, err := search.Phrase(q.Text)
		if err != nil {
			return nil, err
		}
		sql += " AND feed_text MATCH ?"
		args = append(args, phrase)
	}
	rows, err := db.Query(sql, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var pages []json.RawMessage
	for rows.Next() {
		var raw []byte
		if err = rows.Scan(&raw); err != nil {
			return nil, err
		}
		pages = append(pages, raw)
	}
	return pages, rows.Err()
}
