package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/KAPIBARICHBLUEBRRIEV/FurWolf/internal/archive"
	"github.com/KAPIBARICHBLUEBRRIEV/FurWolf/internal/federation"
	"github.com/KAPIBARICHBLUEBRRIEV/FurWolf/internal/storage"
	"github.com/KAPIBARICHBLUEBRRIEV/FurWolf/internal/trust"
)

type publisher struct {
	root, id         string
	observer, signer ed25519.PrivateKey
	pages            [][]byte
	head             federation.Head
	mu               sync.RWMutex
	index            http.Handler
}
type route struct {
	provider int
	hash     string
}
type lab struct {
	nodes    []node
	clients  []tls.Certificate
	pubs     []*publisher
	local    []map[string]route
	failOnce atomic.Bool
}

// RU: Разрешаем чтение только целиком построенной версии подписанного каталога.
// EN: Expose only a fully built signed catalog snapshot.
func (p *publisher) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	p.index.ServeHTTP(w, r)
}

// RU: Участники получают только разрешения на открытые ключи наблюдателя и издателя.
// EN: Grant each participant trust in the observer and publisher public keys only.
func newPublisher(root string, roots []string) (*publisher, error) {
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	obs, observer, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	p := &publisher{root: root, id: hex.EncodeToString(pub), observer: observer, signer: key}
	for _, dir := range roots {
		if err = trust.SetGrant(dir, p.id, "publication", "catalog-v1", false); err != nil {
			return nil, err
		}
		if err = trust.SetGrant(dir, hex.EncodeToString(obs), trust.Observation, "local", false); err != nil {
			return nil, err
		}
	}
	return p, p.refresh()
}

// RU: Перестраиваем индекс один раз после пакета публикаций.
// EN: Rebuild the signed index once per publication batch.
func (p *publisher) refresh() error {
	index, err := federation.Indexer(p.root, p.id, p.pages, nil)
	if err != nil {
		return err
	}
	p.mu.Lock()
	p.index = index
	p.mu.Unlock()
	return nil
}

// RU: Публикуем только полученную редакцию и включаем проверку действующей реплики.
// EN: Publish only a received revision and enable live replica challenges.
func (l *lab) announce(i int, c archive.Capture, excerpt string) error {
	p := l.pubs[i]
	now := time.Now()
	raw, err := trust.Export(c, true, p.observer.Seed(), now)
	if err != nil {
		return err
	}
	page, head, err := federation.Publish(p.root, p.head, c.ID, raw, excerpt, true, p.signer.Seed(), now)
	if err != nil {
		return err
	}
	p.head = head
	p.pages = append(p.pages, page)
	if err = storage.Keep(p.root, c.Hash, "local", now, time.Time{}); err != nil {
		return err
	}
	lease, err := storage.ServeLease(p.root, raw, c.ID, l.clients[i], l.clients[0].Leaf)
	if err != nil {
		return err
	}
	mux := l.nodes[i].mux
	mux.Handle("/checks/"+c.Hash, lease.Handler)
	// RU: Однократно моделируем отказ первой выдачи от читателя для учёта реального повтора.
	// EN: Fail the first peer delivery once to measure a real retry.
	mux.HandleFunc("/objects/"+c.Hash, func(w http.ResponseWriter, r *http.Request) {
		if i < len(l.nodes)-1 && l.failOnce.CompareAndSwap(true, false) {
			http.Error(w, "retry", 503)
			return
		}
		lease.Handler.ServeHTTP(w, r)
	})
	return nil
}

// RU: Запрашиваем каталоги без списка держателей и без хеша ожидаемой версии.
// EN: Discover versions without a holder list or an expected digest.
func (l *lab) discover(u int, offline bool, t *traffic) (map[string]route, error) {
	routes := map[string]route{}
	origin := len(l.nodes) - 1
	for i := origin; i >= 0; i-- {
		if i == u || i == origin-1 || offline && (i == origin || i == 0) {
			continue
		}
		n := l.nodes[i]
		n.session.Local = l.clients[u]
		sub := federation.Subscription{Topic: "lab", Source: federation.Source{Publisher: l.pubs[i].id, Session: n.session}}
		ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
		opts := federation.Options{Topics: []string{"lab"}, Remote: i != origin, Budget: 4 << 20}
		hits, err := federation.Lookup(ctx, l.pubs[u].root, federation.Query{Text: "lighthouse"}, []federation.Subscription{sub}, opts)
		category := &t.Queries
		if i == origin {
			category = &t.Catalogs
		}
		measured := n.collect(ctx, t, category)
		cancel()
		if err != nil {
			return nil, err
		}
		if measured != nil {
			return nil, measured
		}
		if hits.Incomplete || len(hits.Unavailable) > 0 {
			return nil, errors.New("incomplete signed lookup")
		}
		for _, hit := range hits.Hits {
			if len(hit.Publishers) == 1 && hit.Publishers[0] == sub.Source.Publisher {
				routes[hit.Source+"\n"+hit.Excerpt] = route{i, hit.Hash}
			}
		}
	}
	for key, local := range l.local[u] {
		routes[key] = local
	}
	return routes, nil
}

// RU: Сверяем ответ держателя со свежим запросом по уже полученным байтам.
// EN: Verify the holder's response to a fresh challenge against the received bytes.
func (n node) audit(ctx context.Context, hash string, data []byte, t *traffic) error {
	var nonce [32]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return err
	}
	body, err := n.session.Challenge(ctx, hash, nonce)
	if err != nil {
		return err
	}
	reply, err := io.ReadAll(io.LimitReader(body, 33))
	body.Close()
	if err != nil {
		return err
	}
	mac := hmac.New(sha256.New, nonce[:])
	mac.Write(data)
	if !hmac.Equal(mac.Sum(nil), reply) {
		return errors.New("replica challenge mismatch")
	}
	return n.collect(ctx, t, &t.Checks)
}

// RU: Относим каждое соединение ровно к одной категории, включая неудачную первую попытку.
// EN: Charge each connection to exactly one category, including the failed first attempt.
func (n node) transfer(hash string, start time.Time, peer bool, t *traffic) ([]byte, int64, int64, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	prior := t.Bodies.Bytes + t.Retries.Bytes
	category := &t.Bodies
	body, err := n.session.Open(ctx, hash)
	if err != nil && peer && err.Error() == "provider HTTP 503" {
		if err = n.collect(ctx, t, category); err != nil {
			return nil, 0, 0, err
		}
		category = &t.Retries
		body, err = n.session.Open(ctx, hash)
	}
	if err != nil {
		return nil, 0, 0, err
	}
	data, first, err := read(body, start)
	if err == nil {
		err = n.collect(ctx, t, category)
	}
	if err == nil && peer {
		err = n.audit(ctx, hash, data, t)
	}
	return data, first, t.Bodies.Bytes + t.Retries.Bytes - prior, err
}

// RU: Для запроса достаточно адреса и строки редакции синтетического документа.
// EN: The fixture query needs only a URL and its revision line.
func request(user, index, shared int, changed bool) (string, string) {
	if index < shared {
		user = 0
	}
	url := fmt.Sprintf("https://bench.example/%d/%d", user, index)
	return url, fmt.Sprintf("lighthouse %s revision %t", url, changed && index%2 == 0)
}

// RU: Новые редакции появляются у источника только в момент смены версии.
// EN: Release changed documents at the source only during the revision phase.
func (l *lab) publishBatch(w workload, shared int, changed bool) error {
	origin := len(l.nodes) - 1
	p := l.pubs[origin]
	for u := 0; u < w.Readers; u++ {
		for i := 0; i < w.DocumentsPerReader; i++ {
			if u > 0 && i < shared || changed && i%2 != 0 {
				continue
			}
			doc, data := w.document(u, i, shared, changed)
			_, excerpt := request(u, i, shared, changed)
			c, err := archive.SaveReader(p.root, doc.url, bytes.NewReader(data), time.Now())
			if err != nil {
				return err
			}
			if err = l.announce(origin, c, excerpt); err != nil {
				return err
			}
		}
	}
	return p.refresh()
}
