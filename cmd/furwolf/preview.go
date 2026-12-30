package main

import (
	"encoding/json"
	"io"
	"net/http"
	"sync"

	"github.com/KAPIBARICHBLUEBRRIEV/FurWolf/internal/federation"
	"github.com/KAPIBARICHBLUEBRRIEV/FurWolf/internal/scan"
	"github.com/KAPIBARICHBLUEBRRIEV/FurWolf/internal/store"
	"github.com/KAPIBARICHBLUEBRRIEV/FurWolf/internal/viewer"
)

type previews struct {
	mu      sync.RWMutex
	current map[string]federation.Hit
	slots   chan struct{}
	root    string
	port    int
}

// RU: Ограничиваем доступ последней выдачей. Полные тексты не попадают в поисковый JSON.
// EN: Restrict access to the last search. Keep full texts out of search JSON.
func (p *previews) remember(result federation.Results) {
	latest := make(map[string]federation.Hit)
	for i, h := range result.Hits {
		if (h.Available || h.VerifiedText) && h.Size >= 0 && h.Size <= scan.MaxBytes {
			latest[h.ID] = h
		}
		if h.VerifiedText {
			result.Hits[i].Excerpt = ""
		}
	}
	p.mu.Lock()
	p.current = latest
	p.mu.Unlock()
}

// RU: Берём неизменяемую копию байтов, сверяем хеш и отправляем в обработчик только разрешённые данные.
// EN: Snapshot bytes, recheck the digest and send only eligible input to the worker.
func (p *previews) serve(w http.ResponseWriter, r *http.Request) {
	var req struct{ ID string }
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 256)).Decode(&req) != nil {
		http.Error(w, "bad request", 400)
		return
	}
	p.mu.RLock()
	h, ok := p.current[req.ID]
	p.mu.RUnlock()
	if !ok {
		http.Error(w, "expired", 404)
		return
	}
	select {
	case p.slots <- struct{}{}:
		// RU: Возвращаем слот при любом выходе.
		// EN: Release capacity on all return paths.
		defer func() { <-p.slots }()
	default:
		http.Error(w, "busy", 429)
		return
	}
	var data []byte
	if h.VerifiedText {
		data = []byte(h.Excerpt)
	} else {
		f, err := store.OpenVerified(p.root, h.Hash, h.Size)
		if err != nil {
			http.Error(w, "missing", 409)
			return
		}
		data, err = io.ReadAll(io.LimitReader(f, h.Size+1))
		f.Close()
		if err != nil {
			http.Error(w, "read failed", 409)
			return
		}
	}
	v := scan.New(data)
	if int64(len(data)) != h.Size || v.Hash != h.Hash {
		http.Error(w, "changed", 409)
		return
	}
	if p.port != 0 {
		v = scan.Check(r.Context(), p.port, data)
	}
	var text string
	if v.AllowsText(p.port != 0) {
		text, _ = viewer.Render(r.Context(), data)
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(struct {
		Verdict scan.Verdict
		Text    string
	}{v, text})
}
