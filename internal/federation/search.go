package federation

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"sort"

	"github.com/KAPIBARICHBLUEBRRIEV/FurWolf/internal/archive"
	"github.com/KAPIBARICHBLUEBRRIEV/FurWolf/internal/node"
	"github.com/KAPIBARICHBLUEBRRIEV/FurWolf/internal/search"
	"github.com/KAPIBARICHBLUEBRRIEV/FurWolf/internal/store"
	"github.com/KAPIBARICHBLUEBRRIEV/FurWolf/internal/trust"
)

type Hit struct {
	Excerpt      string
	VerifiedText bool
	archive.Capture
	Local      bool
	Available  bool
	Publishers []string
	Observers  map[string]string `json:"-"`
}

type Results struct {
	Unchecked   []string
	Hits        []Hit
	Incomplete  bool
	Unavailable []string
}

// RU: Find выполняет автономный поиск только в местном архиве и выбранных кешированных каталогах.
// EN: Find searches offline in the local archive and selected cached feeds only.
func Find(root, text string, publishers []string) (Results, error) {
	return find(root, text, publishers, nil)
}

// RU: Refresh обновляет явно выбранные каталоги под общим сроком. Фраза остаётся на клиенте.
// EN: Refresh updates explicitly selected feeds under a shared deadline. Terms stay on the client.
func Refresh(ctx context.Context, root, text string, sources []Source, budget int64) (Results, error) {
	if _, err := search.Phrase(text); err != nil {
		return Results{}, err
	}
	if _, ok := ctx.Deadline(); !ok || budget <= 0 {
		return Results{}, errors.New("deadline and byte budget required")
	}
	fresh := map[string]bool{}
	var publishers []string
	for _, src := range sources {
		publishers = append(publishers, src.Publisher)
		if !fresh[src.Publisher] && Sync(ctx, root, src, budget) == nil {
			fresh[src.Publisher] = true
		}
	}
	return find(root, text, publishers, fresh)
}

// RU: find повторно проверяет разрешения и подписи перед выдачей и сохраняет происхождение совпадений.
// EN: find rechecks grants and signatures before display and retains matching provenance.
func find(root, text string, publishers []string, fresh map[string]bool) (Results, error) {
	var result Results
	phrase, err := search.Phrase(text)
	if err != nil {
		return result, err
	}
	local, err := search.Find(root, search.Filter{Text: text})
	if err != nil {
		return result, err
	}
	hits := map[string]*Hit{}
	for _, r := range local {
		hits[r.ID] = &Hit{Capture: r.Capture, Local: true, Available: r.Available}
	}
	db, err := open(root)
	if err != nil {
		return result, err
	}
	defer db.Close()
	seen := map[string]bool{}
	for _, publisher := range publishers {
		if seen[publisher] {
			continue
		}
		seen[publisher] = true
		if !fresh[publisher] {
			result.Incomplete = true
			result.Unavailable = append(result.Unavailable, publisher)
		}
		rows, err := db.Query("SELECT page FROM feed_text WHERE publisher=? AND feed_text MATCH ?", publisher, phrase)
		if err != nil {
			return Results{}, err
		}
		for rows.Next() {
			var raw []byte
			if err = rows.Scan(&raw); err != nil {
				rows.Close()
				return Results{}, err
			}
			p, err := decode(root, publisher, raw)
			if err != nil || p.Change.Remove {
				result.Incomplete = true
				continue
			}
			var bundle trust.Bundle
			if err = json.Unmarshal(p.Change.Bundle, &bundle); err != nil {
				rows.Close()
				return Results{}, err
			}
			c := bundle.Capture
			hit := hits[c.ID]
			if hit == nil {
				hit = &Hit{Capture: c}
				hits[c.ID] = hit
				if f, err := store.Open(root, c.Hash); err == nil {
					hit.Available = true
					f.Close()
				}
			}
			hit.Publishers = append(hit.Publishers, publisher)
		}
		if err = rows.Err(); err != nil {
			rows.Close()
			return Results{}, err
		}
		rows.Close()
	}
	for _, h := range hits {
		sort.Strings(h.Publishers)
		result.Hits = append(result.Hits, *h)
	}
	sort.Strings(result.Unavailable)
	// RU: Стабильный порядок не зависит от порядка опроса.
	// EN: Deterministic output does not depend on polling order.
	sort.Slice(result.Hits, func(i, j int) bool {
		a, b := result.Hits[i], result.Hits[j]
		if a.Time == b.Time {
			return a.ID < b.ID
		}
		return a.Time > b.Time
	})
	return result, nil
}

// RU: listing возвращает описание только из действующей публикации выбранного издателя.
// EN: listing resolves a bundle only through an active entry of the selected publisher.
func listing(ctx context.Context, root, publisher, id string) ([]byte, error) {
	db, err := open(root)
	if err != nil {
		return nil, err
	}
	var raw []byte
	err = db.QueryRowContext(ctx, "SELECT page FROM feed_text WHERE publisher=? AND capture=?", publisher, id).Scan(&raw)
	db.Close()
	if err != nil {
		return nil, err
	}
	p, err := decode(root, publisher, raw)
	if err != nil {
		return nil, err
	}
	if p.Change.Remove || p.Change.Capture != id {
		return nil, errors.New("inactive listing")
	}
	return p.Change.Bundle, nil
}

// RU: Open повторно проверяет местный объект с описанием из кеша без обращения к сети.
// EN: Open rechecks a local object using cached metadata without network access.
func Open(ctx context.Context, root, publisher, id string) (*os.File, error) {
	raw, err := listing(ctx, root, publisher, id)
	if err != nil {
		return nil, err
	}
	return trust.OpenTrusted(root, raw, id)
}

// RU: Download берёт описание из текущего индекса и повторно проверяет обе роли до запроса байтов.
// EN: Download uses the current listing and rechecks both roles before requesting bytes.
func Download(ctx context.Context, root, id string, src Source, quota int64) error {
	raw, err := listing(ctx, root, src.Publisher, id)
	if err != nil {
		return err
	}
	return node.FetchReplica(ctx, root, raw, id, 1<<53-1, quota, src.Session)
}
