package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/KAPIBARICHBLUEBRRIEV/FurWolf/internal/archive"
	"github.com/KAPIBARICHBLUEBRRIEV/FurWolf/internal/feeds"
	"github.com/KAPIBARICHBLUEBRRIEV/FurWolf/internal/search"
	"github.com/KAPIBARICHBLUEBRRIEV/FurWolf/internal/store"
)

type workload struct {
	BytesPerDocument, DocumentsPerReader, Readers int
	SharedDocuments                               []int
}
type stats struct {
	Requests, Missing, Local, Origin, Peer         int
	DeliveredBytes, OriginTLS, PeerTLS, P95FirstUS int64
}
type report struct {
	Shared                                 int
	Mode                                   string
	Phases                                 map[string]*stats
	Online                                 stats
	ProfileBytes, ObjectBytes, SearchP95US int64
	SavedVsDirectPct, SavedVsLocalPct      *float64
}
type item struct{ url, hash string }

// RU: Одинаковые URL и версии всегда дают одинаковые байты для всех трёх режимов.
// EN: The same URL and revision always produce identical bytes across modes.
func (w workload) document(user, index, shared int, changed bool) (item, []byte) {
	if index < shared {
		user = 0
	}
	url := fmt.Sprintf("https://bench.example/%d/%d", user, index)
	text := fmt.Sprintf("lighthouse %s revision %t\n", url, changed && index%2 == 0)
	data := bytes.Repeat([]byte(text), w.BytesPerDocument/len(text)+1)[:w.BytesPerDocument]
	return item{url, fmt.Sprintf("%x", sha256.Sum256(data))}, data
}

// RU: Ближайший верхний ранг 95-го процентиля. Пустая выборка обозначается нулём.
// EN: Compute nearest-rank p95. Zero denotes an empty sample.
func p95(samples []int64) int64 {
	if len(samples) == 0 {
		return 0
	}
	slices.Sort(samples)
	return samples[(95*len(samples)-1)/100]
}

// RU: Не считаем отказ экономией. Сопоставляем только одинаковую полную выдачу.
// EN: Never count failures as savings. Compare only equally complete delivery.
func saving(s, base stats) *float64 {
	if s.Missing != 0 || base.Missing != 0 || s.Requests != base.Requests || s.DeliveredBytes != base.DeliveredBytes || base.OriginTLS == 0 {
		return nil
	}
	pct := 100 * (1 - float64(s.OriginTLS)/float64(base.OriginTLS))
	return &pct
}

// RU: Запускаем один режим с чистыми профилями и заранее известными хешами.
// EN: Run one mode with fresh profiles and precomputed content addresses.
func (w workload) run(shared int, mode string) (report, error) {
	out := report{Mode: mode, Shared: shared, Phases: map[string]*stats{}}
	dir, err := os.MkdirTemp("", "furwolf-bench-*")
	if err != nil {
		return out, err
	}
	defer os.RemoveAll(dir)
	source := filepath.Join(dir, "origin")
	objects := map[string]bool{}
	for user := 0; user < w.Readers; user++ {
		for i := 0; i < w.DocumentsPerReader; i++ {
			for _, changed := range []bool{false, true} {
				doc, data := w.document(user, i, shared, changed)
				if !objects[doc.hash] {
					hash, err := store.Put(source, bytes.NewReader(data))
					if err != nil {
						return out, err
					}
					objects[hash] = true
				}
			}
		}
	}
	client, err := feeds.DemoCert()
	if err != nil {
		return out, err
	}
	roots := make([]string, w.Readers+1)
	nodes := make([]node, len(roots)+1)
	for i := range nodes {
		root := source
		if i < len(roots) {
			root = filepath.Join(dir, fmt.Sprint(i))
			if err = os.Mkdir(root, 0700); err != nil {
				return out, err
			}
			roots[i] = root
		}
		nodes[i], err = serve(root, objects, client)
		if err != nil {
			return out, err
		}
		defer nodes[i].server.Close()
	}
	origin := len(roots)
	owners := map[string][]int{}
	var online []int64
	for _, phase := range []string{"cold", "repeat", "revision", "outage"} {
		st := new(stats)
		out.Phases[phase] = st
		var timings []int64
		offline := phase == "outage"
		startUser, endUser := 0, w.Readers
		if offline {
			nodes[origin].server.Close()
			nodes[0].server.Close()
			startUser, endUser = w.Readers, w.Readers+1
		}
		for u := startUser; u < endUser; u++ {
			for i := 0; i < w.DocumentsPerReader; i++ {
				doc, _ := w.document(u%w.Readers, i, shared, phase == "revision" || offline)
				start := time.Now()
				st.Requests++
				provider := origin
				for _, owner := range owners[doc.hash] {
					if owner == u {
						provider = u
						break
					}
					if mode == "shared" && (!offline || owner != 0) {
						provider = owner
					}
				}
				if offline && provider == origin {
					st.Missing++
					continue
				}
				var data []byte
				var first, count int64
				if provider == u {
					f, err := store.Open(roots[u], doc.hash)
					if err != nil {
						return out, err
					}
					data, first, err = read(f, start)
					if err != nil {
						return out, err
					}
					st.Local++
				} else {
					data, first, count, err = nodes[provider].fetch(doc.hash, start)
					if err != nil {
						return out, err
					}
					if provider == origin {
						st.Origin++
						st.OriginTLS += count
					} else {
						st.Peer++
						st.PeerTLS += count
					}
				}
				if fmt.Sprintf("%x", sha256.Sum256(data)) != doc.hash {
					return out, errors.New("payload mismatch")
				}
				if mode != "direct" && provider != u {
					if _, err = archive.SaveReader(roots[u], doc.url, bytes.NewReader(data), time.Now()); err != nil {
						return out, err
					}
					owners[doc.hash] = append(owners[doc.hash], u)
				}
				st.DeliveredBytes += int64(len(data))
				timings = append(timings, first)
			}
		}
		st.P95FirstUS = p95(timings)
		if !offline {
			online = append(online, timings...)
			a := &out.Online
			a.Requests += st.Requests
			a.Missing += st.Missing
			a.DeliveredBytes += st.DeliveredBytes
			a.OriginTLS += st.OriginTLS
			a.PeerTLS += st.PeerTLS
			a.Local += st.Local
			a.Origin += st.Origin
			a.Peer += st.Peer
		}
	}
	out.Online.P95FirstUS = p95(online)
	if mode != "direct" {
		var times []int64
		for _, root := range roots[:w.Readers] {
			if _, err = search.Update(root, false); err != nil {
				return out, err
			}
			for range 10 {
				start := time.Now()
				rows, err := search.Find(root, search.Filter{Text: "lighthouse"})
				if err != nil {
					return out, err
				}
				if len(rows) != w.DocumentsPerReader+(w.DocumentsPerReader+1)/2 {
					return out, errors.New("incomplete search")
				}
				times = append(times, time.Since(start).Microseconds())
			}
			usage, err := store.Measure(root, "")
			if err != nil {
				return out, err
			}
			out.ProfileBytes += usage.Total
			out.ObjectBytes += usage.Objects
		}
		out.SearchP95US = p95(times)
	}
	return out, nil
}

// RU: Ограничиваем размер опыта до создания файлов и печатаем единый отчёт JSON.
// EN: Bound the workload before creating fixtures and print a single JSON report.
func run(path string) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var w workload
	if json.Unmarshal(raw, &w) != nil || w.Readers < 2 || w.Readers > 5 || w.DocumentsPerReader < 1 || w.DocumentsPerReader > 20 || w.BytesPerDocument < 128 || w.BytesPerDocument > 262144 || len(w.SharedDocuments) != 2 {
		return errors.New("invalid workload")
	}
	var results []report
	for _, shared := range w.SharedDocuments {
		if shared < 0 || shared > w.DocumentsPerReader {
			return errors.New("invalid overlap")
		}
		var group []report
		for _, mode := range []string{"direct", "local", "shared"} {
			r, err := w.run(shared, mode)
			if err != nil {
				return err
			}
			group = append(group, r)
		}
		for _, r := range group {
			r.SavedVsDirectPct = saving(r.Online, group[0].Online)
			r.SavedVsLocalPct = saving(r.Online, group[1].Online)
			results = append(results, r)
		}
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(results)
}

// RU: Принимаем необязательный путь к нагрузке, без внешних сетевых адресов.
// EN: Accept an optional workload path and no external network endpoints.
func main() {
	path := "bench/workload.json"
	if len(os.Args) > 2 {
		os.Exit(2)
	}
	if len(os.Args) == 2 {
		path = os.Args[1]
	}
	if err := run(path); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
