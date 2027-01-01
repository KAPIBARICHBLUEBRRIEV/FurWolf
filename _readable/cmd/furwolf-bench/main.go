package main

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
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
	Traffic                                        *traffic
	DiscoveryUS                                    int64
	Requests, Missing, Local, Origin, Peer         int
	DeliveredBytes, OriginTLS, PeerTLS, P95FirstUS int64
}
type report struct {
	Schema                                 int
	RunID, Stand, WorkloadSHA256, Boundary string
	Complete, Review                       bool
	OnlineBoundaryBytes                    *int64
	SavedBoundaryVsLocalPct                *float64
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
	url, line := request(user, index, shared, changed)
	text := line + "\n"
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
	return w.experiment(shared, mode, false)
}

// RU: Строим контрольный или инструментированный опыт на чистых профилях.
// EN: Build a baseline or instrumented run using clean profiles.
func (w workload) experiment(shared int, mode string, pilot bool) (report, error) {
	signed := pilot && mode == "shared"
	out := report{Schema: 2, Stand: "loopback-control", Boundary: "origin-body-tls-v1", Mode: mode, Shared: shared, Phases: map[string]*stats{}}
	if pilot {
		out.Stand = "loopback-pilot"
		out.Boundary = "tcp-relay-all-v1"
	}
	dir, err := os.MkdirTemp("", "furwolf-bench-*")
	if err != nil {
		return out, err
	}
	defer os.RemoveAll(dir)
	source := filepath.Join(dir, "origin")
	objects := map[string]bool{}
	if !signed {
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
	}
	clients := make([]tls.Certificate, w.Readers+2)
	for i := range clients {
		clients[i], err = feeds.DemoCert()
		if err != nil {
			return out, err
		}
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
		nodes[i], err = serve(root, objects, clients, pilot)
		if err != nil {
			return out, err
		}
		defer nodes[i].server.Close()
		if pilot {
			defer nodes[i].edge.Close()
		}
	}
	origin := len(roots)
	l := lab{nodes: nodes, clients: clients, local: make([]map[string]route, len(roots))}
	if signed {
		l.failOnce.Store(true)
		dirs := append(slices.Clone(roots), source)
		for i, dir := range dirs {
			pub, err := newPublisher(dir, dirs)
			if err != nil {
				return out, err
			}
			l.pubs = append(l.pubs, pub)
			nodes[i].mux.Handle("/catalog/", pub)
			if i < origin {
				l.local[i] = map[string]route{}
			}
		}
	}
	owners := map[string][]int{}
	var online []int64
	for _, phase := range []string{"cold", "repeat", "revision", "outage"} {
		st := new(stats)
		out.Phases[phase] = st
		var before *int64
		if pilot {
			before = loopTX()
			st.Traffic = &traffic{}
		}
		if signed && (phase == "cold" || phase == "revision") {
			if err = l.publishBatch(w, shared, phase == "revision"); err != nil {
				return out, err
			}
		}
		var timings []int64
		offline := phase == "outage"
		startUser, endUser := 0, w.Readers
		if offline {
			nodes[origin].server.Close()
			nodes[0].server.Close()
			startUser, endUser = w.Readers, w.Readers+1
		}
		for u := startUser; u < endUser; u++ {
			var routes map[string]route
			if signed {
				start := time.Now()
				routes, err = l.discover(u, offline, st.Traffic)
				st.DiscoveryUS += time.Since(start).Microseconds()
				if err != nil {
					return out, err
				}
			}
			for i := 0; i < w.DocumentsPerReader; i++ {
				start := time.Now()
				st.Requests++
				provider := origin
				var doc item
				url, excerpt := request(u%w.Readers, i, shared, phase == "revision" || offline)
				key := url + "\n" + excerpt
				if signed {
					found, ok := routes[key]
					if !ok {
						st.Missing++
						continue
					}
					provider = found.provider
					doc = item{url, found.hash}
				} else {
					doc, _ = w.document(u%w.Readers, i, shared, phase == "revision" || offline)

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
					n := nodes[provider]
					if pilot {
						n.session.Local = clients[u]
						data, first, count, err = n.transfer(doc.hash, start, signed && provider != origin, st.Traffic)
					} else {
						data, first, count, err = n.fetch(doc.hash, start)
					}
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
				expected, _ := w.document(u%w.Readers, i, shared, phase == "revision" || offline)
				if expected.hash != doc.hash || fmt.Sprintf("%x", sha256.Sum256(data)) != doc.hash {
					return out, errors.New("payload mismatch")
				}
				if mode != "direct" && provider != u {
					capture, err := archive.SaveReader(roots[u], doc.url, bytes.NewReader(data), time.Now())
					if err != nil {
						return out, err
					}
					if signed {
						l.local[u][key] = route{u, doc.hash}
						if err = l.announce(u, capture, excerpt); err != nil {
							return out, err
						}
					} else {
						owners[doc.hash] = append(owners[doc.hash], u)
					}
				}
				st.DeliveredBytes += int64(len(data))
				timings = append(timings, first)
			}
			if signed {
				if err = l.pubs[u].refresh(); err != nil {
					return out, err
				}
			}
		}
		if pilot {
			st.Traffic.finish(before, loopTX())
		}
		st.P95FirstUS = p95(timings)
		if !offline {
			online = append(online, timings...)
			a := &out.Online
			a.DiscoveryUS += st.DiscoveryUS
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
	out.Complete = w.complete(out.Online)
	if pilot {
		var total int64

		for name, s := range out.Phases {
			if name == "outage" {
				continue
			}
			t := s.Traffic
			if t.Review {
				out.Review = true
			}
			total += t.BoundaryIn + t.BoundaryOut
		}
		out.OnlineBoundaryBytes = &total
	}
	if mode != "direct" && out.Complete {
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
func run(path string, pilot bool) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var w workload
	if json.Unmarshal(raw, &w) != nil || w.Readers < 2 || w.Readers > 5 || w.DocumentsPerReader < 1 || w.DocumentsPerReader > 20 || (len(w.SharedDocuments) == 2 && w.SharedDocuments[0] == w.SharedDocuments[1]) || w.BytesPerDocument < 128 || w.BytesPerDocument > 262144 || len(w.SharedDocuments) != 2 {
		return errors.New("invalid workload")
	}
	id := make([]byte, 16)
	if _, err = rand.Read(id); err != nil {
		return err
	}
	var results []report
	for _, shared := range w.SharedDocuments {
		if shared < 0 || shared > w.DocumentsPerReader {
			return errors.New("invalid overlap")
		}
		var group []report
		for _, mode := range []string{"direct", "local", "shared"} {
			r, err := w.experiment(shared, mode, pilot)
			r.RunID = hex.EncodeToString(id)
			r.WorkloadSHA256 = fmt.Sprintf("%x", sha256.Sum256(raw))
			if err != nil {
				return err
			}
			group = append(group, r)
		}
		for _, r := range group {
			if r.Complete && group[0].Complete {
				r.SavedVsDirectPct = saving(r.Online, group[0].Online)
			}
			if r.Complete && group[1].Complete {
				r.SavedVsLocalPct = saving(r.Online, group[1].Online)
				r.SavedBoundaryVsLocalPct = boundarySaving(r, group[1])
			}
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
	args := os.Args[1:]
	if len(args) == 1 && args[0] == "--center" {
		if err := runCenter(); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	if len(args) > 0 && (args[0] == "--role" || args[0] == "--merge" || args[0] == "--rehearse") {
		if err := operatorCommand(args); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	pilot := len(args) > 0 && args[0] == "--pilot"
	if pilot {
		args = args[1:]
	}
	if len(args) > 1 {
		os.Exit(2)
	}
	if len(args) == 1 {
		path = args[0]
	}
	if err := run(path, pilot); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

// RU: Сверяем выдачу с заданием независимо от результата других режимов.
// EN: Compare delivery against the workload independently of other modes.
func (w workload) complete(s stats) bool {
	expected := w.Readers * w.DocumentsPerReader * 3
	return s.Requests == expected && s.Missing == 0 && s.Origin+s.Local+s.Peer == expected && s.DeliveredBytes == int64(expected*w.BytesPerDocument)
}

// RU: Не вычисляем выгоду для неполного опыта или несопоставимых границ.
// EN: Suppress savings for incomplete runs or incomparable boundaries.
func boundarySaving(r, base report) *float64 {
	if !r.Complete || !base.Complete || r.Boundary != base.Boundary || r.Stand != base.Stand || r.Shared != base.Shared || r.WorkloadSHA256 != base.WorkloadSHA256 || r.RunID != base.RunID || r.OnlineBoundaryBytes == nil || base.OnlineBoundaryBytes == nil || *base.OnlineBoundaryBytes <= 0 {
		return nil
	}
	v := 100 * (1 - float64(*r.OnlineBoundaryBytes)/float64(*base.OnlineBoundaryBytes))
	return &v
}
