package main

import "testing"

// RU: Проверяем счётчики на двух читателях и недоступность уникального документа после сбоя.
// EN: Check two-reader accounting and loss of an unreplicated item during outage.
func TestModes(t *testing.T) {
	w := workload{Readers: 2, DocumentsPerReader: 2, BytesPerDocument: 1024}
	for _, tc := range []struct {
		mode                         string
		origin, peer, local, missing int
	}{
		{"direct", 12, 0, 0, 2}, {"local", 6, 0, 6, 2}, {"shared", 4, 2, 6, 1},
	} {
		r, err := w.run(1, tc.mode)
		if err != nil {
			t.Fatal(err)
		}
		s := r.Online
		if s.Requests != 12 || s.DeliveredBytes != 12288 || s.Origin != tc.origin || s.Peer != tc.peer || s.Local != tc.local || s.Missing != 0 || r.Phases["outage"].Missing != tc.missing {
			t.Fatal(tc, r)
		}
		if s.OriginTLS <= int64(tc.origin*1024) || s.PeerTLS < int64(tc.peer*1024) || tc.peer == 0 && s.PeerTLS != 0 {
			t.Fatal("incorrect counters", s)
		}
	}
}

// RU: Исключаем ложную экономию при потерях и проверяем границу процентиля.
// EN: Reject savings from incomplete delivery and check the percentile boundary.
func TestMetrics(t *testing.T) {
	base := stats{Requests: 1, DeliveredBytes: 100, OriginTLS: 110}
	other := base
	other.OriginTLS = 55
	if p := saving(other, base); p == nil || *p != 50 {
		t.Fatal(p)
	}
	other.Missing = 1
	if saving(other, base) != nil || saving(stats{}, stats{}) != nil {
		t.Fatal("invalid comparison")
	}
	var data []int64
	for i := int64(20); i > 0; i-- {
		data = append(data, i)
	}
	if p95(data) != 19 {
		t.Fatal(data)
	}
}
