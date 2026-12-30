package main

import (
	"context"
	"crypto/tls"
	"io"
	"net/http"
	"testing"
	"time"

	"github.com/KAPIBARICHBLUEBRRIEV/FurWolf/internal/feeds"
)

// RU: Новый профиль ищет доступные реплики после отключения двух участников.
// EN: A fresh profile discovers surviving replicas after two participants leave.
func TestPilotDiscovery(t *testing.T) {
	w := workload{Readers: 2, DocumentsPerReader: 2, BytesPerDocument: 1024}
	r, err := w.experiment(1, "shared", true)
	if err != nil {
		t.Fatal(err)
	}
	if !r.Complete || r.Online.Origin != 4 || r.Online.Peer != 2 || r.Online.Local != 6 || r.Stand != "loopback-pilot" {
		t.Fatal(r)
	}
	outage := r.Phases["outage"]
	if outage.Missing != 1 || outage.Peer != 1 || outage.Origin != 0 || outage.Traffic.Queries.Connections == 0 {
		t.Fatal(outage)
	}
	cold := r.Phases["cold"].Traffic
	if cold.Catalogs.Bytes == 0 || cold.Queries.Bytes == 0 || cold.Retries.Connections != 1 || cold.Checks.Connections != 1 {
		t.Fatal(cold)
	}
	var online int64
	for name, s := range r.Phases {
		m := s.Traffic
		var tlsTotal, boundaryTotal int64
		for _, f := range []flow{m.Bodies, m.Retries, m.Catalogs, m.Queries, m.Checks} {
			tlsTotal += f.Bytes
			boundaryTotal += f.BoundaryBytes
		}
		if boundaryTotal != m.BoundaryIn+m.BoundaryOut || boundaryTotal-tlsTotal != m.Delta || m.Review != (m.Delta != 0) || m.Bodies.Bytes+m.Retries.Bytes != s.OriginTLS+s.PeerTLS || m.Checks.Connections != s.Peer {
			t.Fatal(name, m)
		}
		if name != "outage" {
			online += boundaryTotal
		}
	}
	if r.OnlineBoundaryBytes == nil || *r.OnlineBoundaryBytes != online {
		t.Fatal("outage included or incomplete accounting")
	}
}

// RU: Не допускаем сравнения разных нагрузок или неполных установленных объёмов.
// EN: Reject mismatched workloads and delivery below the requested volume.
func TestPilotComparison(t *testing.T) {
	w := workload{Readers: 2, DocumentsPerReader: 1, BytesPerDocument: 128}
	s := stats{Requests: 6, Origin: 6, DeliveredBytes: 768}
	if !w.complete(s) {
		t.Fatal("complete run rejected")
	}
	s.DeliveredBytes--
	if w.complete(s) {
		t.Fatal("truncated delivery")
	}
	v := int64(100)
	base := report{Complete: true, OnlineBoundaryBytes: &v}
	if p := boundarySaving(base, base); p == nil || *p != 0 {
		t.Fatal(p)
	}
	for _, bad := range []report{{Complete: false, OnlineBoundaryBytes: &v}, {Complete: true}, {Complete: true, OnlineBoundaryBytes: &v, WorkloadSHA256: "other"}, {Complete: true, OnlineBoundaryBytes: &v, Boundary: "other"}} {
		if boundarySaving(bad, base) != nil || boundarySaving(base, bad) != nil {
			t.Fatal(bad)
		}
	}
	m := traffic{Bodies: flow{Bytes: 10}, BoundaryIn: 12}
	m.finish(&v, &v)
	if m.InterfaceTX != nil || !m.Review || m.Delta != 2 {
		t.Fatal(m)
	}
}

// RU: Проверяем реальное отклонение неизвестного сертификата при том же адресе узла.
// EN: Reject an unenrolled client certificate at the same live endpoint.
func TestPilotForeignCertificate(t *testing.T) {
	client, err := feeds.DemoCert()
	if err != nil {
		t.Fatal(err)
	}
	stranger, err := feeds.DemoCert()
	if err != nil {
		t.Fatal(err)
	}
	n, err := serve(t.TempDir(), nil, []tls.Certificate{client}, true)
	if err != nil {
		t.Fatal(err)
	}
	defer n.server.Close()
	defer n.edge.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	// RU: Действующий участник должен получить ответ по тому же пути.
	// EN: A registered reader must succeed on the identical path.
	n.mux.HandleFunc("/catalog/v1/0", func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "ok") })
	body, err := n.session.Catalog(ctx, 0)
	if err != nil {
		t.Fatal(err)
	}
	data, err := io.ReadAll(body)
	body.Close()
	if err != nil || string(data) != "ok" {
		t.Fatal("control request failed")
	}
	n.session.Local = stranger
	if body, err := n.session.Catalog(ctx, 0); err == nil {
		body.Close()
		t.Fatal("unknown client admitted")
	}
}
