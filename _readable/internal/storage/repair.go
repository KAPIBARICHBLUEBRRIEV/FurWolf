package storage

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/KAPIBARICHBLUEBRRIEV/FurWolf/internal/node"
	"github.com/KAPIBARICHBLUEBRRIEV/FurWolf/internal/store"
	"github.com/KAPIBARICHBLUEBRRIEV/FurWolf/internal/transport"
	"github.com/KAPIBARICHBLUEBRRIEV/FurWolf/internal/trust"
)

// RU: Каждый участник лаборатории имеет свой профиль и явно выбранный источник передачи.
// EN: Each lab participant has its own profile and explicitly selected transfer provider.
type Member struct {
	ID, Root string
	Online   bool
	Quota    int64
	Provider transport.Provider
}

type Report struct {
	Verified, Restored, Full, Unavailable []string
	Missing                               int
	Waiting                               bool
}

// RU: Один монитор обслуживает один снимок последовательными вызовами Tick.
// EN: One monitor tracks one snapshot through sequential Tick calls.
type Monitor struct {
	ID              string
	Bundle          []byte
	Target          int
	Grace, Duration time.Duration
	since           time.Time
	tracked         string
}

// RU: distinct отвергает повторные имена и псевдонимы одного каталога участников.
// EN: distinct rejects duplicate names and aliases of the same participating directory.
func distinct(members []Member) error {
	ids := map[string]bool{}
	var dirs []os.FileInfo
	for _, m := range members {
		if ids[m.ID] || m.ID == "" || m.Quota < 0 {
			return errors.New("invalid member")
		}
		ids[m.ID] = true
		if !m.Online {
			continue
		}
		info, err := os.Stat(m.Root)
		if err != nil {
			return err
		}
		if !info.IsDir() {
			return errors.New("invalid profile")
		}
		for _, prior := range dirs {
			if os.SameFile(prior, info) {
				return errors.New("duplicate profile")
			}
		}
		dirs = append(dirs, info)
	}
	return nil
}

// RU: Tick проверяет обещания заново и после выдержки пополняет недостающие копии через FetchReplica.
// EN: Tick rechecks commitments and replenishes missing copies through FetchReplica after the grace period.
func (m *Monitor) Tick(ctx context.Context, now time.Time, members []Member) (Report, error) {
	var report Report
	if m.Target < 1 || m.Grace < 0 || m.Duration < time.Second || now.IsZero() || m.ID == "" {
		return report, errors.New("invalid replication policy")
	}
	if err := distinct(members); err != nil {
		return report, err
	}
	if m.tracked != m.ID {
		m.tracked = m.ID
		m.since = time.Time{}
	}
	var destinations []Member
	var source transport.Provider
	var hash, collection string
	var files []os.FileInfo
	// RU: Проверяем независимость файлов и после восстановления, включая попадания в кеш.
	// EN: Check distinct file identities after repair too, including cache hits.
	record := func(peer Member) error {
		info, err := os.Lstat(filepath.Join(peer.Root, "objects", hash[:2], hash))
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() {
			return errors.New("not a regular replica")
		}
		for _, prior := range files {
			if os.SameFile(prior, info) {
				return errors.New("shared replica file")
			}
		}
		files = append(files, info)
		report.Verified = append(report.Verified, peer.ID)
		return nil
	}
	for _, peer := range members {
		if err := ctx.Err(); err != nil {
			return report, err
		}
		if !peer.Online {
			continue
		}
		b, status, err := trust.Check(peer.Root, m.Bundle, m.ID)
		if err != nil {
			return report, err
		}
		if status != trust.Trusted {
			continue
		}
		hash, collection = b.Capture.Hash, b.Capture.Collection
		ok, err := Active(peer.Root, hash, collection, now)
		if err != nil {
			return report, err
		}
		if !ok {
			destinations = append(destinations, peer)
			continue
		}
		if err := record(peer); err != nil {
			return report, err
		}
		if source == nil {
			source = peer.Provider
		}
	}
	report.Missing = max(0, m.Target-len(report.Verified))
	if report.Missing == 0 {
		m.since = time.Time{}
		return report, nil
	}
	if m.since.IsZero() || now.Before(m.since) {
		m.since = now
	}
	if now.Sub(m.since) < m.Grace {
		report.Waiting = true
		return report, nil
	}
	if source == nil {
		return report, nil
	}
	for _, peer := range destinations {
		err := node.FetchReplica(ctx, peer.Root, m.Bundle, m.ID, 1<<53-1, peer.Quota, source)
		if errors.Is(err, store.ErrQuota) {
			report.Full = append(report.Full, peer.ID)
			continue
		}
		if err != nil {
			return report, fmt.Errorf("repair %s: %w", peer.ID, err)
		}
		if err := Keep(peer.Root, hash, collection, now, now.Add(m.Duration)); err != nil {
			return report, err
		}
		if err := record(peer); err != nil {
			return report, err
		}
		report.Restored = append(report.Restored, peer.ID)
		report.Missing--
		if report.Missing == 0 {
			m.since = time.Time{}
			break
		}
	}
	return report, nil
}
