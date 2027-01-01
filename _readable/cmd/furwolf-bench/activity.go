package main

import (
	"net"
	"sort"
	"sync"
	"time"
)

type visit struct {
	IP, Kind, Last string
	Count          int
}
type activity struct {
	mu          sync.Mutex
	recent      map[string]visit
	guest, peer int
}

// RU: Храним адреса только в памяти для локальной панели, группируя запросы по IP и роли.
// EN: Keep IPs in memory for the local panel only, grouping requests by IP and role.
func (a *activity) record(remote string, guest bool) {
	ip, _, err := net.SplitHostPort(remote)
	if err != nil {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.recent == nil {
		a.recent = make(map[string]visit)
	}
	kind := "Узел TLS"
	if guest {
		kind = "Гость HTTP"
		a.guest++
	} else {
		a.peer++
	}
	key := kind + ip
	if _, exists := a.recent[key]; !exists && len(a.recent) >= 128 {
		return
	}
	v := a.recent[key]
	v.IP = ip
	v.Kind = kind
	v.Count++
	v.Last = time.Now().Format("15:04:05")
	a.recent[key] = v
}

// RU: Копируем историю до формирования HTML. В отчёт возвращаем только числа.
// EN: Snapshot history before rendering. Only counts are used in exported diagnostics.
func (a *activity) snapshot() ([]visit, int, int) {
	a.mu.Lock()
	defer a.mu.Unlock()
	var result []visit
	for _, row := range a.recent {
		result = append(result, row)
	}
	// RU: Стабильный порядок адресов при обновлении страницы.
	// EN: Keep addresses in a stable order across refreshes.
	sort.Slice(result, func(i, j int) bool { return result[i].Kind+result[i].IP < result[j].Kind+result[j].IP })
	return result, a.peer, a.guest
}
