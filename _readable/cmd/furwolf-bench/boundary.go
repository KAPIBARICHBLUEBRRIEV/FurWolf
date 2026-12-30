package main

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

type flow struct {
	Bytes, BoundaryBytes int64
	Connections          int
}
type traffic struct {
	Bodies, Catalogs, Queries, Checks, Retries flow
	BoundaryIn, BoundaryOut                    int64
	InterfaceTX                                *int64
	Delta                                      int64
	Review                                     bool
}
type crossing struct{ in, out int64 }
type boundary struct {
	net.Listener
	completed chan crossing
	accepted  atomic.Int64
	collected int64
}

// RU: Независимый счётчик пересылает зашифрованный поток только на локальный порт стенда.
// EN: Independently relay ciphertext only to the local lab socket.
func startBoundary(target net.Addr) (*boundary, error) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	b := &boundary{Listener: ln, completed: make(chan crossing, 512)}
	go b.run(target.String())
	return b, nil
}

// RU: Последовательные сеансы получают по одному измерению в обоих направлениях.
// EN: Produce one bidirectional sample per serial session.
func (b *boundary) run(target string) {
	for {
		c, err := b.Accept()
		if err != nil {
			return
		}
		b.accepted.Add(1)
		b.completed <- forward(c, target)
	}
}

// RU: Учитываем байты, записанные на границе, независимо от счётчика HTTP-сервера.
// EN: Measure writes at the boundary independently of the HTTP server counter.
func forward(c net.Conn, target string) crossing {
	defer c.Close()
	s, err := net.DialTimeout("tcp4", target, 3*time.Second)
	if err != nil {
		return crossing{}
	}
	defer s.Close()
	deadline := time.Now().Add(20 * time.Second)
	c.SetDeadline(deadline)
	s.SetDeadline(deadline)
	sent := make(chan int64, 1)
	// RU: Пересылаем запрос параллельно с ответом и сохраняем полузакрытие TCP.
	// EN: Forward requests concurrently with responses, preserving TCP half-close.
	go func() {
		n, _ := io.Copy(s, c)
		s.(*net.TCPConn).CloseWrite()
		sent <- n
	}()
	n, _ := io.Copy(c, s)
	c.(*net.TCPConn).CloseWrite()
	return crossing{<-sent, n}
}

// RU: После последовательной операции собираем также все страницы многошаговой синхронизации.
// EN: Drain every connection of a completed serial operation, including multi-page sync.
func (n node) collect(ctx context.Context, t *traffic, f *flow) error {
	b := n.edge
	for b.collected < b.accepted.Load() {
		select {
		case x := <-b.completed:
			f.BoundaryBytes += x.in + x.out
			t.BoundaryIn += x.in
			t.BoundaryOut += x.out
		case <-ctx.Done():
			return ctx.Err()
		}
		select {
		case size := <-n.done:
			if size <= 0 {
				return errors.New("empty TLS measurement")
			}
			f.Bytes += size
			f.Connections++
		case <-ctx.Done():
			return ctx.Err()
		}
		b.collected++
	}
	return nil
}

// RU: На Linux берём только TX петли. RX отражает те же пакеты.
// EN: Sample only loopback TX on Linux. RX mirrors the same packets.
func loopTX() *int64 {
	raw, err := os.ReadFile("/proc/net/dev")
	if err != nil {
		return nil
	}
	for _, line := range strings.Split(string(raw), "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 10 && fields[0] == "lo:" {
			v, err := strconv.ParseInt(fields[9], 10, 64)
			if err == nil {
				return &v
			}
		}
	}
	return nil
}

// RU: Не прибавляем измерения разных слоёв. Нулевой счётчик при передаче считаем недоступным.
// EN: Never add layers. Treat a stalled interface counter during transfers as unavailable.
func (t *traffic) finish(before, after *int64) {
	sum := t.Bodies.Bytes + t.Catalogs.Bytes + t.Queries.Bytes + t.Checks.Bytes + t.Retries.Bytes
	t.Delta = t.BoundaryIn + t.BoundaryOut - sum
	t.Review = t.Delta != 0
	if before != nil && after != nil && *after >= *before && (*after > *before || sum == 0) {
		v := *after - *before
		t.InterfaceTX = &v
	}
}
