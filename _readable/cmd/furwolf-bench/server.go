package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/KAPIBARICHBLUEBRRIEV/FurWolf/internal/feeds"
	"github.com/KAPIBARICHBLUEBRRIEV/FurWolf/internal/transport"
)

type meter struct {
	net.Conn
	bytes atomic.Int64
	once  sync.Once
	done  chan int64
}

// RU: Считаем прочитанные сервером байты под слоем TLS.
// EN: Count bytes read by the server below TLS.
func (c *meter) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.bytes.Add(int64(n))
	return n, err
}

// RU: Учитываем только фактически отправленные байты.
// EN: Account for bytes actually sent.
func (c *meter) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	c.bytes.Add(int64(n))
	return n, err
}

// RU: Отдаём сумму обоих направлений один раз при закрытии соединения.
// EN: Publish the bidirectional count once at connection close.
func (c *meter) Close() error {
	err := c.Conn.Close()
	// RU: Повторное закрытие не создаёт второго измерения.
	// EN: Repeated closes must not produce another sample.
	c.once.Do(func() { c.done <- c.bytes.Load() })
	return err
}

type listener struct {
	net.Listener
	done chan int64
}

// RU: Каждое соединение стенда получает независимый счётчик.
// EN: Give every lab connection its own counter.
func (l listener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &meter{Conn: c, done: l.done}, nil
}

type node struct {
	server  *http.Server
	edge    *boundary
	mux     *http.ServeMux
	session transport.Session
	done    chan int64
}

// RU: Публикуем только выбранные тестовые объекты через взаимный TLS на обратной петле.
// EN: Serve only the selected fixtures over mutual TLS on loopback.
func serve(root string, objects map[string]bool, clients []tls.Certificate, pilot bool) (node, error) {
	server, err := feeds.DemoCert()
	if err != nil {
		return node{}, err
	}
	cfg, err := transport.TLSFor(server, clients[0].Leaf)
	if err != nil {
		return node{}, err
	}
	cfg.ClientCAs = x509.NewCertPool()
	for _, client := range clients {
		cfg.ClientCAs.AddCert(client.Leaf)
	}
	// RU: После штатной проверки TLS допускаем только точные сертификаты участников.
	// EN: After normal TLS validation, admit only exact participant leaf certificates.
	cfg.VerifyConnection = func(s tls.ConnectionState) error {
		for _, client := range clients {
			if len(s.PeerCertificates) == 1 && bytes.Equal(s.PeerCertificates[0].Raw, client.Leaf.Raw) {
				return nil
			}
		}
		return errors.New("unknown reader")
	}
	mux := http.NewServeMux()
	for hash := range objects {
		mux.Handle("/objects/"+hash, transport.ShareOne(root, hash))
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return node{}, err
	}
	n := node{mux: mux, server: transport.ReplicaServer(cfg, mux), done: make(chan int64, 512)}
	address := ln.Addr()
	if pilot {
		n.edge, err = startBoundary(address)
		if err != nil {
			ln.Close()
			return node{}, err
		}
		address = n.edge.Addr()
	}
	n.session = transport.Session{Local: clients[0], Peer: transport.Peer{Certificate: server.Leaf, Address: netip.MustParseAddrPort(address.String())}}
	go n.server.ServeTLS(listener{ln, n.done}, "", "")
	return n, nil
}

// RU: Запросы последовательны, один запрос соответствует одному соединению без keep-alive.
// EN: Requests are serial, each using one connection with keep-alive disabled.
func (n node) fetch(hash string, start time.Time) ([]byte, int64, int64, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	body, err := n.session.Open(ctx, hash)
	if err != nil {
		return nil, 0, 0, err
	}
	data, first, err := read(body, start)
	if err != nil {
		return nil, 0, 0, err
	}
	select {
	case count := <-n.done:
		return data, first, count, nil
	case <-ctx.Done():
		return nil, 0, 0, ctx.Err()
	}
}

// RU: Засекаем первый байт тела, затем дочитываем объект для проверки.
// EN: Timestamp the first payload byte, then consume the rest for verification.
func read(body io.ReadCloser, start time.Time) ([]byte, int64, error) {
	defer body.Close()
	var first [1]byte
	if _, err := io.ReadFull(body, first[:]); err != nil {
		return nil, 0, err
	}
	elapsed := time.Since(start).Microseconds()
	tail, err := io.ReadAll(body)
	return append(first[:], tail...), elapsed, err
}
