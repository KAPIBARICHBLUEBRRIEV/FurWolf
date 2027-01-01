package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"time"

	"golang.org/x/net/ipv4"
)

const beaconPort = 48616
const beaconHeader = "FurWolf-LAN/1\n"

type candidate struct {
	ID, Address string
	raw         []byte
	expires     time.Time
}

// RU: Выбираем ровно тот интерфейс, чей адрес оператор указал в панели.
// EN: Match the exact interface address selected by the operator.
func discoveryInterface(ip string) (*net.Interface, netip.Prefix, error) {
	if ip == "127.0.0.1" {
		return nil, netip.MustParsePrefix("127.0.0.1/32"), nil
	}
	all, err := net.Interfaces()
	if err != nil {
		return nil, netip.Prefix{}, err
	}
	for _, item := range all {
		if item.Flags&net.FlagUp == 0 {
			continue
		}
		addrs, _ := item.Addrs()
		for _, a := range addrs {
			p, err := netip.ParsePrefix(a.String())
			if err == nil && p.Addr().Is4() && p.Addr().IsPrivate() && p.Addr().String() == ip {
				return &item, p, nil
			}
		}
	}
	return nil, netip.Prefix{}, errors.New("Выберите доступный интерфейс локальной сети.")
}

// RU: При локальной репетиции не отправляем пакеты за пределы одного компьютера.
// EN: Keep rehearsal packets on the local host.
func beaconTarget(local bool) *net.UDPAddr {
	ip := net.IPv4(239, 255, 71, 16)
	if local {
		ip = net.IPv4(127, 0, 0, 1)
	}
	return &net.UDPAddr{IP: ip, Port: beaconPort}
}

// RU: Отправляем только открытое приглашение по явному запросу до отмены или допуска.
// EN: Announce only the public invitation on request until cancellation or approval.
func advertise(inv invitation) (func(), error) {
	iface, prefix, err := discoveryInterface(inv.IP)
	if err != nil {
		return nil, err
	}
	target := beaconTarget(iface == nil)
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: prefix.Addr().AsSlice()})
	if err != nil {
		return nil, err
	}
	if iface != nil {
		packet := ipv4.NewPacketConn(conn)
		if err = packet.SetMulticastInterface(iface); err == nil {
			err = packet.SetMulticastTTL(1)
		}
		if err != nil {
			conn.Close()
			return nil, err
		}
	}
	raw, err := json.Marshal(inv)
	if err != nil {
		conn.Close()
		return nil, err
	}
	msg := append([]byte(beaconHeader), raw...)
	if _, err = conn.WriteToUDP(msg, target); err != nil {
		conn.Close()
		return nil, err
	}
	stop := make(chan struct{})
	done := make(chan struct{})
	// RU: Периодический сигнал не требует перечня адресов и не запрашивает ответа.
	// EN: Periodic advertisements require no address list or response.
	go func() {
		defer close(done)
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-stop:
				return
			case <-ticker.C:
				conn.WriteToUDP(msg, target)
			}
		}
	}()
	// RU: Дожидаемся остановки перед закрытием порта и выдачей нового приглашения.
	// EN: Wait for shutdown before closing the port and issuing another invitation.
	return func() { close(stop); conn.Close(); <-done }, nil
}

// RU: Связываем видимый адрес с отправителем пакета, не позволяя подставить третий узел.
// EN: Bind the advertised IP to the datagram source to prevent third-party redirects.
func parseBeacon(packet []byte, src netip.Addr, prefix netip.Prefix) (candidate, bool) {
	var inv invitation
	raw, ok := bytes.CutPrefix(packet, []byte(beaconHeader))
	if !ok || len(packet) > 1400 || !prefix.Contains(src) || !allowedIP(src) || src.IsLoopback() != prefix.Addr().IsLoopback() || json.Unmarshal(raw, &inv) != nil || inv.IP != src.String() || inv.Version != 1 || inv.Info.Port == 0 || len(inv.Info.Certificate) == 0 {
		return candidate{}, false
	}
	sum := sha256.Sum256(raw)
	return candidate{ID: fmt.Sprintf("%x", sum), Address: netip.AddrPortFrom(src, inv.Info.Port).String(), raw: bytes.Clone(raw), expires: time.Now().Add(30 * time.Second)}, true
}

// RU: Слушаем объявления две с половиной секунды. До выбора пользователем соединений нет.
// EN: Listen for 2.5 seconds without connecting to any candidate until selected.
func findHosts(ip string) (map[string]candidate, error) {
	iface, prefix, err := discoveryInterface(ip)
	if err != nil {
		return nil, err
	}
	var conn *net.UDPConn
	if iface == nil {
		conn, err = net.ListenUDP("udp4", beaconTarget(true))
	} else {
		conn, err = net.ListenMulticastUDP("udp4", iface, beaconTarget(false))
	}
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	until := time.Now().Add(2500 * time.Millisecond)
	if err = conn.SetReadDeadline(until); err != nil {
		return nil, err
	}
	results := map[string]candidate{}
	var buf [1401]byte
	for time.Now().Before(until) && len(results) < 64 {
		n, src, err := conn.ReadFromUDPAddrPort(buf[:])
		if err != nil {
			if e, ok := err.(net.Error); ok && e.Timeout() {
				break
			}
			return nil, err
		}
		if item, ok := parseBeacon(buf[:n], src.Addr().Unmap(), prefix); ok {
			results[item.ID] = item
		}
	}
	return results, nil
}
