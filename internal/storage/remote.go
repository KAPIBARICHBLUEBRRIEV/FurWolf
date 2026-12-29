package storage

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"time"

	"github.com/KAPIBARICHBLUEBRRIEV/FurWolf/internal/catalog"
	"github.com/KAPIBARICHBLUEBRRIEV/FurWolf/internal/node"
	"github.com/KAPIBARICHBLUEBRRIEV/FurWolf/internal/store"
	"github.com/KAPIBARICHBLUEBRRIEV/FurWolf/internal/transport"
	"github.com/KAPIBARICHBLUEBRRIEV/FurWolf/internal/trust"
)

// RU: ServeLease разрешает одному клиенту читать один объект только при действующем доверии и обязательстве.
// EN: ServeLease allows one client to read one object only while trust and the lease hold.
func ServeLease(root string, raw []byte, id string, local tls.Certificate, reader *x509.Certificate) (*http.Server, error) {
	cfg, err := transport.TLSFor(local, reader)
	if err != nil {
		return nil, err
	}
	// RU: Перечитываем разрешение при каждом запросе, чтобы учитывать отзыв без перезапуска.
	// EN: Recheck authorization on every request so revocations take effect without restarting.
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 {
			http.Error(w, "unauthorized", 403)
			return
		}
		b, state, err := trust.Check(root, raw, id)
		if err != nil || state != trust.Trusted {
			http.NotFound(w, r)
			return
		}
		c := b.Capture
		challenges := r.Header.Values("FurWolf-Challenge")
		path := "/objects/"
		if len(challenges) > 0 {
			path = "/checks/"
		}
		if r.Method != http.MethodGet || r.URL.Path != path+c.Hash {
			http.NotFound(w, r)
			return
		}
		ok, err := Active(root, c.Hash, c.Collection, time.Now())
		if err != nil || !ok {
			http.NotFound(w, r)
			return
		}
		if len(challenges) > 0 {
			respond(w, root, c.Hash, c.Size, challenges)
			return
		}
		transport.ShareOne(root, c.Hash).ServeHTTP(w, r)
	})
	return transport.ReplicaServer(cfg, handler), nil
}

// RU: Receiver имеет доступ к одному местному каталогу. Удалённые узлы заданы адресами и сертификатами.
// EN: Receiver can access one local profile. Remote nodes are specified by address and certificate.
type Receiver struct {
	Root     string
	Identity tls.Certificate
	Peers    []transport.Peer
	Quota    int64
}

// RU: keyID различает ключи участников даже при смене сертификата.
// EN: keyID identifies participants by key even across certificate renewals.
func keyID(cert *x509.Certificate) string {
	sum := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	return hex.EncodeToString(sum[:])
}

// RU: identities исключает повторные адреса, повторные ключи и самопроверку.
// EN: identities rejects duplicate endpoints, duplicate keys and self checks.
func (r Receiver) identities() (string, error) {
	if len(r.Identity.Certificate) != 1 || r.Identity.PrivateKey == nil || r.Quota < 0 {
		return "", errors.New("invalid receiver")
	}
	cert, err := x509.ParseCertificate(r.Identity.Certificate[0])
	if err != nil {
		return "", err
	}
	local := keyID(cert)
	ids := map[string]bool{local: true}
	addresses := map[netip.AddrPort]bool{}
	for _, p := range r.Peers {
		if p.Certificate == nil || ids[keyID(p.Certificate)] || addresses[p.Address] {
			return "", errors.New("invalid or duplicate peer")
		}
		addresses[p.Address] = true
		ids[keyID(p.Certificate)] = true
	}
	return local, nil
}

// RU: readProof читает не более размера плюс один байт и сверяет весь поток с подписанным хешем.
// EN: readProof reads at most size plus one and checks the full stream against the signed digest.
func readProof(ctx context.Context, s transport.Session, hash string, size int64) bool {
	body, err := s.Open(ctx, hash)
	if err != nil {
		return false
	}
	defer body.Close()
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(body, size+1))
	return err == nil && n == size && hex.EncodeToString(h.Sum(nil)) == hash
}

// RU: delay хранит начало дефицита в SQLite, сбрасывает его при восстановлении и смене цели.
// EN: delay persists the shortfall start in SQLite, resetting on recovery or a changed target.
func (m Monitor) delay(ctx context.Context, root string, now time.Time, missing int) (bool, error) {
	db, err := catalog.OpenObjects(root, true)
	if err != nil {
		return false, err
	}
	defer db.Close()
	if missing == 0 {
		_, err = db.ExecContext(ctx, "DELETE FROM deficits WHERE capture_id=?", m.ID)
		return false, err
	}
	var ns int64
	err = db.QueryRowContext(ctx, `INSERT INTO deficits(capture_id,target,since_ns) VALUES(?,?,?)
 ON CONFLICT(capture_id) DO UPDATE SET
 since_ns=CASE WHEN target<>excluded.target THEN excluded.since_ns ELSE min(since_ns,excluded.since_ns) END,
 target=excluded.target RETURNING since_ns`, m.ID, m.Target, now.UnixNano()).Scan(&ns)
	if err != nil {
		return false, err
	}
	return now.Sub(time.Unix(0, ns)) < m.Grace, nil
}

// RU: Poll измеряет доступность по фактическим ответам и восстанавливает только локальную копию.
// EN: Poll measures availability from actual responses and repairs only the local copy.
func (m Monitor) Poll(ctx context.Context, now time.Time, r Receiver) (Report, error) {
	var out Report
	if m.Target < 1 || m.Duration < time.Second || m.Grace < 0 || now.IsZero() {
		return out, errors.New("invalid replication policy")
	}
	if err := ctx.Err(); err != nil {
		return out, err
	}
	local, err := r.identities()
	if err != nil {
		return out, err
	}
	b, state, err := trust.Check(r.Root, m.Bundle, m.ID)
	if err != nil {
		return out, err
	}
	if state != trust.Trusted {
		return out, fmt.Errorf("signer: %s", state)
	}
	c := b.Capture
	held, err := Active(r.Root, c.Hash, c.Collection, now)
	if err != nil {
		return out, err
	}
	if held {
		out.Verified = append(out.Verified, local)
	}
	var sources []transport.Session
	for _, peer := range r.Peers {
		s := transport.Session{Peer: peer, Local: r.Identity}
		if readProof(ctx, s, c.Hash, c.Size) {
			out.Verified = append(out.Verified, keyID(peer.Certificate))
			sources = append(sources, s)
		} else {
			out.Unavailable = append(out.Unavailable, keyID(peer.Certificate))
		}
		if err := ctx.Err(); err != nil {
			return out, err
		}
	}
	out.Missing = max(0, m.Target-len(out.Verified))
	out.Waiting, err = m.delay(ctx, r.Root, now, out.Missing)
	if err != nil || out.Waiting || out.Missing == 0 || held {
		return out, err
	}
	for _, source := range sources {
		err = node.FetchReplica(ctx, r.Root, m.Bundle, m.ID, c.Size, r.Quota, source)
		if errors.Is(err, store.ErrQuota) {
			out.Full = append(out.Full, local)
			return out, nil
		}
		if err != nil {
			if ctx.Err() != nil {
				return out, ctx.Err()
			}
			continue
		}
		if err = Keep(r.Root, c.Hash, c.Collection, now, now.Add(m.Duration)); err != nil {
			return out, err
		}
		out.Restored = append(out.Restored, local)
		out.Verified = append(out.Verified, local)
		out.Missing--
		if out.Missing == 0 {
			_, err = m.delay(ctx, r.Root, now, 0)
		}
		return out, err
	}
	return out, err
}
