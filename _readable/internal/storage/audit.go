package storage

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"os"

	"github.com/KAPIBARICHBLUEBRRIEV/FurWolf/internal/store"
	"github.com/KAPIBARICHBLUEBRRIEV/FurWolf/internal/transport"
	"github.com/KAPIBARICHBLUEBRRIEV/FurWolf/internal/trust"
)

// RU: AuditResult отделяет совпадения ответов от проверенных загрузок и разрешений на удаление.
// EN: AuditResult separates matching replies from verified downloads and deletion decisions.
type AuditResult struct {
	Matched, Unavailable []string
	ResponseBytes        int64
}

// RU: answer использует публичный запрос как параметр HMAC и проверяет те же байты по хешу снимка.
// EN: answer uses the public challenge as the HMAC parameter and checks the same bytes against the snapshot.
func answer(file *os.File, hash string, size int64, nonce []byte) ([]byte, error) {
	mac := hmac.New(sha256.New, nonce)
	digest := sha256.New()
	n, err := io.Copy(io.MultiWriter(mac, digest), io.NewSectionReader(file, 0, size+1))
	if err != nil {
		return nil, err
	}
	if n != size || hex.EncodeToString(digest.Sum(nil)) != hash {
		return nil, store.ErrIntegrity
	}
	return mac.Sum(nil), nil
}

// RU: respond выдаёт только ответ фиксированной длины после проверки полномочий в ServeLease.
// EN: respond returns only a fixed-length reply after ServeLease checks permissions.
func respond(w http.ResponseWriter, root, hash string, size int64, values []string) {
	if len(values) != 1 || len(values[0]) != 64 {
		http.Error(w, "invalid challenge", 400)
		return
	}
	nonce, err := hex.DecodeString(values[0])
	if err != nil {
		http.Error(w, "invalid challenge", 400)
		return
	}
	f, err := store.Open(root, hash)
	if err != nil {
		http.Error(w, "unavailable", 503)
		return
	}
	defer f.Close()
	reply, err := answer(f, hash, size, nonce)
	if err != nil {
		http.Error(w, "unavailable", 503)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("FurWolf-Response", "1")
	w.Write(reply)
}

// RU: Audit требует местный эталон и использует новый запрос для каждого узла. Состояние ремонта не меняется.
// EN: Audit requires a local reference and a fresh challenge per peer. Repair state is unchanged.
func (m Monitor) Audit(ctx context.Context, r Receiver) (AuditResult, error) {
	var out AuditResult
	if err := ctx.Err(); err != nil {
		return out, err
	}
	if _, err := r.identities(); err != nil {
		return out, err
	}
	b, state, err := trust.Check(r.Root, m.Bundle, m.ID)
	if err != nil {
		return out, err
	}
	if state != trust.Trusted {
		return out, errors.New("untrusted audit reference")
	}
	c := b.Capture
	f, err := store.Open(r.Root, c.Hash)
	if err != nil {
		return out, err
	}
	defer f.Close()
	for _, p := range r.Peers {
		if err := ctx.Err(); err != nil {
			return out, err
		}
		var nonce [32]byte
		rand.Read(nonce[:])
		expected, err := answer(f, c.Hash, c.Size, nonce[:])
		if err != nil {
			return out, err
		}
		session := transport.Session{Peer: p, Local: r.Identity}
		body, err := session.Challenge(ctx, c.Hash, nonce)
		matched := false
		if err == nil {
			data, readErr := io.ReadAll(io.LimitReader(body, sha256.Size+1))
			body.Close()
			out.ResponseBytes += int64(len(data))
			matched = readErr == nil && hmac.Equal(data, expected)
		}
		if err := ctx.Err(); err != nil {
			return out, err
		}
		if matched {
			out.Matched = append(out.Matched, keyID(p.Certificate))
		} else {
			out.Unavailable = append(out.Unavailable, keyID(p.Certificate))
		}
	}
	return out, nil
}
