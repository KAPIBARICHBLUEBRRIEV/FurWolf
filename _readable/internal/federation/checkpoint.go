package federation

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"time"

	"github.com/KAPIBARICHBLUEBRRIEV/FurWolf/internal/trust"
)

type snapshot struct {
	Head  Head              `json:"head"`
	Pages []json.RawMessage `json:"pages"`
}
type checkpoint struct {
	State snapshot       `json:"snapshot"`
	Proof trust.Evidence `json:"proof"`
}

// RU: stateID отделяет подпись контрольной точки от подписи обычной страницы.
// EN: stateID separates checkpoint signatures from regular page signatures.
func stateID(s snapshot) (string, error) {
	data, err := canonical(s)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%x", sha256.Sum256(append([]byte("FurWolf/checkpoint/v1\x00"), data...))), nil
}

// RU: Checkpoint сворачивает непрерывный журнал в подписанный набор действующих записей.
// EN: Checkpoint compacts a contiguous history into a signed set of active listings.
func Checkpoint(root, publisher string, pages [][]byte, seed []byte, at time.Time) ([]byte, error) {
	var result []byte
	// RU: Оставляем единственную точку на конце журнала.
	// EN: Retain a single checkpoint at the end of the log.
	err := Periodic(root, publisher, pages, len(pages), seed, at, func(raw []byte) error { result = raw; return nil })
	return result, err
}

// RU: Periodic проверяет журнал за один проход и передаёт подписанные точки через заданное число изменений.
// EN: Periodic verifies the log in one pass and emits signed checkpoints at a caller-selected interval.
func Periodic(root, publisher string, pages [][]byte, interval int, seed []byte, at time.Time, emit func([]byte) error) error {
	if len(pages) == 0 || interval <= 0 || emit == nil {
		return ErrSequence
	}
	var head Head
	active := map[string]json.RawMessage{}
	for _, raw := range pages {
		p, err := decode(root, publisher, raw)
		if err != nil {
			return err
		}
		c := p.Change
		if c.Cursor != head.Cursor+1 || c.Previous != head.Digest {
			return ErrSequence
		}
		if c.Remove {
			delete(active, c.Capture)
		} else {
			active[c.Capture] = raw
		}
		head = Head{c.Cursor, p.Proof.CaptureID}

		if head.Cursor%int64(interval) == 0 {
			point, err := signState(head, active, publisher, seed, at)
			if err != nil {
				return err
			}
			if err = emit(point); err != nil {
				return err
			}
		}
	}
	return nil
}

// RU: signState сортирует активные записи для воспроизводимой подписи состояния.
// EN: signState sorts active records for a reproducible state signature.
func signState(head Head, active map[string]json.RawMessage, publisher string, seed []byte, at time.Time) ([]byte, error) {
	state := snapshot{Head: head, Pages: []json.RawMessage{}}
	var ids []string
	for id := range active {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		state.Pages = append(state.Pages, active[id])
	}
	hash, err := stateID(state)
	if err != nil {
		return nil, err
	}
	proof, err := trust.Sign(seed, hash, "publication", scope, at)
	if err != nil {
		return nil, err
	}
	if proof.Signer != publisher {
		return nil, errors.New("wrong checkpoint signer")
	}
	return canonical(checkpoint{state, proof})
}

// RU: Bootstrap устанавливает проверенную точку только в пустую подписку одной транзакцией.
// EN: Bootstrap atomically installs a verified checkpoint for an empty subscription only.
func Bootstrap(root, publisher string, raw []byte) (Head, error) {
	var cp checkpoint
	if err := json.Unmarshal(raw, &cp); err != nil {
		return Head{}, err
	}
	encoded, err := canonical(cp)
	s := cp.State
	if err != nil || !bytes.Equal(encoded, raw) || s.Pages == nil || s.Head.Cursor < 1 || s.Head.Cursor > 1<<53-1 || !validID(s.Head.Digest) || cp.Proof.Signer != publisher {
		return Head{}, ErrSequence
	}
	ok, err := trust.Granted(root, publisher, "publication", scope)
	if err != nil || !ok {
		return Head{}, errors.New("untrusted checkpoint")
	}
	hash, err := stateID(s)
	if err != nil {
		return Head{}, err
	}
	if err = trust.Verify(cp.Proof, hash, "publication", scope); err != nil {
		return Head{}, err
	}
	db, err := open(root)
	if err != nil {
		return Head{}, err
	}
	defer db.Close()
	tx, err := db.Begin()
	if err != nil {
		return Head{}, err
	}
	defer tx.Rollback()
	if _, err = tx.Exec("INSERT INTO feed_heads VALUES(?,?,?)", publisher, s.Head.Cursor, s.Head.Digest); err != nil {
		return Head{}, err
	}
	prior := ""
	seen := map[int64]bool{}
	for _, page := range s.Pages {
		p, err := decode(root, publisher, page)
		if err != nil {
			return Head{}, err
		}
		c := p.Change
		if c.Remove || c.Capture <= prior || seen[c.Cursor] || c.Cursor > s.Head.Cursor || (c.Cursor == s.Head.Cursor && p.Proof.CaptureID != s.Head.Digest) {
			return Head{}, ErrSequence
		}
		seen[c.Cursor] = true
		prior = c.Capture
		if err = insertPage(tx, publisher, c, page); err != nil {
			return Head{}, err
		}
	}
	if err = tx.Commit(); err != nil {
		return Head{}, err
	}
	return s.Head, nil
}
