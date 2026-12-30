package federation

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"github.com/KAPIBARICHBLUEBRRIEV/FurWolf/internal/trust"
	"time"
)

// RU: Подписываем снятие действующей записи своего каталога без изменения локальной головы.
// EN: Sign a withdrawal for an active listing in our own feed without advancing the local head.
func PrepareWithdrawal(root, id string, seed []byte, at time.Time) ([]byte, error) {
	if len(seed) != ed25519.SeedSize || !validID(id) {
		return nil, errors.New("invalid seed or ID")
	}
	key := ed25519.NewKeyFromSeed(seed)
	defer clear(key)
	pub := hex.EncodeToString(key.Public().(ed25519.PublicKey))
	db, err := open(root)
	if err != nil {
		return nil, err
	}
	defer db.Close()
	tx, err := db.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	head, err := current(tx, pub)
	if err != nil {
		return nil, err
	}
	var raw []byte
	if err = tx.QueryRow("SELECT page FROM feed_text WHERE publisher=? AND capture=?", pub, id).Scan(&raw); err != nil {
		return nil, err
	}
	// RU: Отозванный наблюдатель не должен мешать издателю удалить запись.
	// EN: Revoking the observer must not prevent publisher withdrawal.
	var page Page
	allowed, err := trust.Granted(root, pub, "publication", scope)
	if err != nil || !allowed || json.Unmarshal(raw, &page) != nil || page.Proof.Signer != pub || page.Change.Capture != id || page.Change.Remove {
		return nil, errors.New("invalid publisher or listing")
	}
	hash, err := digest(page.Change)
	if err != nil || trust.Verify(page.Proof, hash, "publication", scope) != nil {
		return nil, errors.New("invalid listing")
	}
	data, _, err := Withdraw(head, id, seed, at)
	return data, err
}

// RU: Отдельный вход для снятия не позволяет опубликовать новую запись.
// EN: This withdrawal-only entry point cannot introduce a new listing.
func ApplyWithdrawal(root, publisher string, raw []byte) error {
	p, err := decode(root, publisher, raw)
	if err != nil {
		return err
	}
	if !p.Change.Remove {
		return errors.New("expected signed withdrawal")
	}
	_, err = Apply(root, publisher, raw)
	return err
}
