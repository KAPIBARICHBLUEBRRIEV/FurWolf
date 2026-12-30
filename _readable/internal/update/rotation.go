package update

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/theupdateframework/go-tuf/v2/metadata/trustedmetadata"
)

type Status struct {
	Version     int64     `json:"rootVersion"`
	Fingerprint string    `json:"rootSHA256"`
	Expires     time.Time `json:"expires"`
	Floor       int64     `json:"releaseFloor"`
}

// RU: Читаем корень под блокировкой, чтобы два оператора не затёрли изменения друг друга.
// EN: Lock before reading the root so concurrent operators cannot overwrite each other.
func withRoot(state string, action func(cache, *trustedmetadata.TrustedMetadata, string) error) error {
	db, err := open(state)
	if err != nil {
		return err
	}
	defer db.Close()
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	store := cache{tx}
	raw, err := store.Load(context.Background(), "root")
	if err != nil {
		return err
	}
	trusted, err := trustedmetadata.New(raw)
	if err != nil {
		return err
	}
	if err = action(store, trusted, fmt.Sprintf("%x", sha256.Sum256(raw))); err != nil {
		return err
	}
	return tx.Commit()
}

// RU: Показываем состояние даже при просроченном корне для диагностики восстановления.
// EN: Report even an expired root so an operator can plan recovery.
func Inspect(state string) (Status, error) {
	var result Status
	// RU: Считываем границу выпусков из того же снимка базы.
	// EN: Read the release floor from the same database snapshot.
	err := withRoot(state, func(store cache, t *trustedmetadata.TrustedMetadata, pin string) error {
		result = Status{Version: t.Root.Signed.Version, Fingerprint: pin, Expires: t.Root.Signed.Expires}
		return store.tx.QueryRow("SELECT release FROM accepted WHERE id=1").Scan(&result.Floor)
	})
	return result, err
}

// RU: Разрешаем проверку цепочки с отдельного носителя без пакета обновления.
// EN: Allow checking a root chain on separate media without a package.
func Rotate(state, repo string) error {
	dir, err := os.OpenRoot(repo)
	if err != nil {
		return err
	}
	defer dir.Close()
	return rotate(state, dir)
}

// RU: Сохраняем проверенную цепочку независимо от результата последующей проверки ZIP.
// EN: Commit the verified chain independently of subsequent ZIP verification.
func rotate(state string, dir *os.Root) error {
	// RU: Каждый переход требует обеих групп подписей. Срок проверяем у последнего корня.
	// EN: Require both signature thresholds per step. Check expiry on the final root.
	return withRoot(state, func(store cache, t *trustedmetadata.TrustedMetadata, _ string) error {
		var last []byte
		for count := 0; ; count++ {
			name := fmt.Sprintf("%d.root.json", t.Root.Signed.Version+1)
			raw, err := read(dir, name, 512000)
			if errors.Is(err, os.ErrNotExist) {
				break
			}
			if err != nil {
				return err
			}
			if count >= 32 {
				return errors.New("more than 32 root rotations")
			}
			if _, err = t.UpdateRoot(raw); err != nil {
				return err
			}
			last = raw
		}
		if t.Root.Signed.IsExpired(time.Now()) {
			return errors.New("expired final root")
		}
		if last == nil {
			return nil
		}
		return store.Persist(context.Background(), "root", last)
	})
}

// RU: Сравниваем открытые ключи в едином формате независимо от идентификатора и роли.
// EN: Compare canonical public keys independently of their identifiers and roles.
func publicKeys(t *trustedmetadata.TrustedMetadata) (map[string]bool, error) {
	keys := map[string]bool{}
	for _, k := range t.Root.Signed.Keys {
		if k == nil {
			return nil, errors.New("missing key")
		}
		key, err := k.ToPublicKey()
		if err != nil {
			return nil, err
		}
		der, err := x509.MarshalPKIXPublicKey(key)
		if err != nil {
			return nil, err
		}
		keys[string(der)] = true
	}
	return keys, nil
}

// RU: Аварийная замена требует внешнего отпечатка, более высокой версии и новых ключей.
// EN: Emergency replacement requires an external pin, a higher version and fresh keys.
func Recover(state, oldPin, path, newPin string) error {
	raw, err := pinned(path, newPin)
	if err != nil {
		return err
	}
	next, err := trustedmetadata.New(raw)
	if err != nil {
		return err
	}
	// RU: Забываем старые роли и хеш, сохраняя запрет на повтор номера выпуска.
	// EN: Discard old roles and digest while keeping the release number blocked.
	return withRoot(state, func(store cache, old *trustedmetadata.TrustedMetadata, current string) error {
		if oldPin != current {
			return errors.New("current root fingerprint mismatch")
		}
		if next.Root.Signed.Version <= old.Root.Signed.Version {
			return errors.New("recovery root must be newer")
		}
		previous, err := publicKeys(old)
		if err != nil {
			return err
		}
		fresh, err := publicKeys(next)
		if err != nil {
			return err
		}
		for key := range fresh {
			if previous[key] {
				return errors.New("recovery reuses an existing key")
			}
		}
		if _, err = store.tx.Exec("DELETE FROM roles WHERE role!='root'; UPDATE accepted SET digest='' WHERE id=1"); err != nil {
			return err
		}
		return store.Persist(context.Background(), "root", raw)
	})
}
