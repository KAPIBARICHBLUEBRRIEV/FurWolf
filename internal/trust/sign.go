package trust

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"regexp"
	"time"

	"github.com/KAPIBARICHBLUEBRRIEV/FurWolf/internal/archive"
	jcs "github.com/cyberphone/json-canonicalization/go/src/webpki.org/jsoncanonicalizer"
)

const (
	timestamp   = "2006-01-02T15:04:05.000000000Z"
	domain      = "FurWolf/evidence/v1\x00"
	MaxBundle   = 65536
	Observation = "observation"
)

var hexID = regexp.MustCompile(`^[0-9a-f]{64}$`)
var collection = regexp.MustCompile(`^[a-z0-9_-]{1,64}$`)

type Evidence struct {
	Version    int    `json:"version"`
	CaptureID  string `json:"captureId"`
	Kind       string `json:"kind"`
	Scope      string `json:"scope"`
	ObservedAt string `json:"observedAt"`
	Signer     string `json:"signer"`
	Signature  string `json:"signature,omitempty"`
}
type Bundle struct {
	Version  int             `json:"version"`
	Capture  archive.Capture `json:"capture"`
	Evidence Evidence        `json:"evidence"`
}

// RU: canonical сериализует типизированное значение в единственное представление JCS.
// EN: canonical encodes a typed value in its unique JCS representation.
func canonical(value any) ([]byte, error) {
	raw, err := json.Marshal(value)
	if err != nil {
		return nil, err
	}
	return jcs.Transform(raw)
}

// RU: message исключает подпись из копии и добавляет контекст протокола.
// EN: message removes the signature from a copy and prefixes the protocol context.
func (e Evidence) message() ([]byte, error) {
	e.Signature = ""
	data, err := canonical(e)
	if err != nil {
		return nil, err
	}
	return append([]byte(domain), data...), nil
}

// RU: Sign подписывает утверждение переданным явно 32-байтным seed без записи ключа.
// EN: Sign signs a statement with an explicit 32-byte seed without persisting it.
func Sign(seed []byte, id, kind, scope string, at time.Time) (Evidence, error) {
	if len(seed) != ed25519.SeedSize {
		return Evidence{}, errors.New("expected a 32-byte Ed25519 seed")
	}
	key := ed25519.NewKeyFromSeed(seed)
	defer clear(key)
	e := Evidence{Version: 1, CaptureID: id, Kind: kind, Scope: scope, ObservedAt: at.UTC().Format(timestamp), Signer: hex.EncodeToString(key.Public().(ed25519.PublicKey))}
	if err := e.validate(); err != nil {
		return Evidence{}, err
	}
	msg, err := e.message()
	if err != nil {
		return Evidence{}, err
	}
	e.Signature = hex.EncodeToString(ed25519.Sign(key, msg))
	return e, nil
}

// RU: Export разрешает экспорт одного локального описания только с явным согласием.
// EN: Export requires explicit consent for each private local record.
func Export(c archive.Capture, allowPrivate bool, seed []byte, at time.Time) ([]byte, error) {
	if !allowPrivate {
		return nil, errors.New("private export requires explicit consent")
	}
	if err := c.ValidateLocal(); err != nil {
		return nil, err
	}
	e, err := Sign(seed, c.ID, Observation, c.Collection, at)
	if err != nil {
		return nil, err
	}
	return canonical(Bundle{Version: 1, Capture: c, Evidence: e})
}
