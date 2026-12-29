package trust

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/KAPIBARICHBLUEBRRIEV/FurWolf/internal/store"
)

// RU: validate проверяет версию, область, формат ключа и точное время UTC.
// EN: validate checks version, scope, key format and exact UTC time.
func (e Evidence) validate() error {
	t, err := time.Parse(timestamp, e.ObservedAt)
	if err != nil || t.Format(timestamp) != e.ObservedAt || e.Version != 1 || !hexID.MatchString(e.CaptureID) || !validGrant(e.Signer, e.Kind, e.Scope) {
		return errors.New("invalid evidence fields")
	}
	return nil
}

// RU: Verify проверяет связь с ожидаемым снимком и подпись, не назначая доверие.
// EN: Verify checks the expected record and the signature without granting trust.
func Verify(e Evidence, id, kind, scope string) error {
	if err := e.validate(); err != nil {
		return err
	}
	if e.CaptureID != id || e.Kind != kind || e.Scope != scope {
		return errors.New("unexpected capture, role or scope")
	}
	sig, err := hex.DecodeString(e.Signature)
	if err != nil || len(sig) != ed25519.SignatureSize || hex.EncodeToString(sig) != e.Signature {
		return errors.New("invalid signature encoding")
	}
	pub, err := hex.DecodeString(e.Signer)
	if err != nil {
		return err
	}
	msg, err := e.message()
	if err != nil {
		return err
	}
	if !ed25519.Verify(pub, msg, sig) {
		return errors.New("signature verification failed")
	}
	return nil
}

// RU: Check принимает только точное представление JCS и один необязательный конец строки.
// EN: Check accepts only exact JCS bytes with one optional final line ending.
func Check(root string, raw []byte, expectedID string) (Bundle, Status, error) {
	if len(raw) > MaxBundle {
		return Bundle{}, Invalid, errors.New("bundle too large")
	}
	if bytes.HasSuffix(raw, []byte("\r\n")) {
		raw = raw[:len(raw)-2]
	} else {
		raw = bytes.TrimSuffix(raw, []byte("\n"))
	}
	var b Bundle
	if err := json.Unmarshal(raw, &b); err != nil {
		return Bundle{}, Invalid, errors.New("invalid bundle JSON")
	}
	encoded, err := canonical(b)
	if err != nil || !bytes.Equal(raw, encoded) || b.Version != 1 {
		return Bundle{}, Invalid, errors.New("noncanonical or unsupported bundle")
	}
	if err = b.Capture.ValidateLocal(); err != nil {
		return Bundle{}, Invalid, err
	}
	if b.Capture.ID != expectedID {
		return Bundle{}, Invalid, errors.New("unexpected capture ID")
	}
	if err = Verify(b.Evidence, expectedID, Observation, b.Capture.Collection); err != nil {
		return Bundle{}, Invalid, err
	}
	state, err := status(root, b.Evidence)
	return b, state, err
}

// RU: OpenTrusted разрешает чтение только после проверки доверия и подписанных размера и хеша.
// EN: OpenTrusted checks current trust, signed size and digest before returning any bytes.
func OpenTrusted(root string, raw []byte, id string) (*os.File, error) {
	b, state, err := Check(root, raw, id)
	if err != nil {
		return nil, err
	}
	if state != Trusted {
		return nil, fmt.Errorf("signer: %s", state)
	}
	file, err := store.Open(root, b.Capture.Hash)
	if err != nil {
		return nil, err
	}
	info, err := file.Stat()
	if err != nil || info.Size() != b.Capture.Size {
		file.Close()
		return nil, errors.New("signed size mismatch")
	}
	return file, nil
}
