package archive

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/KAPIBARICHBLUEBRRIEV/FurWolf/internal/catalog"
	"github.com/KAPIBARICHBLUEBRRIEV/FurWolf/internal/store"
	jcs "github.com/cyberphone/json-canonicalization/go/src/webpki.org/jsoncanonicalizer"
)

const timestamp = "2006-01-02T15:04:05.000000000Z"

type Capture struct {
	ID         string `json:"id,omitempty"`
	Version    int    `json:"schemaVersion"`
	Source     string `json:"source"`
	Time       string `json:"capturedAtUTC"`
	Hash       string `json:"objectHash"`
	Size       int64  `json:"size"`
	Collection string `json:"collection"`
	Observer   string `json:"observerKey"`
	Rights     string `json:"rights"`
}

// RU: identifier канонизирует копию описания без собственного ID.
// EN: identifier canonicalizes a copy of the record without its own ID.
func (c Capture) identifier() (string, error) {
	c.ID = ""
	raw, err := json.Marshal(c)
	if err != nil {
		return "", err
	}
	canonical, err := jcs.Transform(raw)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%x", sha256.Sum256(canonical)), nil
}

// RU: Save импортирует локальный файл. Источник служит меткой и никогда не запрашивается по сети.
// EN: Save imports a local file. The source is a label and is never fetched over the network.
func Save(root, source, path string, at time.Time) (Capture, error) {
	if strings.TrimSpace(source) == "" || !utf8.ValidString(source) || utf8.RuneCountInString(source) > 4096 {
		return Capture{}, errors.New("invalid source label")
	}
	file, err := os.Open(path)
	if err != nil {
		return Capture{}, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return Capture{}, err
	}
	if !info.Mode().IsRegular() {
		return Capture{}, errors.New("expected a regular file")
	}
	return SaveReader(root, source, file, at)
}

// RU: Импортирует проверенный поток без промежуточного файла.
// EN: Import a validated stream without an intermediate file.
func SaveReader(root, source string, file io.Reader, at time.Time) (Capture, error) {
	if strings.TrimSpace(source) == "" || !utf8.ValidString(source) || utf8.RuneCountInString(source) > 4096 {
		return Capture{}, errors.New("invalid source label")
	}
	hash, err := store.Put(root, file)
	if err != nil {
		return Capture{}, err
	}
	db, err := catalog.OpenObjects(root, true)
	if err != nil {
		return Capture{}, err
	}
	defer db.Close()
	size, err := catalog.Size(db, hash)
	if err != nil {
		return Capture{}, err
	}
	if size > 1<<53-1 {
		return Capture{}, errors.New("size outside exact JSON integer range")
	}
	c := Capture{Version: 1, Source: source, Time: at.UTC().Format(timestamp), Hash: hash, Size: size, Collection: "local", Rights: "private"}
	c.ID, err = c.identifier()
	if err != nil {
		return Capture{}, err
	}
	_, err = db.Exec(`INSERT INTO captures(id,source,captured_at,object_hash,size,collection,observer_key,rights,schema_version)
        VALUES(?,?,?,?,?,?,?,?,?) ON CONFLICT(id) DO NOTHING`, c.ID, c.Source, c.Time, c.Hash, c.Size, c.Collection, c.Observer, c.Rights, c.Version)
	if err != nil {
		return Capture{}, err
	}
	return c, nil
}

// RU: ValidateLocal сверяет поля формата capture-v1 и пересчитывает ID перед обменом.
// EN: ValidateLocal checks the capture-v1 fields and recomputes the ID before transfer.
func (c Capture) ValidateLocal() error {
	t, err := time.Parse(timestamp, c.Time)
	if err != nil || t.Format(timestamp) != c.Time || c.Version != 1 || c.Collection != "local" || c.Observer != "" || c.Rights != "private" ||
		strings.TrimSpace(c.Source) == "" || !utf8.ValidString(c.Source) || utf8.RuneCountInString(c.Source) > 4096 ||
		c.Size < 0 || c.Size > 1<<53-1 || len(c.Hash) != 64 || strings.Trim(c.Hash, "0123456789abcdef") != "" {
		return errors.New("invalid local capture")
	}
	id, err := c.identifier()
	if err != nil || id != c.ID {
		return errors.New("capture ID mismatch")
	}
	return nil
}
