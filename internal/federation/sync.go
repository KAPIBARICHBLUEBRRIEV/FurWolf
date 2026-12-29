package federation

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/KAPIBARICHBLUEBRRIEV/FurWolf/internal/catalog"
	"github.com/KAPIBARICHBLUEBRRIEV/FurWolf/internal/transport"
	"github.com/KAPIBARICHBLUEBRRIEV/FurWolf/internal/trust"
	jcs "github.com/cyberphone/json-canonicalization/go/src/webpki.org/jsoncanonicalizer"
)

const scope = "catalog-v1"
const schema = `CREATE TABLE IF NOT EXISTS feed_heads(
 publisher TEXT PRIMARY KEY, cursor INTEGER NOT NULL, digest TEXT NOT NULL
) STRICT;
CREATE VIRTUAL TABLE IF NOT EXISTS feed_text USING fts5(
 publisher UNINDEXED, capture UNINDEXED, page UNINDEXED, excerpt, tokenize='unicode61'
);
CREATE TABLE IF NOT EXISTS feed_urls(
 publisher TEXT, capture TEXT, source TEXT, page_id INTEGER UNIQUE, PRIMARY KEY(publisher,capture)
) STRICT;
`

type Head struct {
	Cursor int64  `json:"cursor"`
	Digest string `json:"digest"`
}
type Change struct {
	Version  int    `json:"version"`
	Cursor   int64  `json:"cursor"`
	Previous string `json:"previous"`
	Capture  string `json:"capture"`
	Remove   bool   `json:"remove"`
	Bundle   []byte `json:"bundle,omitempty"`
	Excerpt  string `json:"excerpt,omitempty"`
}
type Page struct {
	Change Change         `json:"change"`
	Proof  trust.Evidence `json:"proof"`
}

var ErrSequence = errors.New("catalog rollback, gap or conflicting history")

// RU: canonical унифицирует порядок полей для подписей и строгого чтения JSON.
// EN: canonical normalizes field order for signatures and strict JSON decoding.
func canonical(v any) ([]byte, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	return jcs.Transform(raw)
}

// RU: digest связывает каждое изменение с предыдущим через хеш канонического JSON.
// EN: digest links each change to its predecessor through canonical JSON hashing.
func digest(c Change) (string, error) {
	raw, err := canonical(c)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%x", sha256.Sum256(raw)), nil
}

// RU: validID допускает только канонический SHA-256 в нижнем регистре.
// EN: validID accepts only canonical lowercase SHA-256 identifiers.
func validID(id string) bool {
	_, err := hex.DecodeString(id)
	return len(id) == 64 && err == nil && strings.ToLower(id) == id
}

// RU: check проверяет форму изменения и доверие к исходному наблюдению.
// EN: check validates the change shape and trust in the original observation.
func (c Change) check(root string) error {
	if c.Version != 1 || c.Cursor < 1 || c.Cursor > 1<<53-1 || !validID(c.Capture) || (c.Cursor == 1 && c.Previous != "") || (c.Cursor > 1 && !validID(c.Previous)) {
		return ErrSequence
	}
	if c.Remove {
		if len(c.Bundle) != 0 || c.Excerpt != "" {
			return errors.New("withdrawal contains data")
		}
		return nil
	}
	if !utf8.ValidString(c.Excerpt) || strings.TrimSpace(c.Excerpt) == "" || strings.ContainsRune(c.Excerpt, 0) {
		return errors.New("invalid excerpt")
	}
	_, status, err := trust.Check(root, c.Bundle, c.Capture)
	if err != nil {
		return err
	}
	if status != trust.Trusted {
		return errors.New("untrusted observer")
	}
	return nil
}

// RU: Publish требует явного согласия на передачу описания и выбранного фрагмента проверенного файла.
// EN: Publish requires explicit consent to share metadata and a selected passage of a verified file.
func Publish(root string, previous Head, id string, bundle []byte, excerpt string, consent bool, seed []byte, at time.Time) ([]byte, Head, error) {
	if !consent {
		return nil, Head{}, errors.New("publication requires consent")
	}
	c := Change{1, previous.Cursor + 1, previous.Digest, id, false, bundle, excerpt}
	if err := c.check(root); err != nil {
		return nil, Head{}, err
	}
	f, err := trust.OpenTrusted(root, bundle, id)
	if err != nil {
		return nil, Head{}, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, 16<<20+1))
	if err != nil {
		return nil, Head{}, err
	}
	if len(data) > 16<<20 || bytes.IndexByte(data, 0) >= 0 || !utf8.Valid(data) || !bytes.Contains(data, []byte(excerpt)) {
		return nil, Head{}, errors.New("expected a literal excerpt of an indexed UTF-8 document")
	}
	return sign(c, seed, at)
}

// RU: Withdraw снимает только публикацию подписавшего каталога без удаления архивных файлов.
// EN: Withdraw retracts only the signing feed's listing without deleting archived bytes.
func Withdraw(previous Head, id string, seed []byte, at time.Time) ([]byte, Head, error) {
	c := Change{Version: 1, Cursor: previous.Cursor + 1, Previous: previous.Digest, Capture: id, Remove: true}
	if err := c.check(""); err != nil {
		return nil, Head{}, err
	}
	return sign(c, seed, at)
}

// RU: sign подписывает хеш изменения с отдельной ролью издателя.
// EN: sign authenticates the change digest under a separate publisher role.
func sign(c Change, seed []byte, at time.Time) ([]byte, Head, error) {
	hash, err := digest(c)
	if err != nil {
		return nil, Head{}, err
	}
	proof, err := trust.Sign(seed, hash, "publication", scope, at)
	if err != nil {
		return nil, Head{}, err
	}
	raw, err := canonical(Page{c, proof})
	return raw, Head{c.Cursor, hash}, err
}

// RU: decode сверяет издателя с настройкой читателя до принятия вложенных данных.
// EN: decode verifies the reader-selected publisher before accepting embedded records.
func decode(root, publisher string, raw []byte) (Page, error) {
	var p Page
	if err := json.Unmarshal(raw, &p); err != nil {
		return p, err
	}
	data, err := canonical(p)
	if err != nil || !bytes.Equal(data, raw) || p.Proof.Signer != publisher {
		return p, errors.New("unexpected catalog encoding or publisher")
	}
	hash, err := digest(p.Change)
	if err != nil {
		return p, err
	}
	if err = trust.Verify(p.Proof, hash, "publication", scope); err != nil {
		return p, err
	}
	allowed, err := trust.Granted(root, publisher, "publication", scope)
	if err != nil {
		return p, err
	}
	if !allowed {
		return p, errors.New("untrusted publisher")
	}
	return p, p.Change.check(root)
}

// RU: open создаёт изолированный индекс публикаций в каталоге текущего профиля.
// EN: open creates a separate listings index in the current profile database.
func open(root string) (*sql.DB, error) {
	db, err := catalog.OpenObjects(root, true)
	if err != nil {
		return nil, err
	}
	if _, err = db.Exec(schema); err != nil {
		db.Close()
		return nil, err
	}
	if err := backfill(db); err != nil {
		db.Close()
		return nil, err
	}
	return db, nil
}

// RU: current читает последнюю принятую позицию или начало новой цепочки.
// EN: current reads the last accepted position or the origin of a new chain.
func current(q interface{ QueryRow(string, ...any) *sql.Row }, publisher string) (Head, error) {
	var h Head
	err := q.QueryRow("SELECT cursor,digest FROM feed_heads WHERE publisher=?", publisher).Scan(&h.Cursor, &h.Digest)
	if errors.Is(err, sql.ErrNoRows) {
		return h, nil
	}
	return h, err
}

// RU: Apply фиксирует изменение индекса и курсора одной транзакцией, допуская повтор последней страницы.
// EN: Apply commits index and cursor atomically and permits replay of the latest page.
func Apply(root, publisher string, raw []byte) (Head, error) {
	p, err := decode(root, publisher, raw)
	if err != nil {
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
	old, err := current(tx, publisher)
	if err != nil {
		return Head{}, err
	}
	c := p.Change
	next := Head{c.Cursor, p.Proof.CaptureID}
	if next == old {
		return old, nil
	}
	if next.Cursor != old.Cursor+1 || c.Previous != old.Digest {
		return old, ErrSequence
	}
	if _, err = tx.Exec("DELETE FROM feed_text WHERE publisher=? AND capture=?", publisher, c.Capture); err != nil {
		return old, err
	}
	if _, err := tx.Exec("DELETE FROM feed_urls WHERE publisher=? AND capture=?", publisher, c.Capture); err != nil {
		return old, err
	}
	if !c.Remove {
		if err = insertPage(tx, publisher, c, raw); err != nil {
			return old, err
		}
	}
	if _, err = tx.Exec("INSERT OR REPLACE INTO feed_heads VALUES(?,?,?)", publisher, next.Cursor, next.Digest); err != nil {
		return old, err
	}
	if err := tx.Commit(); err != nil {
		return old, err
	}
	return next, nil
}

// RU: Serve возвращает следующую страницу либо повторяет последнюю для сверки позиции.
// EN: Serve returns the next page or repeats the head to confirm the cursor.
func Serve(pages [][]byte) http.Handler {
	// RU: Список страниц выбирает владелец, доступ разрешён только после взаимной проверки TLS.
	// EN: The owner selects the pages. Require mutual TLS before serving them.
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		suffix, ok := strings.CutPrefix(r.URL.Path, "/catalog/v1/")
		n, err := strconv.Atoi(suffix)
		if !ok || err != nil || n < 0 || r.Method != "GET" || r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || len(pages) == 0 {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Write(pages[min(n, len(pages)-1)])
	})
}

type Source struct {
	Publisher string
	Session   transport.Session
}

// RU: Sync запрашивает изменения по порядку с общим сроком и бюджетом входящих данных.
// EN: Sync requests ordered changes under a caller deadline and a total response budget.
func Sync(ctx context.Context, root string, src Source, budget int64) error {
	if _, ok := ctx.Deadline(); !ok || budget <= 0 || budget == 1<<63-1 {
		return errors.New("deadline and byte budget required")
	}
	ok, err := trust.Granted(root, src.Publisher, "publication", scope)
	if err != nil || !ok {
		return errors.New("publisher unavailable or not trusted")
	}
	db, err := open(root)
	if err != nil {
		return err
	}
	h, err := current(db, src.Publisher)
	db.Close()
	if err != nil {
		return err
	}
	for {
		body, err := src.Session.Catalog(ctx, h.Cursor)
		if err != nil {
			return err
		}
		raw, err := io.ReadAll(io.LimitReader(body, budget+1))
		body.Close()
		if err != nil {
			return err
		}
		budget -= int64(len(raw))
		if budget < 0 {
			return errors.New("catalog transfer budget exceeded")
		}
		if err = ctx.Err(); err != nil {
			return err
		}
		var next Head
		if h.Cursor == 0 && bytes.HasPrefix(raw, []byte(`{"proof":`)) {
			next, err = Bootstrap(root, src.Publisher, raw)
		} else {
			next, err = Apply(root, src.Publisher, raw)
		}
		if err != nil {
			return err
		}
		if next == h {
			return nil
		}
		h = next
	}
}
