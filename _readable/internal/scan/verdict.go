package scan

import (
	"crypto/sha256"
	"fmt"
	"time"
)

const MaxBytes = 2 << 20
const (
	Unchecked = "unchecked"
	Clean     = "clean"
	Found     = "found"
	Error     = "error"
	Timeout   = "timeout"
)

type Verdict struct {
	Status   string
	Hash     string
	Engine   string
	Database string
	At       time.Time
}

// RU: Новый результат относится только к переданным байтам. При повторном открытии проверяем заново.
// EN: Bind a fresh verdict to these bytes only. Recheck on every open.
func New(data []byte) Verdict {
	return Verdict{Status: Unchecked, Hash: fmt.Sprintf("%x", sha256.Sum256(data)), At: time.Now().UTC()}
}

// RU: Без настройки сканера допускается только извлечённый текст. Любой отказ включённой проверки блокирует просмотр.
// EN: With scanning disabled only extracted text is eligible. Any enabled scan failure blocks output.
func (v Verdict) AllowsText(enabled bool) bool {
	return !enabled && v.Status == Unchecked || enabled && v.Status == Clean
}
