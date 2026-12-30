package main

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/KAPIBARICHBLUEBRRIEV/FurWolf/internal/federation"
	"github.com/KAPIBARICHBLUEBRRIEV/FurWolf/internal/feeds"
	"github.com/KAPIBARICHBLUEBRRIEV/FurWolf/internal/scan"
	"github.com/KAPIBARICHBLUEBRRIEV/FurWolf/internal/search"
	"github.com/KAPIBARICHBLUEBRRIEV/FurWolf/internal/store"
	"github.com/KAPIBARICHBLUEBRRIEV/FurWolf/internal/trust"
	"github.com/KAPIBARICHBLUEBRRIEV/FurWolf/internal/viewer"
)

type session struct {
	hits map[string]federation.Hit
	demo bool
}

type sourceInfo struct {
	Local   bool              `json:"local"`
	Checked bool              `json:"checked"`
	Signers map[string]string `json:"signers,omitempty"`
}

// RU: Настройки читаются только с диска. Демо создаёт отдельные ключи и профиль на время запроса.
// EN: Load settings only from disk. The demo uses disposable keys and a separate profile.
func (s *session) lookup(root string, r request) reply {
	if r.Consent || r.Origin != "" || len(r.Value) > 4096 || len(r.Phrase) > 4096 || strings.TrimSpace(r.Value) == "" || strings.ContainsRune(r.Value+r.Phrase, 0) {
		return reply{Error: "Проверьте запрос."}
	}
	q := federation.Query{Text: r.Value}
	lower := strings.ToLower(r.Value)
	if strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://") {
		q.URL, q.Text = r.Value, r.Phrase
	} else if r.Deep || r.Phrase != "" {
		return reply{Error: "Для поиска внутри версий нужна ссылка."}
	}
	var subs []federation.Subscription
	if r.Demo {
		dir, err := os.MkdirTemp("", "furwolf-addon-*")
		if err != nil {
			return reply{Error: "Нет временного каталога."}
		}
		defer os.RemoveAll(dir)
		root = filepath.Join(dir, "reader")
		sub, server, err := feeds.Demo(dir, root)
		if err != nil {
			return reply{Error: "Не удалось запустить демо."}
		}
		defer server.Close()
		subs = []federation.Subscription{sub}
	} else {
		var err error
		subs, err = feeds.Load(filepath.Join(root, "subscriptions.json"), root)
		if err != nil || len(subs) == 0 {
			return reply{Error: "Нет доступных подписок. Проверьте .furwolf/subscriptions.json или выберите демо."}
		}
	}
	opt := federation.Options{Budget: 32 << 20, Remote: r.Remote, Deep: r.Deep}
	for _, sub := range subs {
		opt.Topics = append(opt.Topics, sub.Topic)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	result, err := federation.Lookup(ctx, root, q, subs, opt)
	if err != nil {
		return reply{Error: "Ошибка поиска. Проверьте запрос и настройки каталогов."}
	}
	return s.collect(result, r.Demo)
}

// RU: В первой выдаче только метаданные. Проверенные полные версии остаются в памяти процесса.
// EN: Send metadata first. Keep verified full texts in process memory.
func (s *session) collect(result federation.Results, demo bool) reply {
	s.demo = demo
	s.hits = make(map[string]federation.Hit)
	out := reply{Sources: map[string]sourceInfo{}, More: len(result.Hits) > 20, Incomplete: result.Incomplete, Unchecked: len(result.Unchecked), Unavailable: len(result.Unavailable)}
	for _, h := range result.Hits[:min(20, len(result.Hits))] {
		ready := h.VerifiedText || h.Available
		if ready && h.Size <= scan.MaxBytes {
			s.hits[h.ID] = h
		}
		out.Rows = append(out.Rows, search.Result{Capture: h.Capture, Available: ready})
		out.Sources[h.ID] = sourceInfo{h.Local, h.VerifiedText, h.Observers}
	}
	return out
}

// RU: Перед открытием удалённой версии перечитываем разрешения обеих ролей для одной пары ключей.
// EN: Before opening a peer result, refresh both grants for the same publisher-observer pair.
func authorized(root string, h federation.Hit) bool {
	if h.Local {
		return true
	}
	for pub, observer := range h.Observers {
		p, err := trust.Granted(root, pub, "publication", "catalog-v1")
		if err != nil || !p {
			continue
		}
		ok, err := trust.Granted(root, observer, trust.Observation, h.Collection)
		if err == nil && ok {
			return true
		}
	}
	return false
}

// RU: Получаем только уже найденный ID без повторной загрузки URL или запроса к узлу.
// EN: Accept only a returned ID without revisiting the URL or contacting the peer.
func (s *session) preview(root, id string) reply {
	h, ok := s.hits[id]
	if !ok || !s.demo && !authorized(root, h) {
		return reply{Error: "Версия недоступна или доверие отозвано."}
	}
	var data []byte
	if h.VerifiedText {
		data = []byte(h.Excerpt)
	} else {
		f, err := store.OpenVerified(root, h.Hash, h.Size)
		if err != nil {
			return reply{Error: "Локальная копия недоступна."}
		}
		defer f.Close()
		data, err = io.ReadAll(io.LimitReader(f, h.Size+1))
		if err != nil {
			return reply{Error: "Ошибка чтения."}
		}
	}
	if int64(len(data)) != h.Size || scan.New(data).Hash != h.Hash {
		return reply{Error: "Хеш не совпал."}
	}
	text, err := viewer.Render(context.Background(), data)
	if err != nil {
		return reply{Error: "Не удалось извлечь текст."}
	}
	return reply{Text: text}
}
