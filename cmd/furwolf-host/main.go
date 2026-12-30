// RU: Адаптер Firefox выделяет процесс для запроса и чтения найденных версий.
// EN: The Firefox adapter scopes a process to one query and its previews.
package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/KAPIBARICHBLUEBRRIEV/FurWolf/internal/archive"
	"github.com/KAPIBARICHBLUEBRRIEV/FurWolf/internal/scan"
	"github.com/KAPIBARICHBLUEBRRIEV/FurWolf/internal/search"
	"github.com/KAPIBARICHBLUEBRRIEV/FurWolf/internal/viewer"
	"github.com/KAPIBARICHBLUEBRRIEV/FurWolf/internal/web"
)

const addon = "furwolf@furwolf.local"

type request struct {
	Op                 string
	Value              string
	Origin             string
	Consent            bool
	Deep, Remote, Demo bool
	Phrase             string
}
type reply struct {
	Sources     map[string]sourceInfo `json:"sources,omitempty"`
	Incomplete  bool                  `json:"incomplete,omitempty"`
	Unavailable int                   `json:"unavailable,omitempty"`
	Unchecked   int                   `json:"unchecked,omitempty"`

	Error     string          `json:"error,omitempty"`
	Rows      []search.Result `json:"rows,omitempty"`
	More      bool            `json:"more,omitempty"`
	Text      string          `json:"text,omitempty"`
	Unchanged bool            `json:"unchanged,omitempty"`
}

// RU: Принимаем только локальные операции и отдельное подтверждение для HTTPS-захвата.
// EN: Allow only local actions and a separately confirmed HTTPS capture.
func dispatch(root string, r request) reply {
	bad := reply{Error: "Некорректная команда или аргумент."}
	if strings.TrimSpace(r.Value) == "" || len(r.Value) > 4096 || strings.ContainsRune(r.Value, 0) {
		return bad
	}
	if r.Remote || r.Deep || r.Demo || r.Phrase != "" {
		return bad
	}
	if r.Op != "save" && (r.Consent || r.Origin != "") {
		return bad
	}
	switch r.Op {
	case "search", "history":
		f := search.Filter{Text: r.Value}
		if r.Op == "history" {
			f = search.Filter{Source: r.Value}
		} else if _, err := search.Phrase(r.Value); err != nil {
			return bad
		}
		if _, err := os.Stat(filepath.Join(root, "catalog.sqlite")); os.IsNotExist(err) {
			return reply{}
		}
		rows, err := search.Find(root, f)
		if err != nil {
			return reply{Error: "Не удалось прочитать каталог. Проверьте запрос и доступ к профилю."}
		}
		return reply{Rows: rows[:min(20, len(rows))], More: len(rows) > 20}
	case "open":
		c, err := archive.Lookup(root, r.Value)
		if err != nil || c.Size > scan.MaxBytes {
			return reply{Error: "Снимок недоступен или превышает 2 МиБ."}
		}
		file, err := archive.Read(root, c.ID)
		if err != nil {
			return reply{Error: "Копия отсутствует или повреждена."}
		}
		defer file.Close()
		data, err := io.ReadAll(io.LimitReader(file, c.Size+1))
		if err != nil || int64(len(data)) != c.Size || scan.New(data).Hash != c.Hash {
			return reply{Error: "Хеш копии не совпадает."}
		}
		text, err := viewer.Render(context.Background(), data)
		if err != nil {
			return reply{Error: "Не удалось извлечь текст в пределах лимита."}
		}
		return reply{Text: text}
	case "save":
		if !r.Consent || r.Origin == "" {
			return bad
		}
		saved, err := web.Save(root, r.Origin, r.Value, true)
		if err != nil {
			return reply{Error: "Сохранение отклонено. Проверьте доступность сайта и правила захвата."}
		}
		return reply{Rows: []search.Result{{Capture: saved.Capture, Available: true}}, Unchanged: saved.Unchanged}
	default:
		return bad
	}
}

// RU: Проверяем длину до выделения памяти. Лишние поля и второй JSON запрещены.
// EN: Validate length before allocation. Reject unknown fields and trailing JSON.
func receive(in io.Reader, root string) reply { return new(session).receive(in, root) }

// RU: Ограничиваем жизнь временных текстов одним сетевым запросом.
// EN: Scope temporary texts to one network search.
func (s *session) receive(in io.Reader, root string) reply {
	var n uint32
	invalid := reply{Error: "Некорректное сообщение."}
	if binary.Read(in, binary.NativeEndian, &n) != nil || n == 0 || n > 32768 {
		s.hits = nil
		return invalid
	}
	body := make([]byte, n)
	if _, err := io.ReadFull(in, body); err != nil {
		s.hits = nil
		return invalid
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	var r request
	if dec.Decode(&r) != nil || dec.Decode(new(any)) != io.EOF {
		return invalid
	}
	if s.hits != nil {
		if r.Op != "preview" {
			return invalid
		}
		return s.preview(root, r.Value)
	}
	if r.Op == "network" {
		return s.lookup(root, r)
	}
	return dispatch(root, r)
}

// RU: Кодируем длину в порядке байтов платформы. Оставляем запас до предела Firefox.
// EN: Frame the reply in native byte order and stay below Firefox's response limit.
func send(out io.Writer, r reply) error {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(r); err != nil {
		return err
	}
	if buf.Len() > 1000000 {
		return send(out, reply{Error: "Слишком большой ответ для Firefox."})
	}
	if err := binary.Write(out, binary.NativeEndian, uint32(buf.Len())); err != nil {
		return err
	}
	_, err := buf.WriteTo(out)
	return err
}

// RU: Профиль расположен рядом с бинарником. Firefox передаёт путь манифеста и ID дополнения.
// EN: Keep the profile beside the binary. Firefox supplies the manifest path and add-on ID.
func main() {
	if len(os.Args) == 2 && os.Args[1] == "--text-worker" {
		os.Exit(viewer.Worker(os.Stdin, os.Stdout))
	}
	if len(os.Args) != 3 || os.Args[2] != addon {
		os.Exit(2)
	}
	exe, err := os.Executable()
	if err != nil {
		os.Exit(1)
	}
	root := filepath.Join(filepath.Dir(exe), ".furwolf")
	var s session
	input := bufio.NewReader(os.Stdin)
	for {
		if _, err := input.Peek(1); err != nil {
			return
		}
		answer := s.receive(input, root)
		if send(os.Stdout, answer) != nil || s.hits == nil {
			return
		}
	}
}
