package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/KAPIBARICHBLUEBRRIEV/FurWolf/internal/archive"
)

// RU: Имитируем двоичное сообщение Firefox без браузера.
// EN: Simulate a framed Firefox request without a browser.
func frame(body string) *bytes.Buffer {
	var b bytes.Buffer
	binary.Write(&b, binary.NativeEndian, uint32(len(body)))
	b.WriteString(body)
	return &b
}

// RU: Проверяем точный адрес, текстовый поиск и формат ответа Native Messaging.
// EN: Check exact URL matching, full-text search and native reply framing.
func TestLocalMessages(t *testing.T) {
	root := t.TempDir()
	const source = "https://archive.example/news"
	if r := receive(frame(`{"op":"search","value":"маяк"}`), root); r.Error != "" || len(r.Rows) != 0 {
		t.Fatal(r)
	}
	for i := 0; i < 2; i++ {
		if _, err := archive.SaveReader(root, source, strings.NewReader("маяк"), time.Unix(int64(i), 0)); err != nil {
			t.Fatal(err)
		}
	}
	for _, body := range []string{`{"op":"history","value":"https://archive.example/news"}`, `{"op":"search","value":"маяк"}`} {
		r := receive(frame(body), root)
		if len(r.Rows) != 2 || !r.Rows[0].Available || r.Rows[0].Time <= r.Rows[1].Time {
			t.Fatal(r)
		}
		var out bytes.Buffer
		if err := send(&out, r); err != nil {
			t.Fatal(err)
		}
		var size uint32
		if binary.Read(&out, binary.NativeEndian, &size) != nil || int(size) != out.Len() || !json.Valid(out.Bytes()) {
			t.Fatal("bad frame")
		}
	}
	if len(dispatch(root, request{Op: "history", Value: source + "/"}).Rows) != 0 {
		t.Fatal("URL changed")
	}
}

// RU: Команды без разрешения, лишние поля и обрезанные кадры должны отклоняться до ввода-вывода.
// EN: Reject missing consent, unexpected fields and truncated frames before external I/O.
func TestRefusedMessages(t *testing.T) {
	root := t.TempDir()
	for _, body := range []string{`{"op":"shell","value":"run"}`, `{"op":"history","value":"url","path":"other"}`, `{"op":"save","origin":"https://site.example","value":"https://site.example/"}`, `{"op":"save","value":"https://site.example/","consent":true}`, `{"op":"search","value":"a"}{}`, strings.Repeat("a", 32769)} {
		if receive(frame(body), root).Error == "" {
			t.Fatal("accepted invalid command")
		}
	}
	truncated := frame(`{"op":"history","value":"url"}`)
	truncated.Truncate(truncated.Len() - 1)
	if receive(truncated, root).Error == "" {
		t.Fatal("accepted partial frame")
	}
}
