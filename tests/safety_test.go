package tests

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/KAPIBARICHBLUEBRRIEV/FurWolf/internal/scan"
	"github.com/KAPIBARICHBLUEBRRIEV/FurWolf/internal/viewer"
)

// RU: Читаем ограниченные блоки INSTREAM и сверяем переданные байты без вредоносных образцов.
// EN: Decode bounded INSTREAM chunks and verify payload bytes without malware samples.
func matchStream(in *bufio.Reader, want []byte) bool {
	for {
		var size uint32
		if binary.Read(in, binary.BigEndian, &size) != nil || size > 32768 || int(size) > len(want) {
			return false
		}
		if size == 0 {
			return len(want) == 0
		}
		block := make([]byte, size)
		if _, err := io.ReadFull(in, block); err != nil || !bytes.Equal(block, want[:size]) {
			return false
		}
		want = want[size:]
	}
}

// RU: Имитируем ответы clamd на отдельном порту. Вариант смены базы исключает ложный чистый результат.
// EN: Emulate clamd on an ephemeral port, including a database change that must invalidate clean results.
func TestScanStates(t *testing.T) {
	data := bytes.Repeat([]byte("sample"), 12000)
	for _, tc := range []struct {
		reply, status string
		change        bool
	}{
		{"stream: OK", scan.Clean, false},
		{"stream: Test.Signature FOUND", scan.Found, false},
		{"stream: failure ERROR", scan.Error, false},
		{"unexpected OK", scan.Error, false},
		{"stream: OK", scan.Error, true},
	} {
		listener, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		done := make(chan struct{})
		// RU: Дожидаемся закрытия слушателя до перехода к следующей проверке.
		// EN: Wait for listener shutdown before advancing to the next case.
		go func() {
			defer close(done)
			for n := 0; n < 3; n++ {
				c, err := listener.Accept()
				if err != nil {
					return
				}
				c.SetDeadline(time.Now().Add(3 * time.Second))
				in := bufio.NewReader(c)
				cmd, _ := in.ReadString(0)
				answer := "ClamAV 1.4/123/date"
				if n == 1 {
					if cmd != "zINSTREAM\x00" || !matchStream(in, data) {
						t.Error("invalid INSTREAM")
					}
					answer = tc.reply
				} else if cmd != "zVERSION\x00" {
					t.Error("missing VERSION")
				} else if n == 2 && tc.change {
					answer = "ClamAV 1.4/124/date"
				}
				io.WriteString(c, answer+"\x00")
				c.Close()
			}
		}()
		v := scan.Check(t.Context(), listener.Addr().(*net.TCPAddr).Port, data)
		listener.Close()
		<-done
		if v.Status != tc.status || v.Hash != scan.New(data).Hash || v.Database != "123" || v.At.IsZero() || v.AllowsText(true) != (tc.status == scan.Clean) {
			t.Fatal(v, tc)
		}
	}
	ctx, cancel := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
	defer cancel()
	v := scan.Check(ctx, 3310, data)
	if v.Status != scan.Timeout || v.AllowsText(true) {
		t.Fatal(v)
	}
	disabled := scan.New(data)
	if disabled.Status != scan.Unchecked || disabled.AllowsText(true) || !disabled.AllowsText(false) {
		t.Fatal(disabled)
	}
}

// RU: В просмотр попадают только текстовые узлы в пределах размера и допустимой кодировки.
// EN: Preview only bounded text nodes with valid encoding.
func TestInertPreview(t *testing.T) {
	raw := `<html><head><title>skip</title></head><body><p onclick="ignored">Лес &amp; море</p><script>hidden</script><svg>hidden</svg><iframe>hidden</iframe><form>hidden</form></body></html>`
	var out bytes.Buffer
	if viewer.Worker(strings.NewReader(raw), &out) != 0 || out.String() != "Лес & море" {
		t.Fatal(out.String())
	}
	for _, b := range [][]byte{{255}, {0}, []byte("<script>hidden</script>"), bytes.Repeat([]byte("a"), scan.MaxBytes+1), bytes.Repeat([]byte("b"), (512<<10)+1)} {
		if _, err := viewer.Extract(b); err == nil {
			t.Error("invalid input accepted")
		}
	}
}
