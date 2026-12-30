package viewer

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"runtime/debug"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/KAPIBARICHBLUEBRRIEV/FurWolf/internal/scan"
	"golang.org/x/net/html"
)

var refused = errors.New("unsupported or oversized preview")

const maxText = 512 << 10

// RU: Потоковый разбор не строит DOM. Из HTML берём только текст, без адресов и активных блоков.
// EN: Stream without building a DOM. Keep text only, discarding attributes and active blocks.
func Extract(data []byte) (string, error) {
	if len(data) > scan.MaxBytes || !utf8.Valid(data) || bytes.IndexByte(data, 0) >= 0 {
		return "", refused
	}
	z := html.NewTokenizer(bytes.NewReader(data))
	z.SetMaxBuf(scan.MaxBytes + 1)
	var out strings.Builder
	var hidden string
	depth := 0
	for {
		kind := z.Next()
		if kind == html.ErrorToken {
			if z.Err() != io.EOF {
				return "", refused
			}
			break
		}
		if kind == html.TextToken && hidden == "" {
			out.Write(z.Text())
		} else if kind == html.StartTagToken || kind == html.EndTagToken {
			name, _ := z.TagName()
			tag := string(name)
			if hidden != "" {
				if tag == hidden {
					if kind == html.StartTagToken {
						depth++
					} else {
						depth--
					}
					if depth == 0 {
						hidden = ""
					}
				}
				continue
			}
			switch tag {
			case "script", "style", "iframe", "object", "template", "svg", "noscript", "form", "head":
				if kind == html.StartTagToken {
					hidden = tag
					depth = 1
				}
			case "br", "p", "h1", "h2", "h3", "div", "li", "tr", "section", "article", "pre":
				if out.Len() > 0 {
					out.WriteByte('\n')
				}
			}
		}
		if out.Len() > maxText {
			return "", refused
		}
	}
	text := strings.TrimSpace(out.String())
	if text == "" {
		return "", refused
	}
	return text, nil
}

// RU: Дочерний процесс получает только байты из stdin и возвращает текст через stdout.
// EN: The child receives only stdin bytes and returns plain text on stdout.
func Worker(in io.Reader, out io.Writer) int {
	previous := debug.SetMemoryLimit(64 << 20)
	defer debug.SetMemoryLimit(previous)
	data, err := io.ReadAll(io.LimitReader(in, scan.MaxBytes+1))
	if err != nil {
		return 1
	}
	text, err := Extract(data)
	if err != nil {
		return 1
	}
	if _, err = io.WriteString(out, text); err != nil {
		return 1
	}
	return 0
}

// RU: Запускаем собственный исполняемый файл без оболочки, профиля и переменных окружения приложения.
// EN: Launch our executable without a shell, profile arguments or inherited application environment.
func Render(parent context.Context, data []byte) (string, error) {
	if len(data) > scan.MaxBytes {
		return "", refused
	}
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(parent, 3*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, exe, "--text-worker")
	cmd.Env = []string{"GOMAXPROCS=1"}
	cmd.Stdin = bytes.NewReader(data)
	result, err := cmd.Output()
	if err != nil || len(result) > maxText {
		return "", refused
	}
	return string(result), nil
}
