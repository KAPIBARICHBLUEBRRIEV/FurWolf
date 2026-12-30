package scan

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strconv"
	"strings"
	"time"
)

// RU: Ограничиваем длину ответа и принимаем только завершённое NUL сообщение clamd.
// EN: Bound the reply and require a complete NUL-delimited clamd message.
func request(ctx context.Context, port int, command string, data []byte) (string, error) {
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp4", "127.0.0.1:"+strconv.Itoa(port))
	if err != nil {
		return "", err
	}
	defer conn.Close()
	// RU: Прерываем обмен при закрытии вкладки.
	// EN: Interrupt I/O when the caller disconnects.
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	deadline, _ := ctx.Deadline()
	if err = conn.SetDeadline(deadline); err != nil {
		return "", err
	}
	var wire bytes.Buffer
	wire.WriteString("z" + command + "\x00")
	if command == "INSTREAM" {
		for len(data) > 0 {
			n := min(32768, len(data))
			binary.Write(&wire, binary.BigEndian, uint32(n))
			wire.Write(data[:n])
			data = data[n:]
		}
		wire.Write([]byte{0, 0, 0, 0})
	}
	if _, err = wire.WriteTo(conn); err != nil {
		return "", err
	}
	line, err := bufio.NewReader(io.LimitReader(conn, 1024)).ReadString(0)
	return strings.TrimSuffix(line, "\x00"), err
}

// RU: Передаём байты без имени файла. Проверяем версию базы до и после сканирования.
// EN: Stream bytes without a filename. Check database identity before and after scanning.
func Check(parent context.Context, port int, data []byte) Verdict {
	v := New(data)
	v.Status = Error
	if len(data) > MaxBytes || port < 1 || port > 65535 {
		return v
	}
	ctx, cancel := context.WithTimeout(parent, 5*time.Second)
	defer cancel()
	// RU: Сетевой дедлайн может сработать раньше таймера контекста.
	// EN: A socket deadline may fire before the context timer.
	fail := func(err error) Verdict {
		var ne net.Error
		if errors.Is(ctx.Err(), context.DeadlineExceeded) || errors.As(err, &ne) && ne.Timeout() {
			v.Status = Timeout
		}
		return v
	}
	before, err := request(ctx, port, "VERSION", nil)
	if err != nil {
		return fail(err)
	}
	parts := strings.SplitN(before, "/", 3)
	if len(parts) < 2 || !strings.HasPrefix(parts[0], "ClamAV ") || len(parts[0]) <= 7 {
		return v
	}
	if _, err = strconv.ParseUint(parts[1], 10, 64); err != nil {
		return v
	}
	v.Engine, v.Database = parts[0], parts[1]
	reply, err := request(ctx, port, "INSTREAM", data)
	if err != nil {
		return fail(err)
	}
	if strings.HasPrefix(reply, "stream: ") && strings.HasSuffix(reply, " FOUND") {
		v.Status = Found
		return v
	}
	if reply != "stream: OK" {
		return v
	}
	after, err := request(ctx, port, "VERSION", nil)
	if err != nil {
		return fail(err)
	}
	if before == after {
		v.Status = Clean
	}
	return v
}
