package main

import (
	"bytes"
	"testing"
)

// RU: TestRun проверяет версию и три ошибки ввода. Для каждого случая
// отдельно заданы ожидаемый код завершения и содержимое обоих потоков.
// EN: TestRun covers the version command and three invalid invocations.
// Each case specifies the expected exit code and both output streams.
func TestRun(t *testing.T) {
	const usage = "Usage: furwolf version\n"
	for _, tc := range []struct {
		name     string
		args     []string
		code     int
		out, err string
	}{
		{"version", []string{"version"}, 0, "furwolf " + version + "\n", ""},
		{"missing", nil, 2, "", usage},
		{"unknown", []string{"unknown"}, 2, "", usage},
		{"extra", []string{"version", "extra"}, 2, "", usage},
	} {
		// RU: Подтест изолирует вывод текущего вызова в двух буферах.
		// EN: This subtest captures the current invocation in two separate buffers.
		t.Run(tc.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := run(tc.args, &stdout, &stderr)
			if code != tc.code || stdout.String() != tc.out || stderr.String() != tc.err {
				t.Fatalf("code=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
			}
		})
	}
}
