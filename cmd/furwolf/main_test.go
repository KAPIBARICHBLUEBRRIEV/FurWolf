package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

// RU: TestRun проверяет версию, профиль и ошибки ввода. Для каждого случая
// отдельно заданы ожидаемый код завершения и содержимое обоих потоков.
// EN: TestRun covers version, profile and invalid invocations.
// Each case specifies the expected exit code and both output streams.
func TestRun(t *testing.T) {
	const usage = "Usage: furwolf version | furwolf profile [FILE] | furwolf doctor\n"
	dir := t.TempDir()
	path := filepath.Join(dir, "local.toml")
	if err := os.WriteFile(path, []byte("mode='local'\nquota_mib=32"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name     string
		args     []string
		code     int
		out, err string
	}{
		{"version", []string{"version"}, 0, "furwolf " + version + "\n", ""},
		{"defaults", []string{"profile"}, 0, "mode=local network=false sharing=false quota_mib=1024\n", ""},
		{"custom", []string{"profile", path}, 0, "mode=local network=false sharing=false quota_mib=32\n", ""},
		{"absent", []string{"profile", filepath.Join(dir, "absent")}, 1, "", "furwolf: cannot open profile\n"},
		{"empty-path", []string{"profile", ""}, 2, "", usage},
		{"missing", nil, 2, "", usage},
		{"unknown", []string{"unknown"}, 2, "", usage},
		{"doctor-extra", []string{"doctor", "extra"}, 2, "", usage},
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
