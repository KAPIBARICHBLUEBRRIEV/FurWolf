package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// RU: TestRun проверяет версию, профиль и ошибки ввода. Для каждого случая
// отдельно заданы ожидаемый код завершения и содержимое обоих потоков.
// EN: TestRun covers version, profile and invalid invocations.
// Each case specifies the expected exit code and both output streams.
func TestRun(t *testing.T) {
	const usage = "Usage: furwolf version | furwolf profile [FILE] | furwolf doctor | furwolf put FILE [DIR] | furwolf get SHA256 [DIR] | furwolf verify SHA256 [DIR] | furwolf reconcile [DIR] | furwolf capture SOURCE FILE [DIR] | furwolf history SOURCE [DIR] | furwolf at SOURCE DATE [DIR] | furwolf read ID [DIR] | furwolf search [OPTIONS] [TEXT] | furwolf reindex [DIR] | furwolf attest --allow-private ID [DIR] | furwolf check ID [DIR] | furwolf read-trusted ID [DIR] | furwolf trust-key KEY KIND SCOPE [DIR] | furwolf revoke-key KEY KIND SCOPE [DIR]\n"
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

// RU: TestObjectCLI удаляет оригинал и проверяет вывод каждой команды хранилища.
// EN: TestObjectCLI deletes the input and checks each storage command's output.
func TestObjectCLI(t *testing.T) {
	t.Chdir(t.TempDir())
	const input = "abc"
	const id = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
	if err := os.WriteFile("input", []byte(input), 0600); err != nil {
		t.Fatal(err)
	}
	var out, diag bytes.Buffer
	if run([]string{"put", "input"}, &out, &diag) != 0 || out.String() != id+"\n" {
		t.Fatalf("put: %s %s", out.String(), diag.String())
	}
	out.Reset()
	if run([]string{"reconcile"}, &out, &diag) != 0 || out.String() != "healthy=1 restored=0 damaged=0 missing=0 cleaned=0\n" {
		t.Fatalf("reconcile: %s %s", out.String(), diag.String())
	}
	if err := os.Remove("input"); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if run([]string{"get", id}, &out, &diag) != 0 || out.String() != input {
		t.Fatalf("get: %s %s", out.String(), diag.String())
	}
	out.Reset()
	if run([]string{"verify", id}, &out, &diag) != 0 || out.String() != "OK "+id+"\n" || diag.Len() != 0 {
		t.Fatalf("verify: %s %s", out.String(), diag.String())
	}
	out.Reset()
	if run([]string{"get", "../input"}, &out, &diag) != 1 || out.Len() != 0 {
		t.Fatal("invalid identifier accepted")
	}
}

// RU: TestArchiveCLI проверяет передачу ID между командами в отдельном каталоге.
// EN: TestArchiveCLI checks the ID handoff across commands in a separate directory.
func TestArchiveCLI(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "document")
	if err := os.WriteFile(path, []byte("старая версия"), 0600); err != nil {
		t.Fatal(err)
	}
	// RU: Сохраняем вывод каждого успешного вызова отдельно.
	// EN: Capture the output of each successful invocation separately.
	invoke := func(args ...string) string {
		t.Helper()
		var out, diag bytes.Buffer
		if run(append(args, dir), &out, &diag) != 0 {
			t.Fatalf("%v: %s", args, diag.String())
		}
		return out.String()
	}
	id := strings.TrimSpace(invoke("capture", "A", path))
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	history := invoke("history", "A")
	var found, searchErr bytes.Buffer
	if run([]string{"search", "--dir", dir, "--source", "A", "старая вер*"}, &found, &searchErr) != 0 || !strings.Contains(found.String(), id) || !strings.Contains(found.String(), `"available":true`) {
		t.Fatalf("search: %s %s", found.String(), searchErr.String())
	}
	if report := invoke("reindex"); !strings.Contains(report, `"indexed":1`) {
		t.Fatalf("index: %s", report)
	}
	if len(id) != 64 || !strings.Contains(history, id) || invoke("at", "A", "9999-12-31") != history || invoke("read", id) != "старая версия" {
		t.Fatalf("unexpected revision %s: %s", id, history)
	}
}
