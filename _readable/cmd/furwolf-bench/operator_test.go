package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// RU: Проверяем полный обмен ролей на изолированных профилях и минимальный состав сводки.
// EN: Exercise isolated role profiles end to end and verify the minimal export.
func TestRehearsal(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "run")
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	done := make(chan error, 3)
	// RU: Издатель первым резервирует новый каталог.
	// EN: Let the publisher reserve the fresh run directory first.
	go func() { done <- operate(ctx, "A", dir) }()
	var id string
	if err := awaitMessage(ctx, dir, "A", "run.json", &id); err != nil {
		t.Fatal(err)
	}
	for _, role := range []string{"B", "C"} {
		// RU: Запускаем остальных независимо, чтобы проверить ожидание отключения A.
		// EN: Start the remaining roles independently to test the A shutdown barrier.
		go func() { done <- operate(ctx, role, dir) }()
	}
	for range 3 {
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
	out := filepath.Join(dir, "summary.json")
	if err := merge(dir, out); err != nil {
		t.Fatal(err)
	}
	if merge(dir, out) == nil || rehearse(ctx, dir) == nil {
		t.Fatal("reused output or run")
	}
	raw, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	var result summary
	if json.Unmarshal(raw, &result) != nil || len(result.Roles) != 3 || result.RunID != id {
		t.Fatal("invalid summary")
	}
	for i, r := range result.Roles {
		if !r.valid(id, []string{"A", "B", "C"}[i]) {
			t.Fatal(r)
		}
	}
	for _, secret := range []string{dir, "lighthouse", "https:", "PRIVATE KEY", "Certificate", "Observer", "Publisher", "127.0.0.1"} {
		if bytes.Contains(raw, []byte(secret)) {
			t.Fatal("unexpected export data")
		}
	}
}

// RU: Блокируем чужой прогон, подмену роли, лишние данные и неполную передачу.
// EN: Reject mixed runs, swapped roles, extra data and incomplete transfers.
func TestRejectReports(t *testing.T) {
	dir := t.TempDir()
	id := strings.Repeat("a", 32)
	for _, role := range []string{"A", "B", "C"} {
		if err := os.Mkdir(filepath.Join(dir, role), 0700); err != nil {
			t.Fatal(err)
		}
	}
	if err := post(dir, "A", "run.json", id); err != nil {
		t.Fatal(err)
	}
	size := len(fixture(1)) + len(fixture(2))
	a := receipt{rehearsalStand, id, "A", 2, 0, size}
	b := receipt{rehearsalStand, id, "B", 2, 2, size}
	for _, r := range []receipt{a, b} {
		if err := post(dir, r.Role, "report.json", r); err != nil {
			t.Fatal(err)
		}
	}
	out := filepath.Join(dir, "out")
	if merge(dir, out) == nil {
		t.Fatal("missing reader accepted")
	}
	samples := []any{b, receipt{rehearsalStand, strings.Repeat("b", 32), "C", 0, 2, size}, receipt{rehearsalStand, id, "C", 0, 1, size}, receipt{"physical", id, "C", 0, 2, size}, struct {
		receipt
		URL string
	}{receipt{rehearsalStand, id, "C", 0, 2, size}, rehearsalURL}}
	for _, bad := range samples {
		if err := post(dir, "C", "report.json", bad); err != nil {
			t.Fatal(err)
		}
		if merge(dir, out) == nil {
			t.Fatal("invalid report accepted")
		}
		if _, err := os.Stat(out); !os.IsNotExist(err) {
			t.Fatal("partial output")
		}
	}
}

// RU: Проверяем остановку до регистрации читателя без отчёта об успехе.
// EN: Stop before reader registration without producing a success receipt.
func TestRehearsalStop(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "STOP"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := operate(ctx, "B", dir); err == nil || ctx.Err() != nil {
		t.Fatal("stop marker ignored")
	}
}
