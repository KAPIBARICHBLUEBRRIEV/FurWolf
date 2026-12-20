package catalog

import "testing"

// RU: Повторный запуск проверяет, что предыдущая таблица не сохранилась.
// EN: A second run checks that the previous table did not persist.
func TestProbeFTS5(t *testing.T) {
	for i := 1; i <= 2; i++ {
		version, err := ProbeFTS5()
		if err != nil || version == "" {
			t.Fatalf("probe %d: version=%q error=%v", i, version, err)
		}
		t.Logf("SQLite %s FTS5 OK", version)
	}
}
