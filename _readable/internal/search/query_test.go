package search

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/KAPIBARICHBLUEBRRIEV/FurWolf/internal/archive"
	"github.com/KAPIBARICHBLUEBRRIEV/FurWolf/internal/catalog"
)

// RU: capture удаляет исходник, чтобы поиск мог опираться только на архив.
// EN: capture removes the source so that search can only use archived data.
func capture(t *testing.T, root, source, text string, day int) archive.Capture {
	t.Helper()
	path := filepath.Join(root, "original.txt")
	if err := os.WriteFile(path, []byte(text), 0600); err != nil {
		t.Fatal(err)
	}
	c, err := archive.Save(root, source, path, time.Date(2026, 1, day, 12, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	if err = os.Remove(path); err != nil {
		t.Fatal(err)
	}
	return c
}

// RU: TestRebuild сравнивает полную выдачу до и после удаления таблицы FTS5.
// EN: TestRebuild compares complete results before and after dropping the FTS5 table.
func TestRebuild(t *testing.T) {
	root := t.TempDir()
	a := capture(t, root, "site/a", "Старинная карта города", 1)
	capture(t, root, "site/b", "Старинная карта города", 2)
	capture(t, root, "site/a", "Новая схема района", 3)
	capture(t, root, "site/en", "Old map of town", 4)
	cases := []struct {
		Text    string
		Sources []string
	}{}
	raw, err := os.ReadFile("../../testdata/search.json")
	if err != nil {
		t.Fatal(err)
	}
	if err = json.Unmarshal(raw, &cases); err != nil {
		t.Fatal(err)
	}
	before := map[string][]Result{}
	for pass := 0; pass < 2; pass++ {
		for _, tc := range cases {
			got, err := Find(root, Filter{Text: tc.Text})
			if err != nil {
				t.Fatal(err)
			}
			sources := []string{}
			for _, r := range got {
				if !r.Available {
					t.Fatal("local file not found")
				}
				sources = append(sources, r.Source)
			}
			if !reflect.DeepEqual(sources, tc.Sources) {
				t.Fatalf("%q: %v", tc.Text, sources)
			}
			if pass == 1 && !reflect.DeepEqual(got, before[tc.Text]) {
				t.Fatalf("changed: %s", tc.Text)
			}
			before[tc.Text] = got
		}
		if pass == 0 {
			db, err := catalog.OpenObjects(root, true)
			if err != nil {
				t.Fatal(err)
			}
			_, err = db.Exec("DROP TABLE capture_text")
			db.Close()
			if err != nil {
				t.Fatal(err)
			}
			report, err := Update(root, true)
			if err != nil || report.Indexed != 3 {
				t.Fatalf("%+v %v", report, err)
			}
		}
	}
	got, err := Find(root, Filter{Text: "карта", Hash: a.Hash, Source: "site/a", From: "2026-01-01", To: "2026-01-01"})
	if err != nil || len(got) != 1 || got[0].ID != a.ID {
		t.Fatalf("%+v %v", got, err)
	}
	if err = os.Remove(filepath.Join(root, "objects", a.Hash[:2], a.Hash)); err != nil {
		t.Fatal(err)
	}
	got, err = Find(root, Filter{Text: "карта"})
	if err != nil || len(got) != 2 || got[0].Available || got[1].Available {
		t.Fatalf("missing: %+v %v", got, err)
	}
}

// RU: TestVisibility скрывает даже ранее проиндексированные снимки и проверяет фильтры.
// EN: TestVisibility hides even previously indexed captures and checks filter handling.
func TestVisibility(t *testing.T) {
	root := t.TempDir()
	a := capture(t, root, "hidden", "shared text", 1)
	if _, err := Update(root, false); err != nil {
		t.Fatal(err)
	}
	capture(t, root, "public", "shared text", 2)
	capture(t, root, "new", "other text", 3)
	bin := capture(t, root, "binary", "abc\x00text", 4)
	db, err := catalog.OpenObjects(root, true)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err = db.Exec("UPDATE captures SET collection='closed' WHERE id=?", a.ID); err != nil {
		t.Fatal(err)
	}
	for _, f := range []Filter{{Text: "shared"}, {Hash: a.Hash}, {Source: "public"}} {
		got, err := Find(root, f)
		if err != nil || len(got) != 1 || got[0].Source != "public" {
			t.Fatalf("visibility: %+v %v", got, err)
		}
	}
	got, err := Find(root, Filter{Text: "text"})
	if err != nil || len(got) != 2 || got[0].Source != "new" {
		t.Fatalf("increment: %+v %v", got, err)
	}
	got, err = Find(root, Filter{Hash: bin.Hash})
	if err != nil || len(got) != 1 {
		t.Fatal("metadata search failed")
	}
	for _, f := range []Filter{{}, {Text: "*"}, {Text: "x*y"}, {Hash: "xyz"}, {From: "2026-01-02", To: "2026-01-01"}} {
		if _, err := Find(root, f); err == nil {
			t.Fatalf("accepted %+v", f)
		}
	}
}
