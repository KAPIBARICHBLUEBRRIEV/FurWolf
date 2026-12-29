package store

import (
	"errors"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"strings"
)

// RU: Usage содержит длины уникальных файлов и отдельно выделенные блоки при поддержке ОС.
// EN: Usage records unique file lengths and separate allocated blocks when supported by the OS.
type Usage struct {
	Objects        int64  `json:"objects"`
	Staging        int64  `json:"staging"`
	Quarantine     int64  `json:"quarantine"`
	Other          int64  `json:"other"`
	Kubo           int64  `json:"kubo"`
	Total          int64  `json:"total"`
	Allocated      *int64 `json:"allocated"`
	DuplicateLinks int    `json:"duplicateLinks"`
	Skipped        int    `json:"skipped"`
}

// RU: Measure обходит профиль и при явном указании каталог Kubo без записи и переходов по символьным ссылкам.
// EN: Measure scans a profile and optional explicit Kubo directory without writing or following symlinks.
func Measure(root, kubo string) (Usage, error) {
	var out Usage
	if kubo != "" {
		a, err := filepath.Abs(root)
		if err != nil {
			return out, err
		}
		b, err := filepath.Abs(kubo)
		if err != nil {
			return out, err
		}
		for _, pair := range [][2]string{{a, b}, {b, a}} {
			if rel, err := filepath.Rel(pair[0], pair[1]); err == nil && filepath.IsLocal(rel) {
				return out, errors.New("usage expects separate profile and Kubo directories")
			}
		}
	}
	seen := make(map[fileKey][]os.FileInfo)
	var allocated int64
	if allocationSupported {
		out.Allocated = &allocated
	}
	for i, dir := range []string{root, kubo} {
		if i == 1 && dir == "" {
			break
		}
		dir = filepath.Clean(dir)
		// RU: Проверяем совпадения файлов между всеми группами до суммирования размеров.
		// EN: Check file identities across all categories before accumulating sizes.
		err := filepath.WalkDir(dir, func(path string, entry fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if path == dir && !entry.IsDir() {
				return errors.New("usage expects a directory")
			}
			if entry.IsDir() {
				return nil
			}
			if !entry.Type().IsRegular() {
				out.Skipped++
				return nil
			}
			info, err := entry.Info()
			if err != nil {
				return err
			}
			key, blocks, track := fileStats(info)
			if track {
				for _, prior := range seen[key] {
					if os.SameFile(info, prior) {
						out.DuplicateLinks++
						return nil
					}
				}
				seen[key] = append(seen[key], info)
			}
			if info.Size() < 0 || info.Size() > math.MaxInt64-out.Total || blocks < 0 || blocks > math.MaxInt64-allocated {
				return errors.New("usage overflow")
			}
			allocated += blocks
			out.Total += info.Size()
			if i == 1 {
				out.Kubo += info.Size()
				return nil
			}
			rel, err := filepath.Rel(dir, path)
			if err != nil {
				return err
			}
			category, _, _ := strings.Cut(rel, string(filepath.Separator))
			switch category {
			case "objects":
				out.Objects += info.Size()
			case "staging":
				out.Staging += info.Size()
			case "quarantine":
				out.Quarantine += info.Size()
			default:
				out.Other += info.Size()
			}
			return nil
		})
		if err != nil {
			return Usage{}, err
		}
	}
	return out, nil
}
