package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"time"

	"github.com/KAPIBARICHBLUEBRRIEV/FurWolf/internal/archive"
)

var sessionPattern = regexp.MustCompile(`^FurWolf-session-[0-9]+$`)
var readerPattern = regexp.MustCompile(`^reader-[0-9]+$`)

type savedProfile struct {
	ID, Label string
	modified  time.Time
	path      string
}

// RU: Перечисляем только реальные каталоги получателей рядом с текущим запуском.
// EN: Enumerate actual reader directories beside the current run, excluding symlinks.
func savedProfiles(folder string) []savedProfile {
	base := filepath.Dir(folder)
	sessions, _ := os.ReadDir(base)
	var result []savedProfile
	for _, s := range sessions {
		if !s.IsDir() || !sessionPattern.MatchString(s.Name()) {
			continue
		}
		dir := filepath.Join(base, s.Name())
		children, _ := os.ReadDir(dir)
		for _, child := range children {
			if !child.IsDir() || !readerPattern.MatchString(child.Name()) {
				continue
			}
			path := filepath.Join(dir, child.Name())
			meta, err := os.Lstat(filepath.Join(path, "catalog.sqlite"))
			if err != nil || !meta.Mode().IsRegular() {
				continue
			}
			info, err := child.Info()
			if err != nil {
				continue
			}
			id := s.Name() + "/" + child.Name()
			label := fmt.Sprintf("%s · %s", info.ModTime().Local().Format("02.01.2006 15:04"), child.Name())
			result = append(result, savedProfile{id, label, info.ModTime(), path})
		}
	}
	// RU: Показываем недавно изменённые каталоги первыми.
	// EN: Show recently modified profiles first.
	sort.Slice(result, func(i, j int) bool { return result[i].modified.After(result[j].modified) })
	return result
}

// RU: Сверяем идентификатор с локальным списком и меняем профиль только после проверки обеих версий.
// EN: Match an enumerated identifier and switch only after verifying both revisions.
func (c *center) restore(id string) error {
	if c.host != nil || c.mobile != nil || c.reader != nil {
		return errors.New("Сначала остановите связь.")
	}
	for _, profile := range savedProfiles(c.folder) {
		if profile.ID != id {
			continue
		}
		versions, err := archive.History(profile.path, rehearsalURL, "")
		if err != nil || len(versions) != 2 || versions[0].Hash == versions[1].Hash {
			return errors.New("Профиль повреждён или неполон.")
		}
		for _, v := range versions {
			if v.ValidateLocal() != nil {
				return errors.New("Описание редакции повреждено.")
			}
		}
		if _, err = texts(profile.path, versions); err != nil {
			return errors.New("Копия повреждена. Получите её заново.")
		}
		c.profile, c.copies = profile.path, versions
		c.diag.Restored = true
		c.note = "Проверены обе сохранённые редакции. Сетевые разрешения не восстановлены."
		return nil
	}
	return errors.New("Профиль не найден.")
}
