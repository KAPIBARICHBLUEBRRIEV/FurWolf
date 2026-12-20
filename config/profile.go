package config

import (
	_ "embed"
	"errors"
	"io"
	"os"
	"strings"

	"github.com/pelletier/go-toml/v2"
)

//go:embed defaults.toml
var defaults string

type Profile struct {
	Mode     string `toml:"mode"`
	Network  bool   `toml:"network"`
	Sharing  bool   `toml:"sharing"`
	QuotaMiB int64  `toml:"quota_mib"`
}

// RU: Load использует встроенный профиль или явно указанный файл.
// EN: Load reads the embedded profile or an explicitly selected file.
func Load(path string) (Profile, error) {
	if path == "" {
		return parse(defaults)
	}
	file, err := os.Open(path)
	if err != nil {
		return Profile{}, errors.New("cannot open profile")
	}
	defer file.Close()
	const limit = 64 * 1024
	data, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil || len(data) > limit {
		return Profile{}, errors.New("cannot read profile or profile exceeds 64 KiB")
	}
	return parse(string(data))
}

// RU: parse отвергает неизвестные настройки и любой запрос сетевого режима.
// EN: parse rejects unknown settings and any request for network access.
func parse(data string) (Profile, error) {
	var p Profile
	if err := toml.NewDecoder(strings.NewReader(data)).DisallowUnknownFields().Decode(&p); err != nil {
		return Profile{}, errors.New("invalid TOML or unknown profile field")
	}
	if p.Mode != "local" || p.Network || p.Sharing {
		return Profile{}, errors.New("only local mode with network and sharing disabled is supported")
	}
	if p.QuotaMiB <= 0 || p.QuotaMiB > (1<<63-1)>>20 {
		return Profile{}, errors.New("invalid quota_mib")
	}
	return p, nil
}
