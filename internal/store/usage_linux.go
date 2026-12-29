package store

import (
	"os"
	"syscall"
)

const allocationSupported = true

type fileKey struct{ dev, ino uint64 }

// RU: fileStats учитывает блоки по 512 байт и хранит идентификаторы только для файлов с несколькими ссылками.
// EN: fileStats counts 512-byte blocks and tracks identities only for files with multiple links.
func fileStats(info os.FileInfo) (fileKey, int64, bool) {
	stat := info.Sys().(*syscall.Stat_t)
	return fileKey{uint64(stat.Dev), uint64(stat.Ino)}, stat.Blocks * 512, stat.Nlink > 1
}
