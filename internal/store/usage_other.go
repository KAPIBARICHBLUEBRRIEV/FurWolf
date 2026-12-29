//go:build !linux

package store

import "os"

const allocationSupported = false

type fileKey int64

// RU: fileStats группирует по размеру для os.SameFile. Объём выделенных блоков неизвестен.
// EN: fileStats groups candidates by size for os.SameFile. Allocated bytes are unknown.
func fileStats(info os.FileInfo) (fileKey, int64, bool) {
	return fileKey(info.Size()), 0, true
}
