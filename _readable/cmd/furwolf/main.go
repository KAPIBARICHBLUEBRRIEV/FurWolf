package main

import (
	"fmt"
	"io"
	"os"

	"github.com/KAPIBARICHBLUEBRRIEV/FurWolf/config"
	"github.com/KAPIBARICHBLUEBRRIEV/FurWolf/internal/catalog"
)

const version = "0.1.0-dev"

// RU: run обрабатывает version независимо от профиля. Ошибка профиля или диагностики даёт код 1,
// неправильный синтаксис команды — код 2.
// EN: run handles version independently of the profile. Profile or diagnostic failures return 1,
// while invalid command syntax returns 2.
func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 1 && args[0] == "version" {
		fmt.Fprintln(stdout, "furwolf", version)
		return 0
	}
	if len(args) == 1 && args[0] == "doctor" {
		sqliteVersion, err := catalog.ProbeFTS5()
		if err != nil {
			fmt.Fprintln(stderr, "furwolf:", err)
			return 1
		}
		fmt.Fprintf(stdout, "SQLite %s FTS5 OK\n", sqliteVersion)
		return 0
	}
	if (len(args) == 1 || len(args) == 2 && args[1] != "") && args[0] == "profile" {
		path := ""
		if len(args) == 2 {
			path = args[1]
		}
		p, err := config.Load(path)
		if err != nil {
			fmt.Fprintln(stderr, "furwolf:", err)
			return 1
		}
		fmt.Fprintf(stdout, "mode=%s network=%t sharing=%t quota_mib=%d\n", p.Mode, p.Network, p.Sharing, p.QuotaMiB)
		return 0
	}
	fmt.Fprintln(stderr, "Usage: furwolf version | furwolf profile [FILE] | furwolf doctor")
	return 2
}

// RU: main пропускает имя программы в аргументах и передаёт код завершения системе.
// EN: main skips the executable name and passes the exit code to the operating system.
func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}
