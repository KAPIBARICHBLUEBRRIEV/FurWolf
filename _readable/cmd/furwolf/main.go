package main

import (
	"fmt"
	"io"
	"os"
)

const version = "0.1.0-dev"

// RU: run выводит версию в stdout и возвращает 0. При неверных аргументах
// пишет подсказку в stderr и возвращает 2, не завершая процесс.
// EN: run prints the version to stdout and returns 0. On invalid arguments
// it writes usage to stderr and returns 2 without terminating the process.
func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 1 && args[0] == "version" {
		fmt.Fprintln(stdout, "furwolf", version)
		return 0
	}
	fmt.Fprintln(stderr, "Usage: furwolf version")
	return 2
}

// RU: main пропускает имя программы в аргументах и передаёт код завершения системе.
// EN: main skips the executable name and passes the exit code to the operating system.
func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}
