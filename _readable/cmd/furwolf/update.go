package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/KAPIBARICHBLUEBRRIEV/FurWolf/internal/update"
)

// RU: Путь доверия привязан к установке, а не к выбранному архиву страниц.
// EN: Bind update trust to the installation independently of the web archive profile.
func runUpdate(args []string, out, diag io.Writer) int {
	exe, err := os.Executable()
	if err != nil {
		fmt.Fprintln(diag, err)
		return 1
	}
	state := filepath.Join(filepath.Dir(exe), ".furwolf-updates")
	switch {
	case args[0] == "update-init" && len(args) == 3:
		err = update.Init(state, args[1], args[2])
		if err == nil {
			fmt.Fprintln(out, "TUF root pinned")
		}
	case args[0] == "update-check" && len(args) == 2 && args[1] != "":
		var result update.Result
		result, err = update.Check(state, args[1])
		if err == nil {
			err = json.NewEncoder(out).Encode(result)
		}
	default:
		return 2
	}
	if err != nil {
		fmt.Fprintln(diag, "furwolf:", err)
		return 1
	}
	return 0
}
