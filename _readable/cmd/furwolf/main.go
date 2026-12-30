package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/KAPIBARICHBLUEBRRIEV/FurWolf/config"
	"github.com/KAPIBARICHBLUEBRRIEV/FurWolf/internal/archive"
	"github.com/KAPIBARICHBLUEBRRIEV/FurWolf/internal/catalog"
	"github.com/KAPIBARICHBLUEBRRIEV/FurWolf/internal/search"
	"github.com/KAPIBARICHBLUEBRRIEV/FurWolf/internal/store"
	"github.com/KAPIBARICHBLUEBRRIEV/FurWolf/internal/viewer"
	"github.com/KAPIBARICHBLUEBRRIEV/FurWolf/internal/web"
)

const version = "0.1.0-dev"

// RU: run обрабатывает version независимо от профиля. Ошибка профиля или диагностики даёт код 1,
// неправильный синтаксис команды — код 2.
// EN: run handles version independently of the profile. Profile or diagnostic failures return 1,
// while invalid command syntax returns 2.
func run(args []string, stdout, stderr io.Writer) int {
	saveWeb := (len(args) == 4 || len(args) == 5) && args[0] == "web-save" && args[1] == "--consent"
	exportWeb := (len(args) == 3 || len(args) == 4) && args[0] == "web-export"
	if saveWeb || exportWeb {
		root := ".furwolf"
		if saveWeb && len(args) == 5 || exportWeb && len(args) == 4 {
			root = args[len(args)-1]
		}
		if root == "" {
			return 2
		}
		var err error
		if saveWeb {
			var result web.Result
			result, err = web.Save(root, args[2], args[3], true)
			if err == nil {
				err = json.NewEncoder(stdout).Encode(result)
			}
		} else {
			err = web.Export(root, args[1], args[2])
		}
		if err != nil {
			fmt.Fprintln(stderr, "furwolf:", err)
			return 1
		}
		return 0
	}
	if len(args) > 0 && args[0] == "portal" {
		return runPortal(args[1:], stdout, stderr)
	}
	if len(args) > 0 {
		switch args[0] {
		case "update-init", "update-check", "update-status", "update-rotate", "update-recover":
			return runUpdate(args, stdout, stderr)
		case "backup", "restore", "withdraw", "apply-withdraw":
			return recovery(args, os.Stdin, stdout, stderr)
		case "attest", "check", "read-trusted", "trust-key", "revoke-key":
			return runTrust(args, os.Stdin, stdout, stderr)
		}
	}
	if len(args) > 0 && args[0] == "usage" && len(args) <= 3 && (len(args) < 2 || args[1] != "") && (len(args) < 3 || args[2] != "") {
		root, kubo := ".furwolf", ""
		if len(args) >= 2 {
			root = args[1]
		}
		if len(args) == 3 {
			kubo = args[2]
		}
		report, err := store.Measure(root, kubo)
		if err == nil {
			err = json.NewEncoder(stdout).Encode(report)
		}
		if err != nil {
			fmt.Fprintln(stderr, "furwolf:", err)
			return 1
		}
		return 0
	}
	if len(args) > 0 && args[0] == "search" {
		return runSearch(args[1:], stdout, stderr)
	}
	if (len(args) == 1 || len(args) == 2 && args[1] != "") && args[0] == "reindex" {
		root := ".furwolf"
		if len(args) == 2 {
			root = args[1]
		}
		report, err := search.Update(root, true)
		if err == nil {
			err = json.NewEncoder(stdout).Encode(report)
		}
		if err != nil {
			fmt.Fprintln(stderr, "furwolf:", err)
			return 1
		}
		return 0
	}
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
	if (len(args) == 1 || len(args) == 2 && args[1] != "") && args[0] == "reconcile" {
		root := ".furwolf"
		if len(args) == 2 {
			root = args[1]
		}
		report, err := store.Reconcile(root)
		if err != nil {
			fmt.Fprintln(stderr, "furwolf:", err)
			return 1
		}
		fmt.Fprintf(stdout, "healthy=%d restored=%d damaged=%d missing=%d cleaned=%d\n", report.Healthy, report.Restored, report.Damaged, report.Missing, report.Cleaned)
		if report.Damaged+report.Missing > 0 {
			return 1
		}
		return 0
	}
	if (len(args) == 2 || len(args) == 3 && args[2] != "") && args[1] != "" {
		switch args[0] {
		case "put", "get", "verify":
			root := ".furwolf"
			if len(args) == 3 {
				root = args[2]
			}
			if err := objectCommand(args[0], args[1], root, stdout); err != nil {
				fmt.Fprintln(stderr, "furwolf:", err)
				return 1
			}
			return 0
		}
	}
	if len(args) > 1 {
		required := 0
		switch args[0] {
		case "capture", "at":
			required = 3
		case "history", "read":
			required = 2
		}
		if required != 0 && (len(args) == required || len(args) == required+1) && args[1] != "" && args[len(args)-1] != "" && args[required-1] != "" {
			root := ".furwolf"
			if len(args) > required {
				root = args[required]
			}
			if err := archiveCommand(root, args[:required], stdout); err != nil {
				fmt.Fprintln(stderr, "furwolf:", err)
				return 1
			}
			return 0
		}
	}
	fmt.Fprintln(stderr, "Usage: furwolf update-init ROOT SHA256 | furwolf update-check REPO | furwolf update-status | furwolf update-rotate REPO | furwolf update-recover OLD_SHA256 ROOT NEW_SHA256 | furwolf backup ZIP [DIR] | furwolf restore ZIP SHA256 NEW_DIR | furwolf withdraw ID FILE [DIR] | furwolf apply-withdraw PUBLISHER FILE [DIR] | furwolf web-save --consent ORIGIN URL [DIR] | furwolf web-export ID FILE [DIR] | furwolf portal [OPTIONS] | furwolf version | furwolf profile [FILE] | furwolf doctor | furwolf put FILE [DIR] | furwolf get SHA256 [DIR] | furwolf verify SHA256 [DIR] | furwolf reconcile [DIR] | furwolf usage [DIR [KUBO_DIR]] | furwolf capture SOURCE FILE [DIR] | furwolf history SOURCE [DIR] | furwolf at SOURCE DATE [DIR] | furwolf read ID [DIR] | furwolf search [OPTIONS] [TEXT] | furwolf reindex [DIR] | furwolf attest --allow-private ID [DIR] | furwolf check ID [DIR] | furwolf read-trusted ID [DIR] | furwolf trust-key KEY KIND SCOPE [DIR] | furwolf revoke-key KEY KIND SCOPE [DIR]")
	return 2
}

// RU: main пропускает имя программы в аргументах и передаёт код завершения системе.
// EN: main skips the executable name and passes the exit code to the operating system.
func main() {
	if len(os.Args) == 2 && os.Args[1] == "--text-worker" {
		os.Exit(viewer.Worker(os.Stdin, os.Stdout))
	}
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

// RU: objectCommand отделяет чистые байты get от текстовых ответов put и verify.
// EN: objectCommand keeps get's raw bytes separate from put and verify text output.
func objectCommand(command, arg, root string, out io.Writer) error {
	if command == "put" {
		src, err := os.Open(arg)
		if err != nil {
			return err
		}
		defer src.Close()
		info, err := src.Stat()
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("expected a regular file")
		}
		id, err := store.Put(root, src)
		if err != nil {
			return err
		}
		_, err = fmt.Fprintln(out, id)
		return err
	}
	obj, err := store.Open(root, arg)
	if err != nil {
		return err
	}
	defer obj.Close()
	if command == "verify" {
		_, err = fmt.Fprintln(out, "OK", arg)
	} else {
		_, err = io.Copy(out, obj)
	}
	return err
}

// RU: archiveCommand печатает ID, список описаний JSON или байты выбранной редакции.
// EN: archiveCommand prints an ID, a JSON list of records or the selected revision's bytes.
func archiveCommand(root string, args []string, out io.Writer) error {
	switch args[0] {
	case "capture":
		c, err := archive.Save(root, args[1], args[2], time.Now())
		if err != nil {
			return err
		}
		_, err = fmt.Fprintln(out, c.ID)
		return err
	case "read":
		file, err := archive.Read(root, args[1])
		if err != nil {
			return err
		}
		defer file.Close()
		_, err = io.Copy(out, file)
		return err
	default:
		when := ""
		if args[0] == "at" {
			when = args[2]
		}
		records, err := archive.History(root, args[1], when)
		if err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(records)
	}
}

// RU: runSearch разбирает фильтры до фразы и выводит найденные снимки в JSON.
// EN: runSearch parses filters before the phrase and emits matching records as JSON.
func runSearch(args []string, out, diag io.Writer) int {
	flags := flag.NewFlagSet("search", flag.ContinueOnError)
	flags.SetOutput(diag)
	root := flags.String("dir", ".furwolf", "archive directory")
	var f search.Filter
	flags.StringVar(&f.Source, "source", "", "exact source label")
	flags.StringVar(&f.Hash, "hash", "", "object SHA-256")
	flags.StringVar(&f.From, "from", "", "start date or RFC3339 timestamp")
	flags.StringVar(&f.To, "to", "", "end date or RFC3339 timestamp")
	if err := flags.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}
	if flags.NArg() > 1 || *root == "" || (flags.NArg() == 1 && flags.Arg(0) == "") {
		fmt.Fprintln(diag, "Usage: furwolf search [OPTIONS] [TEXT]")
		return 2
	}
	f.Text = flags.Arg(0)
	results, err := search.Find(*root, f)
	if err == nil {
		err = json.NewEncoder(out).Encode(results)
	}
	if err != nil {
		fmt.Fprintln(diag, "furwolf:", err)
		return 1
	}
	return 0
}
