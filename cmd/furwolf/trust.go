package main

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/KAPIBARICHBLUEBRRIEV/FurWolf/internal/archive"
	"github.com/KAPIBARICHBLUEBRRIEV/FurWolf/internal/trust"
)

// RU: runTrust проверяет аргументы, отделяет ошибки от байтов архива и запрещает ввод seed с терминала.
// EN: runTrust validates arguments, separates diagnostics from raw bytes and rejects interactive seed input.
func runTrust(args []string, in io.Reader, out, diag io.Writer) int {
	count := 2
	switch args[0] {
	case "attest":
		count = 3
	case "trust-key", "revoke-key":
		count = 4
	}
	if (len(args) != count && len(args) != count+1) || args[len(args)-1] == "" || (args[0] == "attest" && args[1] != "--allow-private") {
		fmt.Fprintln(diag, "Usage: attest --allow-private ID [DIR] | check ID [DIR] | read-trusted ID [DIR] | trust-key KEY KIND SCOPE [DIR] | revoke-key KEY KIND SCOPE [DIR]")
		return 2
	}
	root := ".furwolf"
	if len(args) > count {
		root = args[count]
	}
	if err := trustCommand(root, args[:count], in, out); err != nil {
		fmt.Fprintln(diag, "furwolf:", err)
		return 1
	}
	return 0
}

// RU: trustCommand передаёт ключи и свидетельства разными путями. Только read-trusted выдаёт байты объекта.
// EN: trustCommand separates key input from evidence input. Only read-trusted releases object bytes.
func trustCommand(root string, args []string, in io.Reader, out io.Writer) error {
	switch args[0] {
	case "trust-key", "revoke-key":
		return trust.SetGrant(root, args[1], args[2], args[3], args[0] == "revoke-key")
	case "attest":
		c, err := archive.Lookup(root, args[2])
		if err != nil {
			return err
		}
		file, err := archive.Read(root, c.ID)
		if err != nil {
			return err
		}
		file.Close()
		if f, ok := in.(*os.File); ok {
			info, err := f.Stat()
			if err != nil || info.Mode()&os.ModeNamedPipe == 0 {
				return errors.New("pass the seed via a pipe from a trusted provider")
			}
		}
		seed, err := io.ReadAll(io.LimitReader(in, ed25519.SeedSize+1))
		defer clear(seed)
		if err != nil {
			return err
		}
		raw, err := trust.Export(c, true, seed, time.Now())
		if err != nil {
			return err
		}
		_, err = out.Write(raw)
		return err
	}
	raw, err := io.ReadAll(io.LimitReader(in, trust.MaxBundle+1))
	if err != nil {
		return err
	}
	if args[0] == "check" {
		b, state, err := trust.Check(root, raw, args[1])
		if err != nil {
			return fmt.Errorf("%s: %w", state, err)
		}
		if _, err = fmt.Fprintf(out, "%s signer=%s kind=%s scope=%s\n", state, b.Evidence.Signer, b.Evidence.Kind, b.Evidence.Scope); err != nil {
			return err
		}
		if state != trust.Trusted {
			return errors.New("no active grant")
		}
		return nil
	}
	f, err := trust.OpenTrusted(root, raw, args[1])
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = io.Copy(out, f)
	return err
}
