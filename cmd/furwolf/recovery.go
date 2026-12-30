package main

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/KAPIBARICHBLUEBRRIEV/FurWolf/internal/backup"
	"github.com/KAPIBARICHBLUEBRRIEV/FurWolf/internal/federation"
)

// RU: Разделяем создание копии, восстановление, подготовку и применение подписанного снятия.
// EN: Keep backup, restore, signing and withdrawal ingestion separate.
func recovery(args []string, in io.Reader, out, diag io.Writer) int {
	root := ".furwolf"
	if len(args) == 4 && args[0] != "restore" {
		root = args[3]
	}
	for _, arg := range args {
		if arg == "" {
			return 2
		}
	}
	var err error
	switch {
	case args[0] == "backup" && (len(args) == 2 || len(args) == 3):
		if len(args) == 3 {
			root = args[2]
		}
		var hash string
		hash, err = backup.Save(root, args[1])
		if err == nil {
			_, err = fmt.Fprintln(out, hash)
		}
	case args[0] == "restore" && len(args) == 4:
		err = backup.Restore(args[1], args[2], args[3])
	case args[0] == "withdraw" && (len(args) == 3 || len(args) == 4):
		err = writeWithdrawal(root, args[1], args[2], in)
	case args[0] == "apply-withdraw" && (len(args) == 3 || len(args) == 4):
		var f *os.File
		f, err = os.Open(args[2])
		if err == nil {
			defer f.Close()
			var raw []byte
			raw, err = io.ReadAll(io.LimitReader(f, 65537))
			if err == nil && len(raw) > 65536 {
				err = errors.New("withdrawal too large")
			}
			if err == nil {
				err = federation.ApplyWithdrawal(root, args[1], raw)
			}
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

// RU: Принимаем seed только как 32 байта из потока и сохраняем подписанное событие без перезаписи.
// EN: Read exactly 32 seed bytes from a stream and write a new signed event exclusively.
func writeWithdrawal(root, id, path string, in io.Reader) error {
	if f, ok := in.(*os.File); ok {
		info, err := f.Stat()
		if err != nil || info.Mode()&os.ModeCharDevice != 0 {
			return errors.New("pipe the publisher seed")
		}
	}
	seed, err := io.ReadAll(io.LimitReader(in, ed25519.SeedSize+1))
	defer clear(seed)
	if err != nil {
		return err
	}
	data, err := federation.PrepareWithdrawal(root, id, seed, time.Now())
	if err != nil {
		return err
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	_, err = file.Write(data)
	if closeErr := file.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		os.Remove(path)
	}
	return err
}
