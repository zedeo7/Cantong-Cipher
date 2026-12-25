// Command gen_archive produces a small ArgoSeal archive with the frozen KAT
// cost parameters so that verify_archive.py can independently re-derive the
// KEK and authenticate every Header tag, record and Footer tag in pure Python.
//
// This is a review helper only; it does not modify the production package.
//
// Usage:
//
//	go run ./review/gen_archive.go OUT SIZE_BYTES
//
// The passphrase and keyfile are the KAT values:
// "correct horse battery staple" and "ARGOSEAL1-test-keyfile".
package main

import (
	"bytes"
	"fmt"
	"os"
	"strconv"

	"argoseal"
)

func main() {
	if len(os.Args) != 3 {
		fmt.Fprintln(os.Stderr, "usage: gen_archive OUT SIZE_BYTES")
		os.Exit(2)
	}
	size, err := strconv.Atoi(os.Args[2])
	if err != nil || size < 0 {
		fmt.Fprintln(os.Stderr, "bad size")
		os.Exit(2)
	}
	plain := make([]byte, size)
	for i := range plain {
		plain[i] = byte((i*37 + 11) & 0xff)
	}
	pass := []byte("correct horse battery staple")
	keyfile := []byte("ARGOSEAL1-test-keyfile")
	out, err := os.Create(os.Args[1])
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	defer out.Close()
	h, err := argoseal.Seal(out, bytes.NewReader(plain), pass, keyfile, &argoseal.SealOptions{
		Params: argoseal.Params{MemoryKiB: 64, Time: 1, Threads: 1, ROMRounds: 8},
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if err := out.Close(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Printf("wrote %s size=%d header_kind=%d m=%d t=%d p=%d rom_rounds=%d\n",
		os.Args[1], size, h.PayloadKind, h.Params.MemoryKiB, h.Params.Time, h.Params.Threads, h.Params.ROMRounds)
}
