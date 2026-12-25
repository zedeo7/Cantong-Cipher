// Command gen_t1_archive writes a small ArgoSeal T1 or T1X archive with the
// frozen KAT cost parameters (m=64 KiB, t=1, p=1, rom_rounds=8) so that
// verify_t1_archive.py can authenticate it independently in pure Python.
//
// This is a review helper only. It calls the production T1Seal/T1XSeal with
// the KAT passphrase/keyfile and a deterministic compressible plaintext.
//
// Usage (run from the argoseal directory):
//
//	go run ./review/t1verify/gen_t1_archive.go OUT SUITE CODEC SIZE
//
// SUITE: 2 = T1, 3 = T1X.  CODEC: 0 auto, 1 raw, 2 deflate, 3 zstd.
package main

import (
	"bytes"
	"fmt"
	"os"
	"strconv"

	"argoseal"
)

func main() {
	if len(os.Args) != 5 {
		fmt.Fprintln(os.Stderr, "usage: gen_t1_archive OUT SUITE CODEC SIZE")
		os.Exit(2)
	}
	suite, err1 := strconv.Atoi(os.Args[2])
	codec, err2 := strconv.Atoi(os.Args[3])
	size, err3 := strconv.Atoi(os.Args[4])
	if err1 != nil || err2 != nil || err3 != nil || size < 0 || (suite != 2 && suite != 3) || codec < 0 || codec > 3 {
		fmt.Fprintln(os.Stderr, "bad arguments")
		os.Exit(2)
	}
	plain := make([]byte, size)
	for i := range plain {
		// Deterministic, highly compressible pattern (period 7).
		plain[i] = byte('A' + (i % 7))
	}
	pass := []byte("correct horse battery staple")
	keyfile := []byte("ARGOSEAL1-test-keyfile")
	opts := &argoseal.T1SealOptions{
		Params: argoseal.Params{MemoryKiB: 64, Time: 1, Threads: 1, ROMRounds: 8},
		Codec:  argoseal.T1CodecPolicy(codec),
	}
	out, err := os.Create(os.Args[1])
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	var h *argoseal.T1Header
	if suite == 2 {
		h, err = argoseal.T1Seal(out, bytes.NewReader(plain), pass, keyfile, opts)
	} else {
		h, err = argoseal.T1XSeal(out, bytes.NewReader(plain), pass, keyfile, opts)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if err := out.Close(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Printf("wrote %s suite=%d transform=%d codec_policy=%d size=%d header_kind=%d m=%d t=%d p=%d rom=%d\n",
		os.Args[1], h.Suite, h.TransformID, codec, size, h.PayloadKind, h.Params.MemoryKiB,
		h.Params.Time, h.Params.Threads, h.Params.ROMRounds)
}
