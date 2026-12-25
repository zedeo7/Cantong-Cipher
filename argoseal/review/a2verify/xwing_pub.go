// Command xwing_pub derives the X-Wing public key and ArgoSeal recipient hint
// from a 32-byte seed, using the vendored filippo.io/mlkem768/xwing package.
// It is only a reference helper for verifying the public key/hint fields of
// docs/vectors-a2.json; it does not perform encapsulation or decapsulation.
//
// Usage: go run ./review/a2verify/xwing_pub.go <seed-hex>
package main

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"os"

	"filippo.io/mlkem768/xwing"
)

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: xwing_pub.go SEED_HEX")
		os.Exit(2)
	}
	seed, err := hex.DecodeString(os.Args[1])
	if err != nil || len(seed) != 32 {
		fmt.Fprintln(os.Stderr, "seed must be 32 hex bytes")
		os.Exit(2)
	}
	dk, err := xwing.NewKeyFromSeed(seed)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	pk := dk.EncapsulationKey()
	h := sha256.New()
	h.Write([]byte("ARGSEAL3/recipient-hint/v1\x00"))
	h.Write(pk)
	hint := h.Sum(nil)[:16]
	fmt.Printf("public_key_len=%d\n", len(pk))
	fmt.Printf("public_key_base64=%s\n", base64.StdEncoding.EncodeToString(pk))
	fmt.Printf("hint_hex=%s\n", hex.EncodeToString(hint))
}
