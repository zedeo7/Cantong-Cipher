package argoseal

import (
	"crypto/subtle"
	"encoding/hex"
	"fmt"
)

// Known-answer test (KAT) constants. These values are frozen in
// docs/vectors.json and repeated literally here and in the tests; SelfTest
// never derives both sides and compares them with each other.
const (
	katPassword = "correct horse battery staple"
	katKeyfile  = "ARGOSEAL1-test-keyfile"

	katKCTXHex = "4152475345414c31000100010001000001000000008600100000000000400000000101000008000102030405060708090a0b0c0d0e0f"

	katP0Hex  = "02a5ffe03a3265a673a923c2a4940aceab03b1f62f3c1d760182398d0fea004e70005a74acea9ccf2b8b3480319d124805de2646d69da86fab55eadbdd9e8732"
	katP1Hex  = "83a13c227a4693f125b13027366777584e100b8927ef5d4c2ae516e99af7165174957b88b0ff0237acd8ebb404abb90d0603ebeef8e855701720e9b1e18efd55"
	katAHex   = "d5187a6e036c2170fe0679311c57bb62f67fe7bf862b2ab98e8e30c954e8df3e"
	katKEKHex = "355ffa1c562bfa16832bb627052779fd8bd198cea73087d338655ee70ea09b1c"
)

// katHeader returns the header template used by the KAT. Only fields up to the
// salt (KCTX) and the salt itself feed the KDF. The nonce prefix is included to
// make the header fields explicit; it is not a KDF input.
func katHeader() Header {
	h := newHeader(Params{MemoryKiB: 64, Time: 1, Threads: 1, ROMRounds: 8}, KindOpaque)
	for i := range h.Salt {
		h.Salt[i] = byte(i)
	}
	for i := range h.NoncePrefix {
		h.NoncePrefix[i] = byte(0x10 + i)
	}
	return h
}

func katBytes(hexString string) ([]byte, error) {
	b, err := hex.DecodeString(hexString)
	if err != nil {
		return nil, fmt.Errorf("argoseal: KAT constant is not valid hex: %w", err)
	}
	return b, nil
}

func katEqual(got []byte, expectedHex string) bool {
	want, err := hex.DecodeString(expectedHex)
	if err != nil || len(want) != len(got) {
		return false
	}
	return subtle.ConstantTimeCompare(got, want) == 1
}

// runKAT checks every frozen KDF output for the fixed vector.
func runKAT() error {
	h := katHeader()
	kc, err := kctx(h)
	if err != nil {
		return fmt.Errorf("KAT: compute KCTX: %w", err)
	}
	if !katEqual(kc[:], katKCTXHex) {
		return fmt.Errorf("KAT: KCTX mismatch")
	}
	pw, err := normalizePassphrase([]byte(katPassword), true)
	if err != nil {
		return fmt.Errorf("KAT: normalize passphrase: %w", err)
	}
	defer zero(pw)
	tr, err := deriveKDF(pw, []byte(katKeyfile), true, kc, h.Salt, h.Params)
	if err != nil {
		return fmt.Errorf("KAT: derive: %w", err)
	}
	defer clearTrace(&tr)
	if !katEqual(tr.P0[:], katP0Hex) {
		return fmt.Errorf("KAT: P0 mismatch")
	}
	if !katEqual(tr.P1[:], katP1Hex) {
		return fmt.Errorf("KAT: P1 mismatch")
	}
	if !katEqual(tr.A[:], katAHex) {
		return fmt.Errorf("KAT: Argon2id output mismatch")
	}
	if !katEqual(tr.KEK[:], katKEKHex) {
		return fmt.Errorf("KAT: KEK mismatch")
	}
	return nil
}
