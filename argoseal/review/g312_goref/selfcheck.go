package main

import (
	"bytes"
	"errors"
	"fmt"
)

func katOutputMap(r Result) map[string]string {
	return map[string]string{
		"k_raw": hexBytes(r.Keys.KRaw[:]),
		"k_pad": hexBytes(r.Keys.KPad[:]),
		"k_tag": hexBytes(r.Keys.KTag[:]),
		"k_ak":  hexBytes(r.Keys.KAK[:]),
		"pad":   hexBytes(r.Pad[:]),
		"c":     hexBytes(r.C[:]),
		"t":     hexBytes(r.T[:]),
		"k_in":  hexBytes(r.KIn[:]),
		"k_out": hexBytes(r.KOut[:]),
	}
}

// runReferenceChecks executes the deterministic positive and negative checks
// used by both `go test` and the standalone `go run . -self-test` command.
func runReferenceChecks() ([]string, error) {
	var checks []string
	add := func(name string) { checks = append(checks, name) }
	ss1, ss2, ctx, nonce, x := fixedKATInputs()
	r, err := SealX(ss1, ss2, ctx, nonce, x)
	if err != nil {
		return nil, fmt.Errorf("seal fixed KAT: %w", err)
	}
	got := katOutputMap(r)
	for _, name := range []string{"k_raw", "k_pad", "k_tag", "k_ak", "pad", "c", "t", "k_in", "k_out"} {
		if got[name] != fixedExpectedHex[name] {
			return nil, fmt.Errorf("fixed KAT %s mismatch: got %s want %s", name, got[name], fixedExpectedHex[name])
		}
	}
	if r.Keys.KRaw != join64(ss1, ss2) {
		return nil, errors.New("K_raw != ss1||ss2")
	}
	if !bytes.Equal(r.KIn[:], x[:64]) || !bytes.Equal(r.KOut[:], x[64:]) {
		return nil, errors.New("K_in/K_out projection mismatch")
	}
	add("fixed KAT hex (9 outputs) and K_raw=ss1||ss2")
	doc, err := FixedKATDocument()
	if err != nil {
		return nil, fmt.Errorf("KAT document: %w", err)
	}
	if doc.CoreSHA256 != fixedExpectedCoreSHA256 {
		return nil, fmt.Errorf("core SHA-256 mismatch: got %s", doc.CoreSHA256)
	}
	add("fixed core SHA-256")

	// Positive tag verification and Open round trip.
	if !VerifyTag(r.Keys.KTag[:], ctx, nonce, r.C[:], r.T[:]) {
		return nil, errors.New("valid tag was rejected")
	}
	opened, kIn, kOut, err := Open(ss1, ss2, ctx, nonce, r.C[:], r.T[:])
	if err != nil || !bytes.Equal(opened, x) || kIn != r.KIn || kOut != r.KOut {
		return nil, fmt.Errorf("Open round trip failed: %v", err)
	}
	add("valid tag and Open round trip")

	// Flip one bit in C, leaving T untouched: both the direct verifier and Open
	// must reject, and Open must not return X or K_in/K_out on failure.
	badC := append([]byte(nil), r.C[:]...)
	badC[0] ^= 0x01
	if VerifyTag(r.Keys.KTag[:], ctx, nonce, badC, r.T[:]) {
		return nil, errors.New("modified C was accepted")
	}
	if badX, badIn, badOut, err := Open(ss1, ss2, ctx, nonce, badC, r.T[:]); !errors.Is(err, ErrTagMismatch) ||
		badX != nil || badIn != ([64]byte{}) || badOut != ([64]byte{}) {
		return nil, fmt.Errorf("Open modified-C rejection failed: %v", err)
	}
	add("modified C rejected by VerifyTag and Open; no X/K_in/K_out returned")

	// Flip one bit in T while C stays fixed.
	badTag := append([]byte(nil), r.T[:]...)
	badTag[63] ^= 0x80
	if VerifyTag(r.Keys.KTag[:], ctx, nonce, r.C[:], badTag) {
		return nil, errors.New("modified tag was accepted")
	}
	if badX, _, _, err := Open(ss1, ss2, ctx, nonce, r.C[:], badTag); !errors.Is(err, ErrTagMismatch) || badX != nil {
		return nil, fmt.Errorf("Open modified-tag rejection failed: %v", err)
	}
	add("modified T rejected by VerifyTag and Open; no X returned")

	// Different ctx (same ss/nonce/X): all three subkeys and Pad/C/T must change.
	ctx2 := append([]byte(nil), ctx...)
	ctx2[len(ctx2)-1] ^= 0x01
	rCtx2, err := SealX(ss1, ss2, ctx2, nonce, x)
	if err != nil {
		return nil, err
	}
	if r.Keys.KPad == rCtx2.Keys.KPad || r.Keys.KTag == rCtx2.Keys.KTag || r.Keys.KAK == rCtx2.Keys.KAK ||
		r.Pad == rCtx2.Pad || r.C == rCtx2.C || r.T == rCtx2.T {
		return nil, errors.New("different ctx did not separate all derived outputs")
	}
	if VerifyTag(rCtx2.Keys.KTag[:], ctx, nonce, rCtx2.C[:], rCtx2.T[:]) ||
		VerifyTag(r.Keys.KTag[:], ctx2, nonce, r.C[:], r.T[:]) {
		return nil, errors.New("ctx substitution was accepted")
	}
	add("different ctx changes K_pad/K_tag/K_ak/Pad/C/T and rejects cross-ctx tags")

	// Different nonce (same ss/ctx/X): subkeys stay the same; Pad/C/T must change.
	nonce2 := append([]byte(nil), nonce...)
	nonce2[len(nonce2)-1] ^= 0x01
	rNonce2, err := SealX(ss1, ss2, ctx, nonce2, x)
	if err != nil {
		return nil, err
	}
	if r.Keys != rNonce2.Keys || r.Pad == rNonce2.Pad || r.C == rNonce2.C || r.T == rNonce2.T {
		return nil, errors.New("different nonce did not keep keys fixed and change Pad/C/T")
	}
	if VerifyTag(r.Keys.KTag[:], ctx, nonce2, r.C[:], r.T[:]) ||
		VerifyTag(rNonce2.Keys.KTag[:], ctx, nonce, rNonce2.C[:], rNonce2.T[:]) {
		return nil, errors.New("nonce substitution was accepted")
	}
	add("different nonce keeps keys and changes Pad/C/T; cross-nonce tags rejected")

	// Both ss halves must contribute: changing either half changes all subkeys.
	ss1b := append([]byte(nil), ss1...)
	ss1b[0] ^= 0x01
	ss2b := append([]byte(nil), ss2...)
	ss2b[len(ss2b)-1] ^= 0x01
	for _, pair := range [][2][]byte{{ss1b, ss2}, {ss1, ss2b}} {
		rAlt, err := SealX(pair[0], pair[1], ctx, nonce, x)
		if err != nil {
			return nil, err
		}
		if rAlt.Keys.KRaw == r.Keys.KRaw || rAlt.Keys.KPad == r.Keys.KPad ||
			rAlt.Keys.KTag == r.Keys.KTag || rAlt.Keys.KAK == r.Keys.KAK {
			return nil, errors.New("one ss half did not affect all subkeys")
		}
	}
	add("changing either ss1 or ss2 changes K_raw/K_pad/K_tag/K_ak")

	// Fixed-width length checks.
	for _, tc := range []struct {
		name string
		fn   func() error
	}{
		{"ss1 length", func() error { _, err := DeriveKeys(ss1[:31], ss2, ctx); return err }},
		{"ss2 length", func() error { _, err := DeriveKeys(ss1, ss2[:31], ctx); return err }},
		{"ctx length", func() error { _, err := DeriveKeys(ss1, ss2, ctx[:33]); return err }},
		{"nonce length", func() error { _, err := Pad128(r.Keys.KPad[:], ctx, nonce[:23]); return err }},
		{"X length", func() error { _, err := SealX(ss1, ss2, ctx, nonce, x[:127]); return err }},
		{"C length", func() error { _, err := ComputeTag(r.Keys.KTag[:], ctx, nonce, r.C[:127]); return err }},
	} {
		if !errors.Is(tc.fn(), ErrInvalidLength) {
			return nil, fmt.Errorf("%s was not rejected with ErrInvalidLength", tc.name)
		}
	}
	if VerifyTag(r.Keys.KTag[:], ctx, nonce, r.C[:], r.T[:63]) {
		return nil, errors.New("short tag was accepted")
	}
	if _, _, _, err := Open(ss1, ss2, ctx, nonce, r.C[:127], r.T[:]); !errors.Is(err, ErrInvalidLength) {
		return nil, errors.New("short C was not rejected by Open")
	}
	add("invalid ss/ctx/nonce/X/C/tag lengths rejected")

	return checks, nil
}

func join64(a, b []byte) [64]byte {
	var out [64]byte
	copy(out[:32], a)
	copy(out[32:], b)
	return out
}
