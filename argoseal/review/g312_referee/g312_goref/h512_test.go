package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestFixedKATAndCommittedVector(t *testing.T) {
	checks, err := runReferenceChecks()
	if err != nil {
		t.Fatalf("reference checks: %v", err)
	}
	for _, c := range checks {
		t.Log("PASS", c)
	}
	got, err := FixedKATDocument()
	if err != nil {
		t.Fatalf("FixedKATDocument: %v", err)
	}
	raw, err := os.ReadFile("vectors/kat_v1.json")
	if err != nil {
		t.Fatalf("read committed KAT: %v", err)
	}
	var committed katDocument
	if err := json.Unmarshal(raw, &committed); err != nil {
		t.Fatalf("committed KAT JSON: %v", err)
	}
	if !reflect.DeepEqual(got, committed) {
		t.Fatalf("committed KAT differs from reference output")
	}
	// In addition to the struct comparison, check every expected fixed hex value
	// against the hard-coded independent expected map.
	outputs := map[string]string{
		"k_raw": got.Outputs.KRaw, "k_pad": got.Outputs.KPad, "k_tag": got.Outputs.KTag,
		"k_ak": got.Outputs.KAK, "pad": got.Outputs.Pad, "c": got.Outputs.C, "t": got.Outputs.T,
		"k_in": got.Outputs.KIn, "k_out": got.Outputs.KOut,
	}
	for name, want := range fixedExpectedHex {
		if outputs[name] != want {
			t.Errorf("%s hex mismatch: got %s want %s", name, outputs[name], want)
		}
		b, err := hex.DecodeString(outputs[name])
		if err != nil || sha256Hex(b) != got.OutputSHA256[name] {
			t.Errorf("%s output SHA-256 mismatch", name)
		}
	}
	if got.CoreSHA256 != fixedExpectedCoreSHA256 {
		t.Fatalf("core SHA-256 mismatch: got %s want %s", got.CoreSHA256, fixedExpectedCoreSHA256)
	}
}

func TestMatchesCanonicalV11SharedKAT(t *testing.T) {
	path := filepath.Join("..", "g312_spec", "h512_kat_core_v1_1.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read canonical v1.1 core KAT %s: %v", path, err)
	}
	var shared struct {
		SpecVersion     string            `json:"spec_version"`
		Inputs          map[string]string `json:"inputs"`
		ExpectedOutputs map[string]string `json:"expected_outputs"`
	}
	if err := json.Unmarshal(raw, &shared); err != nil {
		t.Fatalf("decode canonical KAT: %v", err)
	}
	if shared.SpecVersion != "canonical-v1.1" {
		t.Fatalf("spec_version = %q, want canonical-v1.1", shared.SpecVersion)
	}
	got, err := FixedKATDocument()
	if err != nil {
		t.Fatal(err)
	}
	inputMap := map[string]string{
		"ss1_hex": got.Inputs.SS1, "ss2_hex": got.Inputs.SS2, "ctx_hex": got.Inputs.Ctx,
		"slot_nonce_hex": got.Inputs.Nonce, "X_hex": got.Inputs.X,
	}
	for name, want := range shared.Inputs {
		if inputMap[name] != want {
			t.Errorf("canonical input %s mismatch: got %s want %s", name, inputMap[name], want)
		}
	}
	outputMap := map[string]string{
		"K_raw_hex": got.Outputs.KRaw, "K_pad_hex": got.Outputs.KPad, "K_tag_hex": got.Outputs.KTag,
		"K_ak_hex": got.Outputs.KAK, "Pad_hex": got.Outputs.Pad, "C_hex": got.Outputs.C,
		"T_hex": got.Outputs.T, "K_in_hex": got.Outputs.KIn, "K_out_hex": got.Outputs.KOut,
	}
	if len(shared.Inputs) != len(inputMap) || len(shared.ExpectedOutputs) != len(outputMap) {
		t.Fatalf("canonical KAT field count changed: inputs=%d outputs=%d", len(shared.Inputs), len(shared.ExpectedOutputs))
	}
	for name, want := range shared.ExpectedOutputs {
		if outputMap[name] != want {
			t.Errorf("canonical output %s mismatch: got %s want %s", name, outputMap[name], want)
		}
	}
}

func TestOpenRejectsModifiedCAndTagBeforeRecovery(t *testing.T) {
	ss1, ss2, ctx, nonce, x := fixedKATInputs()
	r, err := SealX(ss1, ss2, ctx, nonce, x)
	if err != nil {
		t.Fatal(err)
	}
	gotX, gotIn, gotOut, err := Open(ss1, ss2, ctx, nonce, r.C[:], r.T[:])
	if err != nil || !bytes.Equal(gotX, x) || gotIn != r.KIn || gotOut != r.KOut {
		t.Fatalf("valid Open failed: %v", err)
	}
	for _, pos := range []int{0, 1, 63, 64, 126, 127} {
		badC := append([]byte(nil), r.C[:]...)
		badC[pos] ^= 0x01
		if VerifyTag(r.Keys.KTag[:], ctx, nonce, badC, r.T[:]) {
			t.Fatalf("modified C byte %d accepted", pos)
		}
		badX, in, out, err := Open(ss1, ss2, ctx, nonce, badC, r.T[:])
		if !errors.Is(err, ErrTagMismatch) || badX != nil || in != ([64]byte{}) || out != ([64]byte{}) {
			t.Fatalf("modified C byte %d: badX=%v in=%v out=%v err=%v", pos, badX, in, out, err)
		}
	}
	for _, pos := range []int{0, 31, 32, 63} {
		badT := append([]byte(nil), r.T[:]...)
		badT[pos] ^= 0x01
		if VerifyTag(r.Keys.KTag[:], ctx, nonce, r.C[:], badT) {
			t.Fatalf("modified T byte %d accepted", pos)
		}
		badX, in, out, err := Open(ss1, ss2, ctx, nonce, r.C[:], badT)
		if !errors.Is(err, ErrTagMismatch) || badX != nil || in != ([64]byte{}) || out != ([64]byte{}) {
			t.Fatalf("modified T byte %d: badX=%v in=%v out=%v err=%v", pos, badX, in, out, err)
		}
	}
}

func TestContextAndNonceSeparation(t *testing.T) {
	ss1, ss2, ctx, nonce, x := fixedKATInputs()
	r, err := SealX(ss1, ss2, ctx, nonce, x)
	if err != nil {
		t.Fatal(err)
	}
	ctx2 := append([]byte(nil), ctx...)
	ctx2[0] ^= 0x01
	rCtx, err := SealX(ss1, ss2, ctx2, nonce, x)
	if err != nil {
		t.Fatal(err)
	}
	if r.Keys.KPad == rCtx.Keys.KPad || r.Keys.KTag == rCtx.Keys.KTag || r.Keys.KAK == rCtx.Keys.KAK {
		t.Fatal("ctx change did not change all K_pad/K_tag/K_ak")
	}
	if r.Pad == rCtx.Pad || r.C == rCtx.C || r.T == rCtx.T {
		t.Fatal("ctx change did not change Pad/C/T")
	}
	if VerifyTag(rCtx.Keys.KTag[:], ctx, nonce, rCtx.C[:], rCtx.T[:]) {
		t.Fatal("tag for ctx2 verified under ctx1")
	}
	nonce2 := append([]byte(nil), nonce...)
	nonce2[0] ^= 0x01
	rNonce, err := SealX(ss1, ss2, ctx, nonce2, x)
	if err != nil {
		t.Fatal(err)
	}
	if r.Keys != rNonce.Keys {
		t.Fatal("nonce change must not change subkeys")
	}
	if r.Pad == rNonce.Pad || r.C == rNonce.C || r.T == rNonce.T {
		t.Fatal("nonce change did not change Pad/C/T")
	}
	if VerifyTag(r.Keys.KTag[:], ctx, nonce, rNonce.C[:], rNonce.T[:]) {
		t.Fatal("tag for nonce2 verified under nonce1")
	}
}

func TestInvalidLengths(t *testing.T) {
	ss1, ss2, ctx, nonce, x := fixedKATInputs()
	r, err := SealX(ss1, ss2, ctx, nonce, x)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DeriveKeys(ss1[:31], ss2, ctx); !errors.Is(err, ErrInvalidLength) {
		t.Fatalf("short ss1: %v", err)
	}
	if _, err := DeriveKeys(ss1, ss2, append(ctx, 0)); !errors.Is(err, ErrInvalidLength) {
		t.Fatalf("long ctx: %v", err)
	}
	if _, err := Pad128(r.Keys.KPad[:], ctx, nonce[:23]); !errors.Is(err, ErrInvalidLength) {
		t.Fatalf("short nonce: %v", err)
	}
	if _, err := SealX(ss1, ss2, ctx, nonce, x[:127]); !errors.Is(err, ErrInvalidLength) {
		t.Fatalf("short X: %v", err)
	}
	if _, err := ComputeTag(r.Keys.KTag[:], ctx, nonce, r.C[:127]); !errors.Is(err, ErrInvalidLength) {
		t.Fatalf("short C: %v", err)
	}
	if VerifyTag(r.Keys.KTag[:], ctx, nonce, r.C[:], r.T[:63]) {
		t.Fatal("short tag accepted")
	}
	if _, _, _, err := Open(ss1, ss2, ctx, nonce, r.C[:127], r.T[:]); !errors.Is(err, ErrInvalidLength) {
		t.Fatalf("Open short C: %v", err)
	}
}
