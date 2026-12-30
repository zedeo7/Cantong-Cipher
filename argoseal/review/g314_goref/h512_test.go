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

func TestFixedV12KATAndCommittedVector(t *testing.T) {
	checks, err := runReferenceChecks()
	if err != nil {
		t.Fatalf("reference checks: %v", err)
	}
	for _, c := range checks {
		t.Log("PASS", c)
	}
	got, err := FixedKATDocument()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile("vectors/kat_v1_2.json")
	if err != nil {
		t.Fatalf("read committed v1.2 KAT: %v", err)
	}
	var committed katDocument
	if err := json.Unmarshal(raw, &committed); err != nil {
		t.Fatalf("committed v1.2 KAT JSON: %v", err)
	}
	if !reflect.DeepEqual(got, committed) {
		t.Fatal("committed v1.2 KAT differs from reference output")
	}
	if got.SpecVersion != "canonical-v1.2" {
		t.Fatalf("spec_version = %q", got.SpecVersion)
	}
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

func TestMatchesCanonicalV12AndV11UnchangedOutputs(t *testing.T) {
	path := filepath.Join("..", "g314_spec", "h512_kat_core_v1_2.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read canonical v1.2 core KAT %s: %v", path, err)
	}
	var shared struct {
		SpecVersion     string            `json:"spec_version"`
		Inputs          map[string]string `json:"inputs"`
		ExpectedOutputs map[string]string `json:"expected_outputs"`
	}
	if err := json.Unmarshal(raw, &shared); err != nil {
		t.Fatalf("decode canonical v1.2 KAT: %v", err)
	}
	if shared.SpecVersion != "canonical-v1.2" {
		t.Fatalf("spec_version = %q, want canonical-v1.2", shared.SpecVersion)
	}
	got, err := FixedKATDocument()
	if err != nil {
		t.Fatal(err)
	}
	inputMap := map[string]string{
		"ss1_hex": got.Inputs.SS1, "ss2_hex": got.Inputs.SS2, "ctx_hex": got.Inputs.Ctx,
		"slot_nonce_hex": got.Inputs.Nonce, "X_hex": got.Inputs.X,
	}
	outputMap := map[string]string{
		"K_raw_hex": got.Outputs.KRaw, "K_pad_hex": got.Outputs.KPad, "K_tag_hex": got.Outputs.KTag,
		"K_ak_hex": got.Outputs.KAK, "Pad_hex": got.Outputs.Pad, "C_hex": got.Outputs.C,
		"T_hex": got.Outputs.T, "K_in_hex": got.Outputs.KIn, "K_out_hex": got.Outputs.KOut,
	}
	if len(shared.Inputs) != len(inputMap) || len(shared.ExpectedOutputs) != len(outputMap) {
		t.Fatalf("canonical v1.2 KAT field count changed: inputs=%d outputs=%d", len(shared.Inputs), len(shared.ExpectedOutputs))
	}
	for name, want := range shared.Inputs {
		if inputMap[name] != want {
			t.Errorf("canonical v1.2 input %s mismatch: got %s want %s", name, inputMap[name], want)
		}
	}
	for name, want := range shared.ExpectedOutputs {
		if outputMap[name] != want {
			t.Errorf("canonical v1.2 output %s mismatch: got %s want %s", name, outputMap[name], want)
		}
	}

	// canonical v1.2 keeps the other eight outputs identical to v1.1 for the
	// same direct ctx. Read the preserved v1.1 KAT as a read-only reference.
	oldRaw, err := os.ReadFile(filepath.Join("..", "g312_spec", "h512_kat_core_v1_1.json"))
	if err != nil {
		t.Fatalf("read preserved v1.1 KAT: %v", err)
	}
	var old struct {
		SpecVersion     string            `json:"spec_version"`
		ExpectedOutputs map[string]string `json:"expected_outputs"`
	}
	if err := json.Unmarshal(oldRaw, &old); err != nil {
		t.Fatalf("decode preserved v1.1 KAT: %v", err)
	}
	if old.SpecVersion != "canonical-v1.1" {
		t.Fatalf("old spec_version = %q", old.SpecVersion)
	}
	for name, oldWant := range old.ExpectedOutputs {
		if name == "K_ak_hex" {
			if outputMap[name] == oldWant {
				t.Error("v1.2 K_ak unexpectedly equals v1.1 K_ak")
			}
			continue
		}
		if outputMap[name] != oldWant {
			t.Errorf("v1.2 changed a non-K_ak output %s: got %s want v1.1 %s", name, outputMap[name], oldWant)
		}
	}
}

func TestKAKTruncatesSHA512AndDiffersFromV11(t *testing.T) {
	// Final T2 label profile: only the AK/envelope domain label moved to /v2;
	// the four shared core KDF labels stay /v1.
	if labelAK != "ARGSEAL4/h512/ak-wrap-key/v2\x00" ||
		labelPadKey != "ARGSEAL4/h512/pad-key/v1\x00" ||
		labelTagKey != "ARGSEAL4/h512/tag-key/v1\x00" ||
		labelPad != "ARGSEAL4/h512/pad/v1\x00" ||
		labelTag != "ARGSEAL4/h512/xseed-tag/v1\x00" {
		t.Fatal("v1.2 label profile does not match final T2 spec JSON")
	}
	ss1, ss2, ctx, nonce, x := fixedKATInputs()
	r, err := SealX(ss1, ss2, ctx, nonce, x)
	if err != nil {
		t.Fatal(err)
	}
	var kraw [64]byte
	copy(kraw[:32], ss1)
	copy(kraw[32:], ss2)
	full := hmacSHA512(kraw[:], []byte(labelAK), ctx)
	if !bytes.Equal(r.Keys.KAK[:], full[:32]) {
		t.Fatal("K_ak is not the first 32 bytes of HMAC-SHA512")
	}
	if bytes.Equal(r.Keys.KAK[:], full[32:]) {
		t.Fatal("K_ak equals the discarded SHA-512 half")
	}
	old, _ := hex.DecodeString(v11ExpectedKAKHex)
	if bytes.Equal(r.Keys.KAK[:], old) {
		t.Fatal("v1.2 K_ak equals the v1.1 HMAC-SHA256 K_ak")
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
}
