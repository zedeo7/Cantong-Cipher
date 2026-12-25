package argoseal

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"testing"
)

type t1VectorFile struct {
	Schema  string `json:"schema"`
	Vectors []struct {
		Name              string `json:"name"`
		Format            string `json:"format"`
		Experimental      bool   `json:"experimental"`
		SuiteID           uint16 `json:"suite_id"`
		KDFID             uint16 `json:"kdf_id"`
		Version           uint16 `json:"version"`
		TransformID       uint8  `json:"transform_id"`
		HeaderLen         uint32 `json:"header_len"`
		ChunkSize         uint32 `json:"chunk_size"`
		MemoryKiB         uint32 `json:"memory_kib"`
		Time              uint32 `json:"time"`
		Threads           uint8  `json:"threads"`
		ROMRounds         uint16 `json:"rom_rounds"`
		KCTXHex           string `json:"kctx_hex"`
		HeaderTemplateHex string `json:"header_template_hex"`
		Outputs           struct {
			P0  string `json:"p0_hex"`
			T   string `json:"t_hex"`
			P1  string `json:"p1_hex"`
			A   string `json:"argon2_output_hex"`
			KEK string `json:"kek_hex"`
		} `json:"outputs"`
	} `json:"vectors"`
}

func TestT1KDFVectorsJSONAndHardcodedConstants(t *testing.T) {
	data, err := os.ReadFile("docs/vectors-t1.json")
	if err != nil {
		t.Fatal(err)
	}
	var vf t1VectorFile
	if err := json.Unmarshal(data, &vf); err != nil {
		t.Fatal(err)
	}
	if vf.Schema != "argoseal-t1-kat-1" || len(vf.Vectors) != 2 {
		t.Fatalf("unexpected vector file: schema=%q count=%d", vf.Schema, len(vf.Vectors))
	}
	pass := []byte(katPassword)
	for i, v := range vf.Vectors {
		wantSuite := uint16(T1Suite)
		wantP0, wantP1, wantA, wantKEK := t1KatT1P0Hex, t1KatT1P1Hex, t1KatT1AHex, t1KatT1KEKHex
		if i == 1 {
			wantSuite = T1XSuite
			wantP0, wantP1, wantA, wantKEK = t1KatT1XP0Hex, t1KatT1XP1Hex, t1KatT1XAHex, t1KatT1XKEKHex
		}
		if v.SuiteID != wantSuite || v.KDFID != T1KDF || v.Version != T1Version || v.HeaderLen != T1HeaderSize || v.ChunkSize != ChunkSize {
			t.Errorf("vector %d identifiers mismatch: %+v", i, v)
		}
		if v.Outputs.P0 != wantP0 || v.Outputs.P1 != wantP1 || v.Outputs.A != wantA || v.Outputs.KEK != wantKEK {
			t.Errorf("vector %d outputs disagree with selftest hardcoded constants", i)
		}
		h := t1KatHeader(v.SuiteID)
		if h.TransformID != v.TransformID || h.Params != (Params{MemoryKiB: v.MemoryKiB, Time: v.Time, Threads: v.Threads, ROMRounds: v.ROMRounds}) {
			t.Errorf("vector %d header inputs mismatch", i)
		}
		kc, err := t1KCTX(h)
		if err != nil {
			t.Fatal(err)
		}
		if hex.EncodeToString(kc[:]) != v.KCTXHex {
			t.Errorf("vector %d KCTX mismatch", i)
		}
		template, err := marshalT1Header(h)
		if err != nil {
			t.Fatal(err)
		}
		if got := hex.EncodeToString(template[:]); got != v.HeaderTemplateHex {
			t.Errorf("vector %d header template mismatch", i)
		}
		pw, err := normalizePassphrase(pass, true)
		if err != nil {
			t.Fatal(err)
		}
		tr, err := deriveT1KDF(pw, []byte(katKeyfile), true, kc, h.Salt, h.Params)
		zero(pw)
		if err != nil {
			clearT1Trace(&tr)
			t.Fatal(err)
		}
		if got := hex.EncodeToString(tr.P0[:]); got != v.Outputs.P0 {
			t.Errorf("vector %d P0 mismatch", i)
		}
		if got := hex.EncodeToString(tr.T); got != v.Outputs.T {
			t.Errorf("vector %d T mismatch", i)
		}
		if got := hex.EncodeToString(tr.P1[:]); got != v.Outputs.P1 {
			t.Errorf("vector %d P1 mismatch", i)
		}
		if got := hex.EncodeToString(tr.A[:]); got != v.Outputs.A {
			t.Errorf("vector %d A mismatch", i)
		}
		if got := hex.EncodeToString(tr.KEK[:]); got != v.Outputs.KEK {
			t.Errorf("vector %d KEK mismatch", i)
		}
		clearT1Trace(&tr)
	}
	if vf.Vectors[0].Outputs.KEK == vf.Vectors[1].Outputs.KEK {
		t.Error("T1 and T1X KEK domains unexpectedly collided")
	}
}

func TestT1HeaderFieldAndCombinationRejection(t *testing.T) {
	valid, err := marshalT1Header(t1KatHeader(T1Suite))
	if err != nil {
		t.Fatal(err)
	}
	// Structural fixed fields/identifiers: changing any must reject at parse.
	mods := []struct {
		name string
		off  int
		val  byte
	}{
		{"magic", 0, 'X'}, {"version high", 8, 1}, {"version low", 9, 3},
		{"suite high", 10, 3}, {"suite low", 11, 4}, {"kdf high", 12, 1},
		{"flags", 14, 1}, {"payload_kind", 16, 3}, {"transform_id", 17, 1},
		{"header_len", 18, 135}, {"chunk_size", 22, 1}, {"reserved1", 35, 1},
		{"rom_rounds too low", 37, 0}, {"rom_rounds too high", 36, 1},
		{"memory too low", 29, 0}, {"time zero", 33, 0},
		{"threads zero", 34, 0}, {"memory over hard max", 26, 1},
	}
	for _, tc := range mods {
		bad := valid
		bad[tc.off] = tc.val
		if _, err := parseT1HeaderBytes(bad[:]); err == nil {
			t.Errorf("%s: parse accepted modified header", tc.name)
		}
	}
	// Pairing the two valid (suite, transform) pairs differently must fail.
	for _, tc := range []struct {
		name      string
		suite     uint16
		transform uint8
	}{
		{"suite 2 transform 1", T1Suite, T1TransformT64},
		{"suite 3 transform 0", T1XSuite, T1TransformNone},
		{"suite 1", 1, T1TransformNone}, {"suite 4", 4, T1TransformT64},
		{"transform 2", T1Suite, 2},
	} {
		h := t1KatHeader(T1Suite)
		h.Suite, h.TransformID = tc.suite, tc.transform
		if _, err := marshalT1Header(h); err == nil {
			t.Errorf("%s: marshal accepted invalid combination", tc.name)
		}
		bad := valid
		bad[10], bad[11] = byte(tc.suite>>8), byte(tc.suite)
		bad[17] = tc.transform
		if _, err := parseT1HeaderBytes(bad[:]); err == nil {
			t.Errorf("%s: parse accepted invalid combination", tc.name)
		}
	}
	// Salt and nonce are opaque 16-byte values at parse time; they must still
	// be authenticated, so changing every one of the 134 header bytes of a real
	// archive must make T1Open fail.
	pass := []byte("ArgoSeal T1 header mutation passphrase")
	var sealed bytes.Buffer
	if _, err := T1Seal(&sealed, bytes.NewReader([]byte("header auth test")), pass, nil, &T1SealOptions{Params: selftestParams()}); err != nil {
		t.Fatal(err)
	}
	for off := 0; off < T1HeaderSize; off++ {
		bad := append([]byte(nil), sealed.Bytes()...)
		bad[off] ^= 0x01
		var out bytes.Buffer
		_, err := T1Open(&out, bytes.NewReader(bad), pass, nil, nil)
		if err == nil {
			t.Errorf("T1Open accepted header byte %d mutation", off)
		}
		if out.Len() != 0 {
			t.Errorf("T1Open released plaintext for header byte %d mutation", off)
		}
	}

	var xsealed bytes.Buffer
	if _, err := T1XSeal(&xsealed, bytes.NewReader([]byte("T1X header auth test")), pass, nil, &T1SealOptions{Params: selftestParams()}); err != nil {
		t.Fatal(err)
	}
	for off := 0; off < T1HeaderSize; off++ {
		bad := append([]byte(nil), xsealed.Bytes()...)
		bad[off] ^= 0x01
		var out bytes.Buffer
		_, err := T1XOpen(&out, bytes.NewReader(bad), pass, nil, nil)
		if err == nil {
			t.Errorf("T1XOpen accepted header byte %d mutation", off)
		}
		if out.Len() != 0 {
			t.Errorf("T1XOpen released plaintext for header byte %d mutation", off)
		}
	}
}

func TestA1T1T1XCrossSuiteRejection(t *testing.T) {
	pass := []byte("ArgoSeal cross-suite test passphrase")
	plain := []byte("same plaintext is still a different protocol domain")
	var a1, t1buf, xbuf bytes.Buffer
	if _, err := Seal(&a1, bytes.NewReader(plain), pass, nil, &SealOptions{Params: selftestParams()}); err != nil {
		t.Fatal(err)
	}
	if _, err := T1Seal(&t1buf, bytes.NewReader(plain), pass, nil, &T1SealOptions{Params: selftestParams()}); err != nil {
		t.Fatal(err)
	}
	if _, err := T1XSeal(&xbuf, bytes.NewReader(plain), pass, nil, &T1SealOptions{Params: selftestParams()}); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		data []byte
	}{
		{"A1", a1.Bytes()}, {"T1", t1buf.Bytes()}, {"T1X", xbuf.Bytes()},
	} {
		if !bytes.HasPrefix(tc.data, []byte("ARGSEAL1")) && !bytes.HasPrefix(tc.data, t1Magic) {
			t.Fatalf("%s has no known magic", tc.name)
		}
	}
	var out bytes.Buffer
	if _, err := T1Open(&out, bytes.NewReader(a1.Bytes()), pass, nil, nil); !errors.Is(err, ErrUnsupported) {
		t.Errorf("T1Open(A1): %v, want ErrUnsupported", err)
	}
	if _, err := T1XOpen(&out, bytes.NewReader(a1.Bytes()), pass, nil, nil); !errors.Is(err, ErrUnsupported) {
		t.Errorf("T1XOpen(A1): %v, want ErrUnsupported", err)
	}
	if _, err := T1Open(&out, bytes.NewReader(xbuf.Bytes()), pass, nil, nil); !errors.Is(err, ErrUnsupported) {
		t.Errorf("T1Open(T1X): %v, want ErrUnsupported", err)
	}
	if _, err := T1XOpen(&out, bytes.NewReader(t1buf.Bytes()), pass, nil, nil); !errors.Is(err, ErrUnsupported) {
		t.Errorf("T1XOpen(T1): %v, want ErrUnsupported", err)
	}
	if _, err := Open(&out, bytes.NewReader(t1buf.Bytes()), pass, nil, nil); err == nil {
		t.Error("A1 Open accepted T1")
	}
	if _, err := Open(&out, bytes.NewReader(xbuf.Bytes()), pass, nil, nil); err == nil {
		t.Error("A1 Open accepted T1X")
	}
	if _, err := Inspect(bytes.NewReader(t1buf.Bytes()), nil); err == nil {
		t.Error("A1 Inspect accepted T1")
	}
	if _, err := T1Inspect(bytes.NewReader(a1.Bytes()), nil); err == nil {
		t.Error("T1Inspect accepted A1")
	}
	ht, err := T1Inspect(bytes.NewReader(t1buf.Bytes()), nil)
	if err != nil || ht.Suite != T1Suite || ht.TransformID != T1TransformNone {
		t.Errorf("T1Inspect(T1): header=%+v err=%v", ht, err)
	}
	hx, err := T1Inspect(bytes.NewReader(xbuf.Bytes()), nil)
	if err != nil || hx.Suite != T1XSuite || hx.TransformID != T1TransformT64 {
		t.Errorf("T1Inspect(T1X): header=%+v err=%v", hx, err)
	}
	out.Reset()
	if _, err := T1Open(&out, bytes.NewReader(t1buf.Bytes()), pass, nil, nil); err != nil || !bytes.Equal(out.Bytes(), plain) {
		t.Errorf("T1Open(T1) failed: err=%v", err)
	}
	out.Reset()
	if _, err := T1XOpen(&out, bytes.NewReader(xbuf.Bytes()), pass, nil, nil); err != nil || !bytes.Equal(out.Bytes(), plain) {
		t.Errorf("T1XOpen(T1X) failed: err=%v", err)
	}
}
