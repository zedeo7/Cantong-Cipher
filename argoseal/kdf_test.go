package argoseal

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"strings"
	"testing"

	"golang.org/x/crypto/sha3"
	"golang.org/x/text/unicode/norm"
)

func TestKATHardcodedOutputs(t *testing.T) {
	if err := runKAT(); err != nil {
		t.Fatalf("frozen KAT failed: %v", err)
	}
	h := katHeader()
	kc, _ := kctx(h)
	pw, _ := normalizePassphrase([]byte(katPassword), true)
	tr1, err := deriveKDF(pw, []byte(katKeyfile), true, kc, h.Salt, h.Params)
	if err != nil {
		t.Fatal(err)
	}
	tr2, err := deriveKDF(pw, []byte(katKeyfile), true, kc, h.Salt, h.Params)
	if err != nil {
		t.Fatal(err)
	}
	// The values below are literal frozen expectations, not a second runtime
	// derivation used as the expected value.
	if hex.EncodeToString(tr1.P0[:]) != katP0Hex {
		t.Errorf("P0 mismatch")
	}
	if hex.EncodeToString(tr1.P1[:]) != katP1Hex {
		t.Errorf("P1 mismatch")
	}
	if hex.EncodeToString(tr1.A[:]) != katAHex {
		t.Errorf("Argon2id output mismatch")
	}
	if hex.EncodeToString(tr1.KEK[:]) != "355ffa1c562bfa16832bb627052779fd8bd198cea73087d338655ee70ea09b1c" {
		t.Errorf("KEK mismatch: %x", tr1.KEK)
	}
	if tr1 != tr2 {
		t.Errorf("same KAT input produced different outputs on a second derivation")
	}
	clearTrace(&tr1)
	clearTrace(&tr2)
	if len(katAHex) != 64 || len(katP0Hex) != 128 || len(katP1Hex) != 128 || len(katKEKHex) != 64 {
		t.Errorf("unexpected frozen KAT output lengths")
	}
}

func TestVectorsJSONMatchesHardcodedKAT(t *testing.T) {
	data, err := os.ReadFile("docs/vectors.json")
	if err != nil {
		t.Fatalf("read docs/vectors.json: %v", err)
	}
	var doc struct {
		Schema      string `json:"schema"`
		Password    string `json:"password"`
		PasswordHex string `json:"password_nfc_hex"`
		KeyfileHex  string `json:"keyfile_hex"`
		FlagByte    int    `json:"flag_byte"`
		KCTXHex     string `json:"kctx_hex"`
		HeaderHex   string `json:"header_template_hex"`
		Format      struct {
			Version     uint16 `json:"version"`
			SuiteID     uint16 `json:"suite_id"`
			KDFID       uint16 `json:"kdf_id"`
			Flags       uint16 `json:"flags"`
			PayloadKind uint8  `json:"payload_kind"`
			HeaderLen   uint32 `json:"header_len"`
			ChunkSize   uint32 `json:"chunk_size"`
			MemoryKiB   uint32 `json:"memory_kib"`
			Time        uint32 `json:"time"`
			Threads     uint8  `json:"threads"`
			ROMRounds   uint16 `json:"rom_rounds"`
			SaltHex     string `json:"salt_hex"`
			NonceHex    string `json:"nonce_prefix_hex"`
		} `json:"format"`
		Outputs struct {
			P0Hex  string `json:"p0_hex"`
			P1Hex  string `json:"p1_hex"`
			AHex   string `json:"argon2_output_hex"`
			KEKHex string `json:"kek_hex"`
		} `json:"outputs"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatalf("vectors.json is not valid JSON: %v", err)
	}
	if doc.Schema != "argoseal-v1-kat-1" || doc.Password != katPassword || doc.KeyfileHex != hex.EncodeToString([]byte(katKeyfile)) {
		t.Errorf("vectors.json inputs do not match hardcoded KAT inputs")
	}
	keyfile, _ := hex.DecodeString(doc.KeyfileHex)
	if string(keyfile) != katKeyfile {
		t.Errorf("vectors.json keyfile_hex decodes to %q", keyfile)
	}
	if doc.KCTXHex != katKCTXHex || doc.PasswordHex != hex.EncodeToString([]byte(katPassword)) || doc.FlagByte != 1 {
		t.Errorf("vectors.json KCTX/password/flag fields do not match hardcoded KAT")
	}
	wantFormat := katHeader()
	if doc.Format.Version != 1 || doc.Format.SuiteID != 1 || doc.Format.KDFID != 1 || doc.Format.Flags != 0 ||
		doc.Format.PayloadKind != KindOpaque || doc.Format.HeaderLen != HeaderSize || doc.Format.ChunkSize != ChunkSize ||
		doc.Format.MemoryKiB != wantFormat.Params.MemoryKiB || doc.Format.Time != wantFormat.Params.Time ||
		doc.Format.Threads != wantFormat.Params.Threads || doc.Format.ROMRounds != wantFormat.Params.ROMRounds ||
		doc.Format.SaltHex != "000102030405060708090a0b0c0d0e0f" || doc.Format.NonceHex != "101112131415161718191a1b1c1d1e1f" {
		t.Errorf("vectors.json format fields do not match the hardcoded KAT header")
	}
	if doc.Outputs.P0Hex != katP0Hex || doc.Outputs.P1Hex != katP1Hex || doc.Outputs.AHex != katAHex || doc.Outputs.KEKHex != katKEKHex {
		t.Errorf("vectors.json outputs differ from the hardcoded frozen outputs")
	}
	raw, err := hex.DecodeString(doc.HeaderHex)
	if err != nil || len(raw) != HeaderSize {
		t.Fatalf("vectors.json header_template_hex invalid: %v (len %d)", err, len(raw))
	}
	if _, err := parseHeaderBytes(raw); err != nil {
		t.Errorf("vectors.json header template does not parse: %v", err)
	}
	if !bytes.Equal(raw[:54], mustHex(t, katKCTXHex)) {
		t.Errorf("vectors.json header template KCTX differs from kctx_hex")
	}
	// The nonce prefix is part of the displayed header template but not KCTX.
	if !bytes.Equal(raw[54:70], mustHex(t, "101112131415161718191a1b1c1d1e1f")) {
		t.Errorf("vectors.json header template nonce prefix is wrong")
	}
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestPassphraseNormalization(t *testing.T) {
	// U+00E9 (NFC) and e + U+0301 (NFD) are the same passphrase.
	nfc := []byte("Caf\u00e9 archive passphrase \u00e9\u00e9")
	nfd := []byte("Cafe\u0301 archive passphrase e\u0301e\u0301")
	if !norm.NFC.IsNormal(nfc) || norm.NFC.IsNormal(nfd) {
		t.Fatalf("test inputs are not NFC/NFD as expected")
	}
	a := mustSeal(t, []byte("nfc/nfd equivalent"), nfc, nil, testSealOpts())
	if out, err := tryOpen(a, nfd, nil, nil); err != nil || string(out) != "nfc/nfd equivalent" {
		t.Errorf("NFD form of the same passphrase failed to open: out=%q err=%v", out, err)
	}
	b := mustSeal(t, []byte("nfd archive"), nfd, nil, testSealOpts())
	if out, err := tryOpen(b, nfc, nil, nil); err != nil || string(out) != "nfd archive" {
		t.Errorf("NFC form failed to open archive sealed with NFD: out=%q err=%v", out, err)
	}

	// No trimming, case folding, or compatibility normalization.
	spaced := []byte("  spaced passphrase with edge blanks  ")
	trimmed := []byte("spaced passphrase with edge blanks")
	c := mustSeal(t, []byte("spaces matter"), spaced, nil, testSealOpts())
	if _, err := tryOpen(c, trimmed, nil, nil); !errors.Is(err, ErrAuthentication) {
		t.Errorf("trimmed passphrase authenticated: %v", err)
	}
	upper := []byte("ARGO-SEAL-CASE-PASSPHRASE")
	lower := []byte("argo-seal-case-passphrase")
	if _, err := tryOpen(mustSeal(t, []byte("case"), upper, nil, testSealOpts()), lower, nil, nil); !errors.Is(err, ErrAuthentication) {
		t.Errorf("case-folded passphrase authenticated: %v", err)
	}
	fullwidth := []byte("\uff21\uff22\uff23\uff24\uff25\uff26\uff27\uff28\uff29\uff2a\uff2b\uff2c")
	if _, err := normalizePassphrase(fullwidth, true); err != nil {
		t.Errorf("valid fullwidth passphrase rejected: %v", err)
	}

	// Invalid input classes for new encryption and decryption.
	for _, bad := range [][]byte{
		nil,
		{},
		{0xff, 0xfe},
		bytes.Repeat([]byte{'a'}, maxPassphraseBytes+1),
		bytes.Repeat([]byte{'a'}, maxNormalizedPassBytes+1),
	} {
		if _, err := normalizePassphrase(bad, true); !errors.Is(err, ErrInvalidArgument) {
			t.Errorf("encryption normalization accepted bad passphrase of length %d: %v", len(bad), err)
		}
		if _, err := normalizePassphrase(bad, false); !errors.Is(err, ErrInvalidArgument) {
			t.Errorf("decryption normalization accepted bad passphrase of length %d: %v", len(bad), err)
		}
	}
	// New encryption requires 12 code points; decryption accepts any non-empty
	// passphrase. Multi-byte code points count as one each.
	short := []byte("short pass")
	if _, err := normalizePassphrase(short, true); !errors.Is(err, ErrInvalidArgument) {
		t.Errorf("11-rune passphrase accepted for encryption: %v", err)
	}
	if _, err := normalizePassphrase(short, false); err != nil {
		t.Errorf("short passphrase rejected for decryption: %v", err)
	}
	elevenMultiByte := []byte(strings.Repeat("\u00e9", 11))
	if _, err := normalizePassphrase(elevenMultiByte, true); !errors.Is(err, ErrInvalidArgument) {
		t.Errorf("11 multi-byte code points accepted for encryption: %v", err)
	}
	twelveMultiByte := []byte(strings.Repeat("\u00e9", 12))
	if _, err := normalizePassphrase(twelveMultiByte, true); err != nil {
		t.Errorf("12 multi-byte code points rejected for encryption: %v", err)
	}
	if _, err := Seal(&bytes.Buffer{}, bytes.NewReader(nil), short, nil, testSealOpts()); !errors.Is(err, ErrInvalidArgument) {
		t.Errorf("Seal accepted an 11-rune passphrase: %v", err)
	}

	// normalizePassphrase must never return a slice aliasing the caller's input:
	// the writer wipes its normalized copy after deriving the key.
	original := []byte("caller-owned passphrase buffer")
	before := cloneBytes(original)
	got, err := normalizePassphrase(original, true)
	if err != nil {
		t.Fatal(err)
	}
	zero(got)
	if !bytes.Equal(original, before) {
		t.Errorf("wiping normalized passphrase mutated the caller's buffer")
	}
}

func TestKeyfileHandling(t *testing.T) {
	if present, err := keyfileState(nil); err != nil || present {
		t.Errorf("nil keyfile: present=%v err=%v; want absent", present, err)
	}
	if _, err := keyfileState([]byte{}); !errors.Is(err, ErrInvalidArgument) {
		t.Errorf("explicit empty keyfile error = %v, want ErrInvalidArgument", err)
	}
	if _, err := keyfileState(make([]byte, maxKeyfileBytes+1)); !errors.Is(err, ErrInvalidArgument) {
		t.Errorf("oversized keyfile error = %v, want ErrInvalidArgument", err)
	}
	if present, err := keyfileState([]byte{0}); err != nil || !present {
		t.Errorf("one-byte keyfile: present=%v err=%v", present, err)
	}

	// Keyfile bytes are raw: trailing LF/NUL are significant.
	keyA := []byte("raw keyfile bytes\n\x00")
	keyB := []byte("raw keyfile bytes\n\x00\n")
	plain := []byte("keyfile-bound plaintext")
	arc := mustSeal(t, plain, []byte(unitPass), keyA, testSealOpts())
	if out, err := tryOpen(arc, []byte(unitPass), keyA, nil); err != nil || !bytes.Equal(out, plain) {
		t.Errorf("correct keyfile failed: out=%q err=%v", out, err)
	}
	for name, key := range map[string][]byte{
		"nil/missing": nil,
		"wrong":       keyB,
		"empty":       {},
		"appended LF": keyB,
	} {
		_, err := tryOpen(arc, []byte(unitPass), key, nil)
		if name == "empty" {
			// Passing a non-nil empty slice is an invalid explicit keyfile, not
			// an absent one.
			if !errors.Is(err, ErrInvalidArgument) {
				t.Errorf("explicit empty keyfile open error = %v, want ErrInvalidArgument", err)
			}
			continue
		}
		if !errors.Is(err, ErrAuthentication) {
			t.Errorf("%s keyfile error = %v, want ErrAuthentication", name, err)
		}
	}
	// Extra keyfile supplied for an archive created without one is a different
	// credential and must fail authentication.
	noKey := mustSeal(t, plain, []byte(unitPass), nil, testSealOpts())
	if _, err := tryOpen(noKey, []byte(unitPass), keyA, nil); !errors.Is(err, ErrAuthentication) {
		t.Errorf("extra keyfile on unkeyed archive error = %v, want ErrAuthentication", err)
	}
	// Passing a read-only view of the keyfile does not let Seal/Open mutate it.
	keyCopy := cloneBytes(keyA)
	if _, err := tryOpen(arc, []byte(unitPass), keyCopy, nil); err != nil || !bytes.Equal(keyCopy, keyA) {
		t.Errorf("Open mutated caller keyfile buffer (err=%v)", err)
	}

	// Absent vs present keyfile domain separation in the derived KEK.
	h := katHeader()
	kc, _ := kctx(h)
	pw, _ := normalizePassphrase([]byte(unitPass), false)
	trNoKey, err := deriveKDF(pw, nil, false, kc, h.Salt, h.Params)
	if err != nil {
		t.Fatal(err)
	}
	trKey, err := deriveKDF(pw, []byte("some key"), true, kc, h.Salt, h.Params)
	if err != nil {
		t.Fatal(err)
	}
	if trNoKey.KEK == trKey.KEK || trNoKey.P0 == trKey.P0 {
		t.Errorf("presence flag did not separate keyed and unkeyed derivations")
	}
}

func TestPublicROMIsStableFourMiB(t *testing.T) {
	a := publicROM()
	b := publicROM()
	if a != b || len(a) != 4<<20 {
		t.Fatalf("public ROM is not a stable 4 MiB cache")
	}
	// Spot-check the beginning and end of ROM against an independent SHAKE256
	// expansion of the frozen public label.
	shake := sha3.NewShake256()
	_, _ = shake.Write([]byte("ARGSEAL1/public-rom/v1\x00"))
	expected := make([]byte, 4<<20)
	if _, err := io.ReadFull(shake, expected); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(a[:], expected) {
		t.Fatalf("cached public ROM differs from SHAKE256(label) prefix")
	}
}
