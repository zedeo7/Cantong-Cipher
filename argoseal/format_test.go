package argoseal

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"testing"
)

func completeHeaderForTest() Header {
	h := newHeader(Params{MemoryKiB: 65536, Time: 3, Threads: 2, ROMRounds: 64}, KindTar)
	for i := range h.Salt {
		h.Salt[i] = byte(i + 1)
	}
	for i := range h.NoncePrefix {
		h.NoncePrefix[i] = byte(0xa0 + i)
	}
	for i := range h.WrappedDEK {
		h.WrappedDEK[i] = byte(0x40 + i)
	}
	for i := range h.HeaderTag {
		h.HeaderTag[i] = byte(0xc0 + i)
	}
	return h
}

func TestHeaderLayoutAndRoundTrip(t *testing.T) {
	h := completeHeaderForTest()
	raw, err := marshalHeader(h)
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) != HeaderSize {
		t.Fatalf("header length = %d, want %d", len(raw), HeaderSize)
	}
	checks := []struct {
		name string
		off  int
		want []byte
	}{
		{"magic", 0, []byte("ARGSEAL1")},
		{"version", 8, []byte{0, 1}},
		{"suite", 10, []byte{0, 1}},
		{"kdf", 12, []byte{0, 1}},
		{"flags", 14, []byte{0, 0}},
		{"payload_kind", 16, []byte{2}},
		{"reserved0", 17, []byte{0}},
		{"header_len", 18, []byte{0, 0, 0, 134}},
		{"chunk_size", 22, []byte{0, 0x10, 0, 0}},
		{"memory_kib", 26, []byte{0, 1, 0, 0}},
		{"time", 30, []byte{0, 0, 0, 3}},
		{"threads", 34, []byte{2}},
		{"reserved1", 35, []byte{0}},
		{"rom_rounds", 36, []byte{0, 64}},
		{"salt", 38, h.Salt[:]},
		{"nonce_prefix", 54, h.NoncePrefix[:]},
		{"wrapped_dek", 70, h.WrappedDEK[:]},
		{"header_tag", 118, h.HeaderTag[:]},
	}
	for _, c := range checks {
		if got := raw[c.off : c.off+len(c.want)]; !bytes.Equal(got, c.want) {
			t.Errorf("%s at offset %d = %x, want %x", c.name, c.off, got, c.want)
		}
	}
	parsed, err := parseHeaderBytes(raw[:])
	if err != nil {
		t.Fatalf("parse own header: %v", err)
	}
	if parsed != h {
		t.Fatalf("parsed header differs:\n got %+v\nwant %+v", parsed, h)
	}
	kc, err := kctx(h)
	if err != nil {
		t.Fatal(err)
	}
	if len(kc) != 54 || !bytes.Equal(kc[:], raw[:54]) {
		t.Fatalf("KCTX is not header[0:54]")
	}
	hh, err := headerHash(h)
	if err != nil {
		t.Fatal(err)
	}
	wantHash := sha256.Sum256(raw[:])
	if hh != wantHash {
		t.Fatalf("H is not SHA-256 of the complete header")
	}
	if labelEOF[len(labelEOF)-1] != 0 || len(labelEOF) != 16 {
		t.Fatalf("L_EOF must be exactly 16 bytes including trailing NUL; got %d", len(labelEOF))
	}
	for name, label := range map[string][]byte{
		"L_PRE": labelPre, "L_KF": labelKF, "L_ROM": labelROM, "L_RSEL": labelRSel,
		"L_RMIX": labelRMix, "L_KEK": labelKEK, "L_WRAP": labelWrap, "L_HEADER": labelHeader,
		"L_CHUNK": labelChunk, "L_FOOTER": labelFooter, "L_EOF": labelEOF,
	} {
		if len(label) == 0 || label[len(label)-1] != 0 {
			t.Errorf("%s does not end in a NUL byte", name)
		}
	}
}

func TestHeaderFieldValidation(t *testing.T) {
	base := completeHeaderForTest()
	valid, err := marshalHeader(base)
	if err != nil {
		t.Fatal(err)
	}
	patch := func(off int, values ...byte) []byte {
		r := cloneBytes(valid[:])
		copy(r[off:], values)
		return r
	}
	p16 := func(off int, v uint16) []byte {
		var b [2]byte
		binary.BigEndian.PutUint16(b[:], v)
		return patch(off, b[:]...)
	}
	p32 := func(off int, v uint32) []byte {
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], v)
		return patch(off, b[:]...)
	}
	cases := []struct {
		name string
		raw  []byte
		want error
	}{
		{"short header", bytes.Repeat([]byte{0}, 133), ErrTruncated},
		{"long header", bytes.Repeat([]byte{0}, 135), ErrFormat},
		{"bad magic", patch(0, valid[0]^1), ErrFormat},
		{"unsupported version", p16(8, 2), ErrUnsupported},
		{"unsupported suite", p16(10, 2), ErrUnsupported},
		{"unsupported kdf", p16(12, 2), ErrUnsupported},
		{"nonzero flags", p16(14, 1), ErrFormat},
		{"unsupported payload kind", patch(16, 3), ErrUnsupported},
		{"zero payload kind", patch(16, 0), ErrUnsupported},
		{"bad header length", p32(18, 135), ErrFormat},
		{"bad chunk size", p32(22, ChunkSize-1), ErrFormat},
		{"memory below minimum", p32(26, 63), ErrFormat},
		{"memory below 8p", func() []byte { r := p16(34, 9); copy(r[26:30], []byte{0, 0, 0, 64}); return r }(), ErrFormat},
		{"memory above hard maximum", p32(26, hardMaxMemoryKiB+1), ErrFormat},
		{"time zero", p32(30, 0), ErrFormat},
		{"time too high", p32(30, 65), ErrFormat},
		{"threads zero", patch(34, 0), ErrFormat},
		{"threads too high", patch(34, 17), ErrFormat},
		{"rom rounds below minimum", func() []byte { r := p16(36, 7); r[34] = 1; return r }(), ErrFormat},
		{"rom rounds above maximum", func() []byte { r := p16(36, 257); r[34] = 1; return r }(), ErrFormat},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := parseHeaderBytes(tc.raw)
			if !errors.Is(err, tc.want) {
				t.Fatalf("error = %v, want %v", err, tc.want)
			}
		})
	}
	// Every reserved bit is rejected even when the rest of the header is valid.
	for _, off := range []int{17, 35} {
		r := patch(off, 0x80)
		if _, err := parseHeaderBytes(r); !errors.Is(err, ErrFormat) {
			t.Errorf("reserved byte %d: error = %v, want ErrFormat", off, err)
		}
	}
	// m is allowed to be non-power-of-two and values all the way up to 4 GiB
	// parse successfully; the local limit is a separate check.
	for _, m := range []uint32{65, 65537, 3 << 20, hardMaxMemoryKiB} {
		h := base
		h.Params.MemoryKiB = m
		raw, err := marshalHeader(h)
		if err != nil {
			t.Errorf("m=%d: marshal error %v", m, err)
			continue
		}
		if _, err := parseHeaderBytes(raw[:]); err != nil {
			t.Errorf("m=%d: parse error %v", m, err)
		}
	}
}

func TestProfilesAndLimits(t *testing.T) {
	cases := []struct {
		name string
		want Params
	}{
		{"fast", Params{MemoryKiB: 64 << 10, Time: 2, Threads: 1, ROMRounds: 32}},
		{"balanced", Params{MemoryKiB: 256 << 10, Time: 3, Threads: 2, ROMRounds: 64}},
		{"paranoid", Params{MemoryKiB: 1024 << 10, Time: 4, Threads: 4, ROMRounds: 128}},
	}
	for _, tc := range cases {
		got, err := ProfileParams(tc.name)
		if err != nil || got != tc.want {
			t.Errorf("ProfileParams(%q) = %+v, %v; want %+v", tc.name, got, err, tc.want)
		}
	}
	if DefaultParams() != cases[1].want {
		t.Errorf("DefaultParams = %+v, want balanced", DefaultParams())
	}
	if _, err := ProfileParams("turbo"); !errors.Is(err, ErrInvalidArgument) {
		t.Errorf("ProfileParams(turbo) error = %v, want ErrInvalidArgument", err)
	}
	d := DefaultLimits()
	if d.MaxMemoryKiB != 2<<20 || d.MaxTime != 24 || d.MaxThreads != 8 || d.MaxROMRounds != 256 {
		t.Errorf("unexpected DefaultLimits: %+v", d)
	}
	// Zero fields use the defaults, and limits alone can only tighten them.
	def := testParams() // 64 KiB, t=1, p=1, rom=8
	if err := checkLimits(def, nil); err != nil {
		t.Errorf("default limits rejected test params: %v", err)
	}
	if err := checkLimits(def, &Limits{}); err != nil {
		t.Errorf("zero Limits rejected test params: %v", err)
	}
	for _, lim := range []Limits{
		{MaxMemoryKiB: 63},
		{MaxTime: 0, MaxMemoryKiB: 0, MaxThreads: 0, MaxROMRounds: 7},
	} {
		if err := checkLimits(def, &lim); !errors.Is(err, ErrResourceLimit) {
			t.Errorf("limits %+v: error = %v, want ErrResourceLimit", lim, err)
		}
	}
	// A caller cannot loosen the default by passing a larger number.
	huge := Limits{MaxMemoryKiB: ^uint64(0), MaxTime: ^uint32(0), MaxThreads: ^uint32(0), MaxROMRounds: ^uint16(0)}
	if n := huge.normalized(); n != d {
		t.Errorf("oversized limits normalized to %+v, want defaults %+v", n, d)
	}
	// A 4 GiB header passes hard format validation but is rejected before any
	// KDF allocation under the default 2 GiB local limit.
	h := completeHeaderForTest()
	h.Params = Params{MemoryKiB: hardMaxMemoryKiB, Time: 1, Threads: 1, ROMRounds: 8}
	raw, err := marshalHeader(h)
	if err != nil {
		t.Fatal(err)
	}
	if err := checkLimits(h.Params, nil); !errors.Is(err, ErrResourceLimit) {
		t.Fatalf("4 GiB memory check error = %v, want ErrResourceLimit", err)
	}
	if _, err := Inspect(bytes.NewReader(raw[:]), nil); !errors.Is(err, ErrResourceLimit) {
		t.Fatalf("Inspect of 4 GiB-memory header error = %v, want ErrResourceLimit", err)
	}
	if _, err := NewDecryptReader(bytes.NewReader(raw[:]), []byte(unitPass), unitKey, nil); !errors.Is(err, ErrResourceLimit) {
		t.Fatalf("NewDecryptReader of 4 GiB-memory header error = %v, want ErrResourceLimit", err)
	}
	if _, err := Inspect(bytes.NewReader(raw[:]), &Limits{MaxMemoryKiB: uint64(hardMaxMemoryKiB)}); !errors.Is(err, ErrResourceLimit) {
		t.Fatalf("Inspect with oversized limits (clamped to defaults) error = %v, want ErrResourceLimit", err)
	}
}

func TestSealParamsValidation(t *testing.T) {
	bad := []Params{
		{MemoryKiB: 63, Time: 1, Threads: 1, ROMRounds: 8},
		{MemoryKiB: 64, Time: 0, Threads: 1, ROMRounds: 8},
		{MemoryKiB: 64, Time: 65, Threads: 1, ROMRounds: 8},
		{MemoryKiB: 64, Time: 1, Threads: 0, ROMRounds: 8},
		{MemoryKiB: 512, Time: 1, Threads: 17, ROMRounds: 8},
		{MemoryKiB: 64, Time: 1, Threads: 1, ROMRounds: 7},
		{MemoryKiB: 64, Time: 1, Threads: 1, ROMRounds: 257},
		{MemoryKiB: hardMaxMemoryKiB + 1, Time: 1, Threads: 1, ROMRounds: 8},
		{MemoryKiB: 64, Time: 1, Threads: 1}, // partial params are not defaulted field-by-field
	}
	for i, p := range bad {
		var buf bytes.Buffer
		_, err := Seal(&buf, bytes.NewReader(nil), []byte(unitPass), nil, &SealOptions{Params: p})
		if !errors.Is(err, ErrInvalidArgument) {
			t.Errorf("case %d params %+v: error = %v, want ErrInvalidArgument", i, p, err)
		}
		if buf.Len() != 0 {
			t.Errorf("case %d: failed Seal wrote %d bytes", i, buf.Len())
		}
	}
	var buf bytes.Buffer
	if _, err := Seal(&buf, bytes.NewReader(nil), []byte(unitPass), nil, &SealOptions{Params: testParams(), Limits: &Limits{MaxMemoryKiB: 1}}); !errors.Is(err, ErrResourceLimit) {
		t.Errorf("tightened Seal limit error = %v, want ErrResourceLimit", err)
	}
}
