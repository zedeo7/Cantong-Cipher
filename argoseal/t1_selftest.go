package argoseal

import (
	"bytes"
	"errors"
	"fmt"
)

// T1/T1X KDF known-answer constants. These are frozen in docs/vectors-t1.json
// and repeated literally here; the selftest never derives both sides.
const (
	t1KatT1P0Hex   = "698116e4155d94e9e9e674daedc17db3b345174c232e7c7e03193028e508c485570768479519e08ec7cb6a1d6a1a812e651b8d9c34f11dc81e3f5abf26375103"
	t1KatT1P1Hex   = "8ec8de8daff0c33b305c90e1c8b6a183b47376eefb8593a291309d1a91c9fc3667b76827765f7d70e5f2b8f08bf8c8bc6ad9ce7b3b60c2fe876b692b9100829f"
	t1KatT1AHex    = "ee31a2a65051b70bc5a6defebd33f4edebf0bb0738622024bee1e63cbda1147b"
	t1KatT1KEKHex  = "af3bf80a68ad609ed68021d97e3424c226dd3dd958a9be4f591aedd86379d6f9"
	t1KatT1XP0Hex  = "7760d70b1873930c95647a611d1fd809029e1a5a09fb230c3239d506a89576b1445982b871618f760e3f74b7efbe8e49f1ada91ee5fc799635c8508950253c74"
	t1KatT1XP1Hex  = "ff1ab04c812f8c601dc67f158c18ead48d5758cfcad371297d8d69d83ddfc8745f726ce78fe0435ef23d82e73b805002aa615b9aaa282f6dd7ee465656f1d1eb"
	t1KatT1XAHex   = "272a97b215e33f1422faac2424ed5ea5415dbb9b956ba35468bf8c95833127d8"
	t1KatT1XKEKHex = "61b740fb8306178bec01416ff8ab266c2a55df4ec9fa2acb29160bf52e41ae54"
)

func t1KatHeader(suite uint16) T1Header {
	transform, _ := t1TransformForSuite(suite)
	h := T1Header{
		Version: T1Version, Suite: suite, KDF: T1KDF, Flags: 0,
		PayloadKind: KindOpaque, TransformID: transform, ChunkSize: ChunkSize,
		Params: selftestParams(),
	}
	for i := range h.Salt {
		h.Salt[i] = byte(i)
	}
	for i := range h.NoncePrefix {
		h.NoncePrefix[i] = byte(0x10 + i)
	}
	return h
}

func runT1KAT() error {
	for _, tc := range []struct {
		suite          uint16
		p0, p1, a, kek string
	}{
		{T1Suite, t1KatT1P0Hex, t1KatT1P1Hex, t1KatT1AHex, t1KatT1KEKHex},
		{T1XSuite, t1KatT1XP0Hex, t1KatT1XP1Hex, t1KatT1XAHex, t1KatT1XKEKHex},
	} {
		h := t1KatHeader(tc.suite)
		kc, err := t1KCTX(h)
		if err != nil {
			return fmt.Errorf("T1 KAT suite %d: compute KCTX: %w", tc.suite, err)
		}
		pw, err := normalizePassphrase([]byte(katPassword), true)
		if err != nil {
			return fmt.Errorf("T1 KAT suite %d: normalize passphrase: %w", tc.suite, err)
		}
		tr, err := deriveT1KDF(pw, []byte(katKeyfile), true, kc, h.Salt, h.Params)
		zero(pw)
		if err != nil {
			clearT1Trace(&tr)
			return fmt.Errorf("T1 KAT suite %d: derive: %w", tc.suite, err)
		}
		if !katEqual(tr.P0[:], tc.p0) {
			clearT1Trace(&tr)
			return fmt.Errorf("T1 KAT suite %d: P0 mismatch", tc.suite)
		}
		if !katEqual(tr.P1[:], tc.p1) {
			clearT1Trace(&tr)
			return fmt.Errorf("T1 KAT suite %d: P1 mismatch", tc.suite)
		}
		if !katEqual(tr.A[:], tc.a) {
			clearT1Trace(&tr)
			return fmt.Errorf("T1 KAT suite %d: Argon2id output mismatch", tc.suite)
		}
		if !katEqual(tr.KEK[:], tc.kek) {
			clearT1Trace(&tr)
			return fmt.Errorf("T1 KAT suite %d: KEK mismatch", tc.suite)
		}
		clearT1Trace(&tr)
	}
	return nil
}

func t1SelftestRoundTrip(suite uint16, pass, keyfile, plain []byte) ([]byte, error) {
	var sealed bytes.Buffer
	opts := &T1SealOptions{Params: selftestParams(), Codec: T1CodecAuto}
	seal := T1Seal
	open := T1Open
	if suite == T1XSuite {
		seal, open = T1XSeal, T1XOpen
	}
	h, err := seal(&sealed, bytes.NewReader(plain), pass, keyfile, opts)
	if err != nil {
		return nil, err
	}
	if h.Version != T1Version || h.Suite != suite {
		return nil, fmt.Errorf("header identifiers version=%d suite=%d", h.Version, h.Suite)
	}
	var opened bytes.Buffer
	if _, err := open(&opened, bytes.NewReader(sealed.Bytes()), pass, keyfile, nil); err != nil {
		return nil, err
	}
	if !bytes.Equal(opened.Bytes(), plain) {
		return nil, fmt.Errorf("round-trip plaintext mismatch")
	}
	return sealed.Bytes(), nil
}

func t1SelftestCodecs() error {
	plain := bytes.Repeat([]byte("T1 authenticated frame selftest 0123456789\n"), 32)
	for _, tc := range []struct {
		name   string
		policy T1CodecPolicy
		codec  uint8
	}{
		{"raw", T1CodecRaw, T1FrameCodecRaw},
		{"deflate", T1CodecDeflate, T1FrameCodecDeflate},
		{"zstd", T1CodecZstd, T1FrameCodecZstd},
		{"auto", T1CodecAuto, 0xff}, // either compressed codec may be smallest here
	} {
		frame, err := encodeT1Frame(plain, tc.policy)
		if err != nil {
			return fmt.Errorf("encode %s: %w", tc.name, err)
		}
		if tc.codec != 0xff && frame[1] != tc.codec {
			return fmt.Errorf("encode %s selected codec %d, want %d", tc.name, frame[1], tc.codec)
		}
		if tc.policy == T1CodecAuto && frame[1] == T1FrameCodecRaw {
			return fmt.Errorf("encode %s did not compress a clearly compressible frame", tc.name)
		}
		got, err := decodeT1Frame(frame, len(frame)-t1FrameHeaderSize)
		if err != nil {
			return fmt.Errorf("decode %s: %w", tc.name, err)
		}
		if !bytes.Equal(got, plain) {
			return fmt.Errorf("decode %s: plaintext mismatch", tc.name)
		}
	}
	return nil
}

// T1SelfTest exercises the frozen T1/T1X KDF KATs, all frame codecs, stream
// round trips, cross-suite rejection and representative tampering using only
// in-memory buffers. It performs no user-file or network access.
func T1SelfTest() error {
	if err := runT1KAT(); err != nil {
		return fmt.Errorf("T1 selftest: %w", err)
	}
	if err := t1SelftestCodecs(); err != nil {
		return fmt.Errorf("T1 selftest: %w", err)
	}

	// T64 direct round trip and tail preservation, using a synthetic 64-byte key
	// input. This checks only the arithmetic contract, not a security property.
	var dek, h [32]byte
	for i := range dek {
		dek[i] = byte(i)
		h[i] = byte(0x80 + i)
	}
	c, err := newT64Cipher(dek, h)
	if err != nil {
		return fmt.Errorf("T1 selftest: initialize T64: %w", err)
	}
	for _, n := range []int{0, 1, 63, 64, 65, 129} {
		in := make([]byte, n)
		for i := range in {
			in[i] = byte(i*17 + 3)
		}
		transformed := append([]byte(nil), in...)
		transformed = c.forwardFrame(transformed)
		if !bytes.Equal(transformed[n-n%64:], in[n-n%64:]) {
			c.clear()
			return fmt.Errorf("T1 selftest: T64 changed the trailing partial block at length %d", n)
		}
		back := c.inverseFrame(append([]byte(nil), transformed...))
		if !bytes.Equal(back, in) {
			c.clear()
			return fmt.Errorf("T1 selftest: T64 round trip failed at length %d", n)
		}
	}
	c.clear()

	pass := []byte("ArgoSeal T1 selftest passphrase")
	keyfile := []byte("ArgoSeal T1 selftest keyfile")
	archive, err := t1SelftestRoundTrip(T1Suite, pass, keyfile, nil)
	if err != nil {
		return fmt.Errorf("T1 selftest: empty round trip: %w", err)
	}
	if _, err := t1SelftestRoundTrip(T1Suite, pass, keyfile, []byte{0x5a}); err != nil {
		return fmt.Errorf("T1 selftest: one-byte round trip: %w", err)
	}
	plain := make([]byte, ChunkSize+13)
	for i := range plain {
		plain[i] = byte((i*131 + 17) & 0xff)
	}
	archive, err = t1SelftestRoundTrip(T1Suite, pass, keyfile, plain)
	if err != nil {
		return fmt.Errorf("T1 selftest: multi-frame round trip: %w", err)
	}
	for _, tc := range []struct {
		name string
		off  int
	}{
		{"T1 header tag", T1HeaderSize - 1},
		{"T1 data ciphertext", T1HeaderSize + recordHeaderSize},
		{"T1 footer tag", -1},
	} {
		bad := append([]byte(nil), archive...)
		off := tc.off
		if off < 0 {
			off = len(bad) + off
		}
		bad[off] ^= 0x01
		var out bytes.Buffer
		if _, err := T1Open(&out, bytes.NewReader(bad), pass, keyfile, nil); !errors.Is(err, ErrAuthentication) {
			return fmt.Errorf("T1 selftest: %s: got %v, want ErrAuthentication", tc.name, err)
		}
	}
	var out bytes.Buffer
	if _, err := T1Open(&out, bytes.NewReader(archive), []byte("this is the wrong passphrase"), keyfile, nil); !errors.Is(err, ErrAuthentication) {
		return fmt.Errorf("T1 selftest: wrong passphrase: got %v, want ErrAuthentication", err)
	}
	var xarchive bytes.Buffer
	if _, err := T1XSeal(&xarchive, bytes.NewReader(plain[:4096]), pass, keyfile, &T1SealOptions{Params: selftestParams()}); err != nil {
		return fmt.Errorf("T1X selftest: seal: %w", err)
	}
	var xout bytes.Buffer
	if _, err := T1XOpen(&xout, bytes.NewReader(xarchive.Bytes()), pass, keyfile, nil); err != nil {
		return fmt.Errorf("T1X selftest: open: %w", err)
	}
	if !bytes.Equal(xout.Bytes(), plain[:4096]) {
		return fmt.Errorf("T1X selftest: plaintext mismatch")
	}
	if _, err := T1Open(&out, bytes.NewReader(xarchive.Bytes()), pass, keyfile, nil); !errors.Is(err, ErrUnsupported) {
		return fmt.Errorf("T1X selftest: T1Open accepted suite 3 (err=%v)", err)
	}
	xtampered := append([]byte(nil), xarchive.Bytes()...)
	xtampered[T1HeaderSize+recordHeaderSize] ^= 0x01
	out.Reset()
	if _, err := T1XOpen(&out, bytes.NewReader(xtampered), pass, keyfile, nil); !errors.Is(err, ErrAuthentication) {
		return fmt.Errorf("T1X selftest: tampered data: got %v, want ErrAuthentication", err)
	}
	return nil
}
