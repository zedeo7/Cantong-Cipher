package argoseal

import (
	"bytes"
	"errors"
	"testing"

	"github.com/klauspost/compress/zstd"
)

func t1TestFrame(codec uint8, decodedLen int, payload []byte) []byte {
	h := t1FrameHeader(codec, decodedLen)
	frame := make([]byte, t1FrameHeaderSize+len(payload))
	copy(frame, h[:])
	copy(frame[t1FrameHeaderSize:], payload)
	return frame
}

func t1TestPattern(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte((i*37 + 11) & 0xff)
	}
	return b
}

func TestT1CodecSelectionAndTieOrder(t *testing.T) {
	plain := make([]byte, 5)
	for _, tc := range []struct {
		name     string
		deflated []byte
		zstded   []byte
		want     uint8
	}{
		{"all tie raw wins", []byte("12345"), []byte("abcde"), T1FrameCodecRaw},
		{"deflate and zstd tie deflate wins", []byte("1234"), []byte("abcd"), T1FrameCodecDeflate},
		{"deflate smaller", []byte("1234"), []byte("abcde"), T1FrameCodecDeflate},
		{"zstd smaller", []byte("12345"), []byte("abcd"), T1FrameCodecZstd},
		{"no compression deflate larger", []byte("123456"), []byte("abcdef"), T1FrameCodecRaw},
		{"zstd only tie raw", nil, []byte("12345"), T1FrameCodecRaw},
		{"zstd only smaller", nil, []byte("1234"), T1FrameCodecZstd},
	} {
		codec, payload := chooseT1FramePayload(plain, tc.deflated, tc.zstded)
		if codec != tc.want {
			t.Errorf("%s: codec=%d, want %d", tc.name, codec, tc.want)
		}
		if len(payload) == 0 {
			t.Errorf("%s: empty selected payload", tc.name)
		}
	}

	compressible := bytes.Repeat([]byte("T1 candidate selection text 0123456789\n"), 1024)
	deflated, err := deflateT1Payload(compressible)
	if err != nil {
		t.Fatal(err)
	}
	zstded, err := zstdT1Payload(compressible)
	if err != nil {
		t.Fatal(err)
	}
	wantAuto, wantPayload := chooseT1FramePayload(compressible, deflated, zstded)
	for _, tc := range []struct {
		name   string
		policy T1CodecPolicy
		codec  uint8
		body   []byte
	}{
		{"auto", T1CodecAuto, wantAuto, wantPayload},
		{"none", T1CodecRaw, T1FrameCodecRaw, compressible},
		{"deflate", T1CodecDeflate, T1FrameCodecDeflate, deflated},
		{"zstd", T1CodecZstd, T1FrameCodecZstd, zstded},
	} {
		frame, err := encodeT1Frame(compressible, tc.policy)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if frame[1] != tc.codec {
			t.Errorf("%s: codec=%d, want %d", tc.name, frame[1], tc.codec)
		}
		if !bytes.Equal(frame[t1FrameHeaderSize:], tc.body) {
			t.Errorf("%s: selected payload differs from expected candidate", tc.name)
		}
		got, err := decodeT1Frame(frame, len(frame)-t1FrameHeaderSize)
		if err != nil || !bytes.Equal(got, compressible) {
			t.Errorf("%s: round trip failed: err=%v", tc.name, err)
		}
	}

	// High-entropy data must fall back to raw for every policy: no expansion.
	randomish := make([]byte, 8192)
	var x uint32 = 0x9e3779b9
	for i := range randomish {
		x ^= x << 13
		x ^= x >> 17
		x ^= x << 5
		randomish[i] = byte(x)
	}
	for _, policy := range []T1CodecPolicy{T1CodecAuto, T1CodecDeflate, T1CodecZstd} {
		frame, err := encodeT1Frame(randomish, policy)
		if err != nil {
			t.Fatal(err)
		}
		if frame[1] != T1FrameCodecRaw {
			t.Errorf("policy %d expanded incompressible data to codec %d", policy, frame[1])
		}
		if len(frame) != t1FrameHeaderSize+len(randomish) {
			t.Errorf("policy %d raw frame length %d, want %d", policy, len(frame), t1FrameHeaderSize+len(randomish))
		}
	}
	for _, policy := range []T1CodecPolicy{4, 255} {
		if _, err := encodeT1Frame([]byte("x"), policy); !errors.Is(err, ErrInvalidArgument) {
			t.Errorf("invalid policy %d: err=%v", policy, err)
		}
	}
}

func TestT1StrictFlateDecoding(t *testing.T) {
	plain := bytes.Repeat([]byte("strict DEFLATE frame 0123456789abcdef\n"), 2048)
	payload, err := deflateT1Payload(plain)
	if err != nil {
		t.Fatal(err)
	}
	valid := t1TestFrame(T1FrameCodecDeflate, len(plain), payload)
	if got, err := decodeT1Frame(valid, len(payload)); err != nil || !bytes.Equal(got, plain) {
		t.Fatalf("valid flate frame failed: err=%v", err)
	}

	if _, err := decodeT1Frame(t1TestFrame(T1FrameCodecDeflate, len(plain), payload[:len(payload)-1]), len(payload)-1); !errors.Is(err, ErrFormat) {
		t.Errorf("truncated deflate: err=%v, want ErrFormat", err)
	}
	trailing := append(append([]byte(nil), payload...), 0, 0, 0, 0)
	if _, err := decodeT1Frame(t1TestFrame(T1FrameCodecDeflate, len(plain), trailing), len(trailing)); !errors.Is(err, ErrFormat) {
		t.Errorf("deflate trailing zeros: err=%v, want ErrFormat", err)
	}
	second := append(append([]byte(nil), payload...), payload...)
	if _, err := decodeT1Frame(t1TestFrame(T1FrameCodecDeflate, len(plain), second), len(second)); !errors.Is(err, ErrFormat) {
		t.Errorf("deflate second stream under same declared length: err=%v, want ErrFormat", err)
	}
	if _, err := decodeT1Frame(t1TestFrame(T1FrameCodecDeflate, len(plain)*2, second), len(second)); !errors.Is(err, ErrFormat) {
		t.Errorf("deflate second stream with doubled declared length: err=%v, want ErrFormat", err)
	}
	bitflip := append([]byte(nil), payload...)
	bitflip[0] ^= 0x01 // clears the final-block bit, leaving the stream unterminated
	if _, err := decodeT1Frame(t1TestFrame(T1FrameCodecDeflate, len(plain), bitflip), len(bitflip)); !errors.Is(err, ErrFormat) {
		t.Errorf("deflate structural bit flip: err=%v, want ErrFormat", err)
	}
	shortPayload, err := deflateT1Payload(plain[:len(plain)-1])
	if err != nil {
		t.Fatal(err)
	}
	if _, err := decodeT1Frame(t1TestFrame(T1FrameCodecDeflate, len(plain), shortPayload), len(shortPayload)); !errors.Is(err, ErrFormat) {
		t.Errorf("deflate output one byte short: err=%v, want ErrFormat", err)
	}
	longPlain := append(append([]byte(nil), plain...), 0)
	longPayload, err := deflateT1Payload(longPlain)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := decodeT1Frame(t1TestFrame(T1FrameCodecDeflate, len(plain), longPayload), len(longPayload)); !errors.Is(err, ErrFormat) {
		t.Errorf("deflate output one byte long: err=%v, want ErrFormat", err)
	}
	if _, err := decodeT1Frame(t1TestFrame(T1FrameCodecDeflate, len(payload), payload), len(payload)); !errors.Is(err, ErrFormat) {
		t.Errorf("deflate encoded_len >= decoded_len: err=%v, want ErrFormat", err)
	}
}

func TestT1StrictZstdDecoding(t *testing.T) {
	plain := bytes.Repeat([]byte("strict zstd frame 0123456789abcdef\n"), 2048)
	payload, err := zstdT1Payload(plain)
	if err != nil {
		t.Fatal(err)
	}
	if len(payload) < 12 {
		t.Fatalf("unexpectedly short zstd payload: %d", len(payload))
	}
	valid := t1TestFrame(T1FrameCodecZstd, len(plain), payload)
	if got, err := decodeT1Frame(valid, len(payload)); err != nil || !bytes.Equal(got, plain) {
		t.Fatalf("valid zstd frame failed: err=%v", err)
	}
	if _, err := decodeT1Frame(t1TestFrame(T1FrameCodecZstd, len(plain), payload[:len(payload)-1]), len(payload)-1); !errors.Is(err, ErrFormat) {
		t.Errorf("truncated zstd: err=%v, want ErrFormat", err)
	}
	trailing := append(append([]byte(nil), payload...), 0, 0, 0, 0)
	if _, err := decodeT1Frame(t1TestFrame(T1FrameCodecZstd, len(plain), trailing), len(trailing)); !errors.Is(err, ErrFormat) {
		t.Errorf("zstd trailing zeros: err=%v, want ErrFormat", err)
	}
	second := append(append([]byte(nil), payload...), payload...)
	if _, err := decodeT1Frame(t1TestFrame(T1FrameCodecZstd, len(plain)*2, second), len(second)); !errors.Is(err, ErrFormat) {
		t.Errorf("zstd second frame: err=%v, want ErrFormat", err)
	}
	emptyWriter, err := zstd.NewWriter(nil, zstd.WithZeroFrames(true), zstd.WithEncoderConcurrency(1))
	if err != nil {
		t.Fatal(err)
	}
	emptyPayload := emptyWriter.EncodeAll(nil, nil)
	emptyWriter.Close()
	if len(emptyPayload) == 0 {
		t.Fatal("zstd encoder did not produce an empty frame")
	}
	withEmptySecond := append(append([]byte(nil), payload...), emptyPayload...)
	if _, err := decodeT1Frame(t1TestFrame(T1FrameCodecZstd, len(plain), withEmptySecond), len(withEmptySecond)); !errors.Is(err, ErrFormat) {
		t.Errorf("zstd second empty frame (same output length): err=%v, want ErrFormat", err)
	}
	bitflip := append([]byte(nil), payload...)
	bitflip[len(bitflip)/2] ^= 0x01
	if _, err := decodeT1Frame(t1TestFrame(T1FrameCodecZstd, len(plain), bitflip), len(bitflip)); !errors.Is(err, ErrFormat) {
		t.Errorf("zstd bit flip with CRC enabled: err=%v, want ErrFormat", err)
	}
	shortPayload, err := zstdT1Payload(plain[:len(plain)-1])
	if err != nil {
		t.Fatal(err)
	}
	if _, err := decodeT1Frame(t1TestFrame(T1FrameCodecZstd, len(plain), shortPayload), len(shortPayload)); !errors.Is(err, ErrFormat) {
		t.Errorf("zstd output one byte short: err=%v, want ErrFormat", err)
	}
	longPlain := append(append([]byte(nil), plain...), 0)
	longPayload, err := zstdT1Payload(longPlain)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := decodeT1Frame(t1TestFrame(T1FrameCodecZstd, len(plain), longPayload), len(longPayload)); !errors.Is(err, ErrFormat) {
		t.Errorf("zstd output one byte long: err=%v, want ErrFormat", err)
	}
	if _, err := decodeT1Frame(t1TestFrame(T1FrameCodecZstd, len(payload), payload), len(payload)); !errors.Is(err, ErrFormat) {
		t.Errorf("zstd encoded_len >= decoded_len: err=%v, want ErrFormat", err)
	}
}

func TestT1ZstdExplicitOneMiBWindow(t *testing.T) {
	for _, tc := range []struct {
		name string
		make func() []byte
	}{
		{"zeros", func() []byte { return make([]byte, ChunkSize) }},
		{"pattern", func() []byte { return t1TestPattern(ChunkSize) }},
		{"pseudo-random", func() []byte {
			b := make([]byte, ChunkSize)
			var x uint32 = 0x12345678
			for i := range b {
				x ^= x << 13
				x ^= x >> 17
				x ^= x << 5
				b[i] = byte(x)
			}
			return b
		}},
	} {
		plain := tc.make()
		payload, err := zstdT1Payload(plain)
		if err != nil {
			t.Fatalf("%s encode: %v", tc.name, err)
		}
		end, err := zstdFrameExtent(payload)
		if err != nil || end != len(payload) {
			t.Fatalf("%s extent=%d len=%d err=%v", tc.name, end, len(payload), err)
		}
		// The explicit encoder window makes these 1 MiB frames single-segment,
		// so their window is exactly the content size.
		if fhd := payload[4]; fhd&0x20 == 0 {
			t.Errorf("%s did not produce a single-segment 1 MiB-window frame (fhd=%#x)", tc.name, fhd)
		}
		got, err := decodeZstdT1Payload(payload, len(plain))
		if err != nil {
			t.Fatalf("%s decode with WithDecoderMaxWindow(1MiB): %v", tc.name, err)
		}
		if !bytes.Equal(got, plain) {
			t.Errorf("%s round trip mismatch", tc.name)
		}
	}
	// A non-single-segment frame advertising a 2 MiB window must be rejected
	// before the zstd decoder can allocate history for it.
	tooLargeWindow := []byte{0x28, 0xb5, 0x2f, 0xfd, 0x00 /* FHD */, 0x58 /* windowLog=21 -> 2 MiB */, 0x01, 0x00, 0x00}
	if _, err := zstdFrameExtent(tooLargeWindow); !errors.Is(err, ErrFormat) {
		t.Errorf("zstd 2 MiB window: err=%v, want ErrFormat", err)
	}
	// Reserved frame-header bit must also be rejected.
	reserved := append([]byte(nil), []byte{0x28, 0xb5, 0x2f, 0xfd, 0x08}...)
	if _, err := zstdFrameExtent(reserved); !errors.Is(err, ErrFormat) {
		t.Errorf("zstd reserved header bit: err=%v, want ErrFormat", err)
	}
}

func TestT1FrameHeaderStrictnessAndUnknownCodec(t *testing.T) {
	plain := []byte("raw frame")
	payload := append([]byte(nil), plain...)
	valid := t1TestFrame(T1FrameCodecRaw, len(plain), payload)
	if got, err := decodeT1Frame(valid, len(plain)); err != nil || !bytes.Equal(got, plain) {
		t.Fatalf("valid raw failed: %v", err)
	}
	for _, tc := range []struct {
		name string
		off  int
		val  byte
	}{
		{"frame version", 0, 2},
		{"frame flags", 2, 1},
		{"frame reserved", 3, 1},
	} {
		bad := append([]byte(nil), valid...)
		bad[tc.off] = tc.val
		if _, err := decodeT1Frame(bad, len(plain)); !errors.Is(err, ErrFormat) {
			t.Errorf("%s: err=%v, want ErrFormat", tc.name, err)
		}
	}
	unknown := append([]byte(nil), valid...)
	unknown[1] = 3
	if _, err := decodeT1Frame(unknown, len(plain)); !errors.Is(err, ErrUnsupported) {
		t.Errorf("unknown codec: err=%v, want ErrUnsupported", err)
	}
	if _, err := decodeT1Frame(valid[:7], 0); !errors.Is(err, ErrFormat) {
		t.Errorf("short frame header: err=%v, want ErrFormat", err)
	}
	zero := t1TestFrame(T1FrameCodecRaw, 0, payload)
	if _, err := decodeT1Frame(zero, len(payload)); !errors.Is(err, ErrFormat) {
		t.Errorf("zero decoded_len: err=%v, want ErrFormat", err)
	}
	tooLong := t1TestFrame(T1FrameCodecRaw, ChunkSize+1, make([]byte, ChunkSize+1))
	if _, err := decodeT1Frame(tooLong, ChunkSize+1); !errors.Is(err, ErrFormat) {
		t.Errorf("decoded_len > 1MiB: err=%v, want ErrFormat", err)
	}
	mismatch := t1TestFrame(T1FrameCodecRaw, len(plain)+1, payload)
	if _, err := decodeT1Frame(mismatch, len(payload)); !errors.Is(err, ErrFormat) {
		t.Errorf("raw encoded_len != decoded_len: err=%v, want ErrFormat", err)
	}
}
