package argoseal

import (
	"bytes"
	"errors"
	"io"
	"testing"
)

func TestT1XT64FrameBlockBoundariesTailAndBlockIndependence(t *testing.T) {
	var dek [32]byte
	for i := range dek {
		dek[i] = byte(i)
	}
	rawHeader, err := marshalT1Header(mustT1Raw(t, T1XSuite))
	if err != nil {
		t.Fatal(err)
	}
	h := t1HeaderHash(rawHeader)
	c, err := newT64Cipher(dek, h)
	if err != nil {
		t.Fatal(err)
	}
	defer c.clear()
	for _, n := range []int{1, 55, 56, 57, 63, 64, 65, 119, 120, 121, 127, 128, 129} {
		plain := t1TestPattern(n)
		frame, err := encodeT1Frame(plain, T1CodecRaw)
		if err != nil {
			t.Fatal(err)
		}
		if len(frame) != t1FrameHeaderSize+n {
			t.Fatalf("raw frame n=%d has length %d", n, len(frame))
		}
		transformed := c.forwardFrame(frame)
		if len(transformed) != len(frame) {
			t.Fatalf("n=%d T64 changed frame length", n)
		}
		tailStart := (len(frame) / 64) * 64
		if !bytes.Equal(transformed[tailStart:], frame[tailStart:]) {
			t.Errorf("n=%d T64 changed the %d-byte trailing partial block", n, len(frame)-tailStart)
		}
		// Every complete block must equal the transform of that block alone;
		// there is no state crossing a 64-byte boundary or frame.
		for off := 0; off+64 <= len(frame); off += 64 {
			wantBlock := c.forwardFrame(frame[off : off+64])
			if !bytes.Equal(transformed[off:off+64], wantBlock) {
				t.Errorf("n=%d block at %d depends on another block", n, off)
				break
			}
		}
		back := c.inverseFrame(transformed)
		if !bytes.Equal(back, frame) {
			t.Errorf("n=%d T64 inverse did not restore the raw frame", n)
		}
	}
	// An empty frame and a one-byte frame have no full block and are unchanged.
	for _, n := range []int{0, 1, 63} {
		b := t1TestPattern(n)
		if got := c.forwardFrame(b); !bytes.Equal(got, b) {
			t.Errorf("short %d-byte input was changed by T64", n)
		}
		if got := c.inverseFrame(b); !bytes.Equal(got, b) {
			t.Errorf("short %d-byte input was changed by T64 inverse", n)
		}
	}
}

func mustT1Raw(t *testing.T, suite uint16) T1Header {
	t.Helper()
	transform, err := t1TransformForSuite(suite)
	if err != nil {
		t.Fatal(err)
	}
	h := t1KatHeader(suite)
	h.Suite = suite
	h.TransformID = transform
	return h
}

func t1XTestArchive(t *testing.T, plain []byte, codec T1CodecPolicy) []byte {
	t.Helper()
	var out bytes.Buffer
	_, err := T1XSeal(&out, bytes.NewReader(plain), []byte("ArgoSeal T1X stream test passphrase"), []byte("T1X stream keyfile"),
		&T1SealOptions{Params: selftestParams(), Codec: codec})
	if err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

func TestT1XStreamRoundTripsRawFrameBoundariesAndAuto(t *testing.T) {
	pass := []byte("ArgoSeal T1X stream test passphrase")
	keyfile := []byte("T1X stream keyfile")
	for _, n := range []int{0, 1, 55, 56, 57, 63, 64, 65, 119, 120, 121, 127, 128, 129, ChunkSize} {
		plain := t1TestPattern(n)
		var sealed bytes.Buffer
		h, err := T1XSeal(&sealed, bytes.NewReader(plain), pass, keyfile, &T1SealOptions{Params: selftestParams(), Codec: T1CodecRaw})
		if err != nil {
			t.Fatalf("size %d T1XSeal: %v", n, err)
		}
		if h.Suite != T1XSuite || h.TransformID != T1TransformT64 {
			t.Fatalf("size %d unexpected T1X header: %+v", n, h)
		}
		var out bytes.Buffer
		if _, err := T1XOpen(&out, bytes.NewReader(sealed.Bytes()), pass, keyfile, nil); err != nil {
			t.Fatalf("size %d T1XOpen: %v", n, err)
		}
		if !bytes.Equal(out.Bytes(), plain) {
			t.Errorf("size %d T1X plaintext mismatch", n)
		}
	}
	// Exercise compressed frames under T64 as well.
	autoPlain := bytes.Repeat([]byte("T1X auto compressed and tensor transformed frame text 0123456789\n"), 8192)
	var sealed bytes.Buffer
	if _, err := T1XSeal(&sealed, bytes.NewReader(autoPlain), pass, keyfile, &T1SealOptions{Params: selftestParams(), Codec: T1CodecAuto}); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if _, err := T1XOpen(&out, bytes.NewReader(sealed.Bytes()), pass, keyfile, nil); err != nil || !bytes.Equal(out.Bytes(), autoPlain) {
		t.Errorf("T1X auto round trip failed: err=%v", err)
	}
}

func TestT1XTamperCrossSuiteAndAEADBeforeInverse(t *testing.T) {
	pass := []byte("ArgoSeal T1X stream test passphrase")
	keyfile := []byte("T1X stream keyfile")
	plain := bytes.Repeat([]byte("T1X tamper and ordering test payload\n"), 1000)
	archive := t1XTestArchive(t, plain, T1CodecAuto)
	_, recs := t1TestRecords(t, archive)
	if len(recs) != 2 || recs[0].hdr[0] != recordTypeData || recs[1].hdr[0] != recordTypeFooter {
		t.Fatalf("unexpected T1X test archive record layout: %d", len(recs))
	}
	expectFail := func(name string, data []byte, want error) {
		t.Helper()
		var out bytes.Buffer
		_, err := T1XOpen(&out, bytes.NewReader(data), pass, keyfile, nil)
		if err == nil {
			t.Errorf("%s: T1XOpen succeeded", name)
			return
		}
		if want != nil && !errors.Is(err, want) {
			t.Errorf("%s: err=%v, want %v", name, err, want)
		}
	}
	bad := append([]byte(nil), archive...)
	_, br := t1TestRecords(t, bad)
	br[0].body[0] ^= 0x01
	expectFail("T1X data ciphertext", bad, ErrAuthentication)
	bad = append([]byte(nil), archive...)
	_, br = t1TestRecords(t, bad)
	br[0].body[len(br[0].body)-1] ^= 0x01
	expectFail("T1X data tag", bad, ErrAuthentication)
	bad = append([]byte(nil), archive...)
	_, br = t1TestRecords(t, bad)
	br[1].body[len(br[1].body)-1] ^= 0x01
	expectFail("T1X footer tag", bad, ErrAuthentication)
	bad = append([]byte(nil), archive...)
	bad[T1HeaderSize-1] ^= 0x01
	expectFail("T1X header tag", bad, ErrAuthentication)

	var out bytes.Buffer
	if _, err := T1XOpen(&out, bytes.NewReader(archive), []byte("wrong T1X passphrase"), keyfile, nil); !errors.Is(err, ErrAuthentication) {
		t.Errorf("T1X wrong passphrase: %v", err)
	}
	if _, err := T1Open(&out, bytes.NewReader(archive), pass, keyfile, nil); !errors.Is(err, ErrUnsupported) {
		t.Errorf("T1Open accepted T1X: %v", err)
	}
	bad = append([]byte(nil), archive...)
	_, br = t1TestRecords(t, bad)
	br[0].body[0] ^= 0x01
	r, err := NewT1XDecryptReader(bytes.NewReader(bad), pass, keyfile, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer r.release()
	r.t64Inverse = func([]byte) []byte {
		panic("T64 inverse ran before AEAD authentication")
	}
	var one [1]byte
	if n, err := r.Read(one[:]); n != 0 || !errors.Is(err, ErrAuthentication) {
		t.Errorf("AEAD-failed T1X frame with inverse probe: n=%d err=%v, want 0/ErrAuthentication", n, err)
	}

	// Positive control: the probe field is really the T1X inverse entry point.
	r2, err := NewT1XDecryptReader(bytes.NewReader(archive), pass, keyfile, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer r2.release()
	calls := 0
	pureInverse := r2.t64.inverseFrame
	r2.t64Inverse = func(frame []byte) []byte {
		calls++
		return pureInverse(frame)
	}
	if _, err := io.Copy(io.Discard, r2); err != nil {
		t.Errorf("positive T1X probe read: %v", err)
	}
	if err := r2.Close(); err != nil {
		t.Errorf("positive T1X probe close: %v", err)
	}
	if calls == 0 {
		t.Error("positive T1X probe never entered inverse")
	}

	// The ordinary T1 path must not install or call any T64 inverse hook.
	t1archive := t1TestArchive(t, plain, nil)
	r3, err := NewT1DecryptReader(bytes.NewReader(t1archive), []byte("ArgoSeal T1 stream test passphrase"), []byte("T1 stream keyfile"), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer r3.release()
	if r3.t64 != nil || r3.t64Inverse != nil {
		t.Error("ordinary T1 reader installed T64 state")
	}
}
