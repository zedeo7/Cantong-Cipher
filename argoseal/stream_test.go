package argoseal

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"
)

func TestRoundTripSizesAndFraming(t *testing.T) {
	pass := []byte(unitPass)
	sizes := []int{0, 1, ChunkSize - 1, ChunkSize, ChunkSize + 1, 2 * ChunkSize, 2*ChunkSize + 777, 3*ChunkSize + 13}
	for _, n := range sizes {
		n := n
		t.Run(fmt.Sprintf("size_%d", n), func(t *testing.T) {
			plain := patternBytes(n, byte(n))
			arc := mustSeal(t, plain, pass, unitKey, testSealOpts())
			spans := recordSpans(t, arc)
			dataRecords := 0
			var payloadBytes int
			for i, sp := range spans {
				if sp.typ == recordTypeData {
					if i == len(spans)-1 {
						t.Fatalf("archive ends with a data record, no footer")
					}
					dataRecords++
					l := int(sp.body) - tagSize
					if l < 1 || l > ChunkSize {
						t.Fatalf("data record %d has plaintext length %d", i, l)
					}
					// Every record except the last data record must be full.
					if i < len(spans)-2 && l != ChunkSize {
						t.Fatalf("non-final data record %d has length %d, want %d", i, l, ChunkSize)
					}
					payloadBytes += l
				} else if sp.typ == recordTypeFooter {
					if i != len(spans)-1 || sp.body != 48 {
						t.Fatalf("footer at %d has body length %d; spans=%s", i, sp.body, describeSpans(spans))
					}
				} else {
					t.Fatalf("unexpected record type 0x%02x", sp.typ)
				}
			}
			wantRecords := (n + ChunkSize - 1) / ChunkSize
			if dataRecords != wantRecords {
				t.Fatalf("data records = %d, want %d for %d bytes", dataRecords, wantRecords, n)
			}
			if payloadBytes != n {
				t.Fatalf("framed plaintext length = %d, want %d", payloadBytes, n)
			}
			wantLen := HeaderSize + n + 56 + dataRecords*(recordHeaderSize+tagSize)
			if len(arc) != wantLen {
				t.Fatalf("archive length = %d, want %d (header %d + plaintext %d + %d records overhead + footer)", len(arc), wantLen, HeaderSize, n, dataRecords)
			}
			out, err := tryOpen(arc, pass, unitKey, nil)
			if err != nil {
				t.Fatalf("Open: %v", err)
			}
			if !bytes.Equal(out, plain) {
				t.Fatalf("round-trip plaintext differs (got %d bytes, want %d)", len(out), len(plain))
			}
		})
	}
}

func TestRandomizedRoundTrip(t *testing.T) {
	pass := []byte("different passphrase with unicode \u4e2d\u6587")
	for i := 0; i < 5; i++ {
		n := []int{0, 3, 4097, ChunkSize + 4321, 2*ChunkSize + 9001}[i]
		plain := patternBytes(n, byte(i*19+3))
		arc := mustSeal(t, plain, pass, unitKey, testSealOpts())
		out, err := tryOpen(arc, pass, unitKey, nil)
		if err != nil || !bytes.Equal(out, plain) {
			t.Fatalf("iteration %d (n=%d): err=%v equal=%v", i, n, err, bytes.Equal(out, plain))
		}
	}
}

func TestEncryptWriterChunkingAndCloseState(t *testing.T) {
	pass := []byte(unitPass)
	// No data record is emitted until a complete MiB exists.
	var buf bytes.Buffer
	w, err := NewEncryptWriter(&buf, pass, unitKey, testSealOpts())
	if err != nil {
		t.Fatal(err)
	}
	if buf.Len() != HeaderSize {
		t.Fatalf("after NewEncryptWriter buffer = %d bytes, want header only", buf.Len())
	}
	if _, err := w.Write(patternBytes(ChunkSize-1, 1)); err != nil {
		t.Fatal(err)
	}
	if buf.Len() != HeaderSize {
		t.Fatalf("short buffered write flushed early: buffer=%d", buf.Len())
	}
	if n, err := w.Write([]byte{0x42}); err != nil || n != 1 {
		t.Fatalf("completing write = (%d,%v)", n, err)
	}
	if buf.Len() != HeaderSize+recordHeaderSize+ChunkSize+tagSize {
		t.Fatalf("full chunk did not flush as exactly one record: buffer=%d", buf.Len())
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatalf("second Close = %v, want nil", err)
	}
	if _, err := w.Write([]byte("x")); err == nil {
		t.Fatalf("Write after Close succeeded")
	}
	spans := recordSpans(t, buf.Bytes())
	if len(spans) != 2 || spans[0].typ != recordTypeData || spans[0].body != ChunkSize+tagSize || spans[1].typ != recordTypeFooter {
		t.Fatalf("unexpected spans: %s", describeSpans(spans))
	}
	if out, err := tryOpen(buf.Bytes(), pass, unitKey, nil); err != nil || len(out) != ChunkSize {
		t.Fatalf("one exact-MiB round trip: out=%d err=%v", len(out), err)
	}

	// Write(nil) never adds a zero-length record, and a full chunk followed by
	// EOF gets a Footer, not an extra empty record.
	buf.Reset()
	w, err = NewEncryptWriter(&buf, pass, unitKey, testSealOpts())
	if err != nil {
		t.Fatal(err)
	}
	if n, err := w.Write(patternBytes(ChunkSize, 2)); err != nil || n != ChunkSize {
		t.Fatalf("full chunk write = (%d,%v)", n, err)
	}
	if n, err := w.Write(nil); err != nil || n != 0 {
		t.Fatalf("Write(nil) = (%d,%v)", n, err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	spans = recordSpans(t, buf.Bytes())
	if len(spans) != 2 || spans[1].typ != recordTypeFooter {
		t.Fatalf("full chunk + EOF should produce one data record + footer, got %s", describeSpans(spans))
	}

	// A full chunk plus two more bytes produces a second, short final record.
	buf.Reset()
	w, err = NewEncryptWriter(&buf, pass, unitKey, testSealOpts())
	if err != nil {
		t.Fatal(err)
	}
	_, _ = w.Write(patternBytes(ChunkSize, 3))
	_, _ = w.Write([]byte{7, 8})
	_, _ = w.Write([]byte{})
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	spans = recordSpans(t, buf.Bytes())
	if len(spans) != 3 || spans[0].body != ChunkSize+tagSize || spans[1].body != 2+tagSize || spans[2].typ != recordTypeFooter {
		t.Fatalf("unexpected 1MiB+2 spans: %s", describeSpans(spans))
	}
	plain := append(patternBytes(ChunkSize, 3), 7, 8)
	if out, err := tryOpen(buf.Bytes(), pass, unitKey, nil); err != nil || !bytes.Equal(out, plain) {
		t.Fatalf("1MiB+2 round trip failed: err=%v", err)
	}

	// Abort before Close writes no Footer; with a partial chunk the output is
	// just the header.
	buf.Reset()
	w, err = NewEncryptWriter(&buf, pass, unitKey, testSealOpts())
	if err != nil {
		t.Fatal(err)
	}
	_, _ = w.Write([]byte("secret tail"))
	w.Abort()
	w.Abort() // idempotent
	abortErr := w.Close()
	if abortErr == nil {
		t.Fatalf("Close after Abort returned nil")
	}
	if w.Close() != abortErr {
		t.Fatalf("Close after Abort is not stable")
	}
	if _, err := w.Write([]byte("x")); err == nil {
		t.Fatalf("Write after Abort succeeded")
	}
	if buf.Len() != HeaderSize {
		t.Fatalf("Abort output length = %d, want header only (%d)", buf.Len(), HeaderSize)
	}
	if bytes.Contains(buf.Bytes()[HeaderSize:], []byte{recordTypeFooter, 0, 0, 0, 0, 0, 0, 48}) {
		t.Fatalf("Abort wrote a footer")
	}
	if _, err := tryOpen(buf.Bytes(), pass, unitKey, nil); !errors.Is(err, ErrTruncated) {
		t.Fatalf("opening aborted output error = %v, want ErrTruncated", err)
	}

	// Abort after a full chunk was already emitted: no Footer appended.
	buf.Reset()
	w, err = NewEncryptWriter(&buf, pass, unitKey, testSealOpts())
	if err != nil {
		t.Fatal(err)
	}
	_, _ = w.Write(patternBytes(ChunkSize, 4))
	before := buf.Len()
	if before != HeaderSize+recordHeaderSize+ChunkSize+tagSize {
		t.Fatalf("unexpected length before abort: %d", before)
	}
	w.Abort()
	if buf.Len() != before {
		t.Fatalf("Abort after full chunk wrote extra bytes")
	}
	if _, err := tryOpen(buf.Bytes(), pass, unitKey, nil); !errors.Is(err, ErrTruncated) {
		t.Fatalf("opening archive without footer error = %v, want ErrTruncated", err)
	}
}

var errSyntheticWrite = errors.New("synthetic destination failure")

// limitedWriter accepts at most limit bytes and then fails every write.
type limitedWriter struct {
	buf   bytes.Buffer
	limit int
}

func (w *limitedWriter) Write(p []byte) (int, error) {
	room := w.limit - w.buf.Len()
	if room <= 0 {
		return 0, errSyntheticWrite
	}
	if len(p) > room {
		_, _ = w.buf.Write(p[:room])
		return room, errSyntheticWrite
	}
	return w.buf.Write(p)
}

func TestEncryptWriterDestinationErrorNeverWritesFooter(t *testing.T) {
	pass := []byte(unitPass)
	for _, limit := range []int{HeaderSize, HeaderSize + 10} {
		dst := &limitedWriter{limit: limit}
		w, err := NewEncryptWriter(dst, pass, unitKey, testSealOpts())
		if err != nil {
			t.Fatalf("limit %d: NewEncryptWriter: %v", limit, err)
		}
		if _, err := w.Write(patternBytes(ChunkSize, 5)); !errors.Is(err, errSyntheticWrite) {
			t.Fatalf("limit %d: Write error = %v, want synthetic write error", limit, err)
		}
		before := dst.buf.Len()
		if err := w.Close(); !errors.Is(err, errSyntheticWrite) {
			t.Fatalf("limit %d: Close error = %v, want prior write error", limit, err)
		}
		if dst.buf.Len() != before {
			t.Fatalf("limit %d: Close wrote %d bytes after a prior destination error", limit, dst.buf.Len()-before)
		}
		if err := w.Close(); !errors.Is(err, errSyntheticWrite) {
			t.Fatalf("limit %d: second Close error = %v", limit, err)
		}
		if _, err := tryOpen(dst.buf.Bytes(), pass, unitKey, nil); err == nil {
			t.Fatalf("limit %d: failed writer output opened successfully", limit)
		}
	}
}

type failingReader struct {
	remaining int
}

func (r *failingReader) Read(p []byte) (int, error) {
	if r.remaining <= 0 {
		return 0, errSyntheticWrite
	}
	n := len(p)
	if n > r.remaining {
		n = r.remaining
	}
	for i := 0; i < n; i++ {
		p[i] = byte(i)
	}
	r.remaining -= n
	return n, nil
}

func TestSealSourceErrorAbortsAndDoesNotWriteFooter(t *testing.T) {
	pass := []byte(unitPass)
	var dst bytes.Buffer
	_, err := Seal(&dst, &failingReader{remaining: ChunkSize + 100}, pass, unitKey, testSealOpts())
	if !errors.Is(err, errSyntheticWrite) {
		t.Fatalf("Seal error = %v, want source error", err)
	}
	arc := dst.Bytes()
	if len(arc) != HeaderSize+recordHeaderSize+ChunkSize+tagSize {
		t.Fatalf("failed Seal output length = %d, want header + one full data record (no Footer)", len(arc))
	}
	if _, err := tryOpen(arc, pass, unitKey, nil); !errors.Is(err, ErrTruncated) {
		t.Fatalf("failed Seal output error = %v, want ErrTruncated", err)
	}
}

func TestSealAndOpenDoNotCloseCallerStreams(t *testing.T) {
	pass := []byte(unitPass)
	plain := patternBytes(5000, 9)
	src := &trackingReader{r: bytes.NewReader(plain)}
	dst := &trackingWriter{w: &bytes.Buffer{}}
	if _, err := Seal(dst, src, pass, unitKey, testSealOpts()); err != nil {
		t.Fatal(err)
	}
	if dst.closed || src.closed {
		t.Fatalf("Seal closed a caller stream: dst=%v src=%v", dst.closed, src.closed)
	}
	trackedOut := &trackingWriter{w: &bytes.Buffer{}}
	in := &trackingReader{r: bytes.NewReader(dst.w.(*bytes.Buffer).Bytes())}
	if _, err := Open(trackedOut, in, pass, unitKey, nil); err != nil {
		t.Fatal(err)
	}
	if trackedOut.closed || in.closed {
		t.Fatalf("Open closed a caller stream: dst=%v src=%v", trackedOut.closed, in.closed)
	}
	if !bytes.Equal(trackedOut.w.(*bytes.Buffer).Bytes(), plain) {
		t.Fatalf("Open through tracked streams produced wrong plaintext")
	}
}

func TestAllHeaderBytesAreAuthenticatedOrRejected(t *testing.T) {
	pass := []byte(unitPass)
	arc := mustSeal(t, []byte("header tamper target"), pass, unitKey, testSealOpts())
	for i := 0; i < HeaderSize; i++ {
		bad := cloneBytes(arc)
		bad[i] ^= 0x01
		out, err := tryOpen(bad, pass, unitKey, nil)
		if err == nil {
			t.Fatalf("header byte %d flip produced a successfully opened archive (%d bytes out)", i, len(out))
		}
		requireSentinel(t, err, ErrFormat, ErrUnsupported, ErrResourceLimit, ErrAuthentication, ErrTruncated, ErrTrailingData)
		if len(out) != 0 {
			t.Fatalf("header byte %d flip returned %d plaintext bytes before error", i, len(out))
		}
	}
}

func TestDecryptReaderLifecycle(t *testing.T) {
	pass := []byte(unitPass)
	plain := patternBytes(2*ChunkSize+123, 11)
	arc := mustSeal(t, plain, pass, unitKey, testSealOpts())

	// Tiny reads, Read after EOF, repeated Close.
	r, err := NewDecryptReader(bytes.NewReader(arc), pass, unitKey, nil)
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	buf := make([]byte, 777)
	for {
		n, err := r.Read(buf)
		if n > 0 {
			out.Write(buf[:n])
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("Read: %v", err)
		}
	}
	if !bytes.Equal(out.Bytes(), plain) {
		t.Fatalf("streamed plaintext mismatch")
	}
	if n, err := r.Read(buf); n != 0 || err != io.EOF {
		t.Fatalf("Read after EOF = (%d,%v), want (0,io.EOF)", n, err)
	}
	if err := r.Close(); err != nil {
		t.Fatalf("Close after EOF: %v", err)
	}
	if err := r.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
	// Empty reads are allowed and must not consume state.
	r2, err := NewDecryptReader(bytes.NewReader(arc), pass, unitKey, nil)
	if err != nil {
		t.Fatal(err)
	}
	if n, err := r2.Read(nil); n != 0 || err != nil {
		t.Fatalf("Read(nil) = (%d,%v), want (0,nil)", n, err)
	}
	got := make([]byte, 10)
	if n, err := r2.Read(got); err != nil || n != 10 || !bytes.Equal(got, plain[:10]) {
		t.Fatalf("Read after empty Read = (%d,%v) data=%x", n, err, got)
	}

	// Close without any Read drains and validates the entire stream.
	r3, err := NewDecryptReader(bytes.NewReader(arc), pass, unitKey, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := r3.Close(); err != nil {
		t.Fatalf("Close without Read: %v", err)
	}
	if err := r3.Close(); err != nil {
		t.Fatalf("Close without Read repeated: %v", err)
	}
	if n, err := r3.Read(got); n != 0 || err != io.EOF {
		t.Fatalf("Read after draining Close = (%d,%v), want (0,io.EOF)", n, err)
	}

	// Close after a partial read still validates the unseen remainder.
	r4, err := NewDecryptReader(bytes.NewReader(arc), pass, unitKey, nil)
	if err != nil {
		t.Fatal(err)
	}
	if n, err := r4.Read(got); err != nil || n != 10 {
		t.Fatalf("partial Read = (%d,%v)", n, err)
	}
	if err := r4.Close(); err != nil {
		t.Fatalf("Close after partial read: %v", err)
	}
	if err := r4.Close(); err != nil {
		t.Fatalf("Close after partial read repeated: %v", err)
	}

	// Close returns the same terminal auth error as Read; subsequent calls are
	// stable and never report success.
	bad := cloneBytes(arc)
	first, _ := recordSpans(t, bad)[0].start, 0
	bad[first+8] ^= 0x80
	r5, err := NewDecryptReader(bytes.NewReader(bad), pass, unitKey, nil)
	if err != nil {
		t.Fatalf("tampered data header should still create reader: %v", err)
	}
	_, readErr := r5.Read(got)
	if !errors.Is(readErr, ErrAuthentication) {
		t.Fatalf("tampered Read error = %v, want ErrAuthentication", readErr)
	}
	if _, again := r5.Read(got); !errors.Is(again, ErrAuthentication) {
		t.Fatalf("second Read after auth error = %v, want sticky ErrAuthentication", again)
	}
	c1 := r5.Close()
	c2 := r5.Close()
	if !errors.Is(c1, ErrAuthentication) || !errors.Is(c2, ErrAuthentication) {
		t.Fatalf("Close after auth error = %v / %v, want sticky ErrAuthentication", c1, c2)
	}

	// A truncated stream is detected by Close even if the caller never Read it.
	trunc := arc[:HeaderSize+10]
	r6, err := NewDecryptReader(bytes.NewReader(trunc), pass, unitKey, nil)
	if err != nil {
		t.Fatal(err)
	}
	terr := r6.Close()
	if !errors.Is(terr, ErrTruncated) {
		t.Fatalf("Close of truncated archive = %v, want ErrTruncated", terr)
	}
	if terr2 := r6.Close(); !errors.Is(terr2, ErrTruncated) {
		t.Fatalf("second Close of truncated archive = %v", terr2)
	}
	if _, err := r6.Read(got); !errors.Is(err, ErrTruncated) {
		t.Fatalf("Read after failed Close = %v, want same ErrTruncated", err)
	}
}

func TestRecordTamperingAndChainErrors(t *testing.T) {
	pass := []byte(unitPass)
	plain := patternBytes(2*ChunkSize+123, 13)
	arc := mustSeal(t, plain, pass, unitKey, testSealOpts())
	spans := recordSpans(t, arc)
	if len(spans) != 4 || spans[0].body != ChunkSize+tagSize || spans[1].body != ChunkSize+tagSize || spans[2].body != 123+tagSize || spans[3].typ != recordTypeFooter {
		t.Fatalf("unexpected baseline spans: %s", describeSpans(spans))
	}
	const L0 = ChunkSize
	const L1 = 2 * ChunkSize

	expectErr := func(name string, bad []byte, want error, wantOut int) {
		t.Helper()
		out, err := tryOpen(bad, pass, unitKey, nil)
		requireSentinel(t, err, want)
		if len(out) != wantOut {
			t.Errorf("%s: out length = %d, want %d (only fully authenticated blocks may be returned)", name, len(out), wantOut)
		}
		if wantOut > 0 && !bytes.Equal(out, plain[:wantOut]) {
			t.Errorf("%s: returned bytes are not the authenticated plaintext prefix", name)
		}
	}

	// First data record header field tampering: structural failures before the
	// first block is authenticated.
	base := spans[0].start
	headerCases := []struct {
		name   string
		off    int
		values []byte
	}{
		{"unknown type", 0, []byte{3}},
		{"reserved type zero", 0, []byte{0}},
		{"flags nonzero", 1, []byte{1}},
		{"reserved nonzero", 2, []byte{0x01}},
		{"zero plaintext body", 4, []byte{0, 0, 0, 16}},
		{"too small body", 4, []byte{0, 0, 0, 0}},
		{"too large body", 4, []byte{0, 0x10, 0, 0x11}},
	}
	for _, tc := range headerCases {
		bad := cloneBytes(arc)
		copy(bad[base+tc.off:], tc.values)
		expectErr(tc.name, bad, ErrFormat, 0)
	}

	// Ciphertext/tag bit flips in the first block expose no plaintext.
	for _, off := range []int{8, 8 + 10, 8 + ChunkSize - 1, 8 + ChunkSize, 8 + ChunkSize + 15} {
		bad := cloneBytes(arc)
		bad[base+off] ^= 0x01
		expectErr(fmt.Sprintf("first record byte offset %d", off), bad, ErrAuthentication, 0)
	}
	// A flip in the second block may expose only the first, already
	// authenticated block.
	second := spans[1].start
	for _, off := range []int{8, 8 + 100, 8 + ChunkSize + 10} {
		bad := cloneBytes(arc)
		bad[second+off] ^= 0x01
		expectErr(fmt.Sprintf("second record byte offset %d", off), bad, ErrAuthentication, L0)
	}

	// Every piece is cloned before append so building one mutated archive can
	// never overwrite the baseline archive's backing array.
	seg := func(i int) []byte { return cloneBytes(arc[spans[i].start:spans[i].end]) }
	prefix := func() []byte { return cloneBytes(arc[:spans[0].start]) }
	tailAfter := func(i int) []byte { return cloneBytes(arc[spans[i].end:]) }

	// Swapping the two complete blocks breaks the nonce/index/chain binding.
	swapped := append(append(append(prefix(), seg(1)...), seg(0)...), tailAfter(1)...)
	expectErr("swap data records 0 and 1", swapped, ErrAuthentication, 0)

	// Duplicating the first block immediately after itself: the first copy is
	// valid and returned, the duplicate is rejected.
	dup := append(append(append(prefix(), seg(0)...), seg(0)...), tailAfter(0)...)
	expectErr("duplicate first data record", dup, ErrAuthentication, L0)

	// Deleting the first block fails authentication of the next one.
	deletedFirst := append(append(prefix(), seg(1)...), tailAfter(1)...)
	expectErr("delete first data record", deletedFirst, ErrAuthentication, 0)
	// Deleting the middle block also breaks the chain.
	deletedMiddle := append(append(append(prefix(), seg(0)...), seg(2)...), tailAfter(2)...)
	expectErr("delete middle data record", deletedMiddle, ErrAuthentication, L0)
	// Deleting the final data record makes the footer's prevTag/count wrong.
	deletedLast := append(append(append(prefix(), seg(0)...), seg(1)...), seg(3)...)
	expectErr("delete final data record", deletedLast, ErrAuthentication, L1)

	// Footer ciphertext/tag tampering is authentication failure after all data.
	for _, off := range []int{0, 1, 3, 4, 7, 8, 10, 8 + 32 - 1, 8 + 32, 8 + 40} {
		bad := cloneBytes(arc)
		bad[spans[3].start+off] ^= 0x01
		out, err := tryOpen(bad, pass, unitKey, nil)
		if err == nil {
			t.Fatalf("footer offset %d tamper succeeded", off)
		}
		if off < 4 || off == 4 || off == 7 {
			// Type/flags/reserved/body-length mutations are structural. Some
			// flips may make the type a data record, which then fails auth or
			// truncation after all data; all are still rejections.
			requireSentinel(t, err, ErrFormat, ErrAuthentication, ErrTruncated, ErrTrailingData)
		} else {
			requireSentinel(t, err, ErrAuthentication)
		}
		if len(out) != len(plain) || !bytes.Equal(out, plain) {
			t.Errorf("footer offset %d tamper returned %d bytes, want all authenticated plaintext", off, len(out))
		}
	}

	// Replace the footer with a valid footer from another archive: tags no
	// longer bind to this header/chain/counts.
	other := mustSeal(t, patternBytes(len(plain), 99), pass, unitKey, testSealOpts())
	otherSpans := recordSpans(t, other)
	foreignFooter := append(prefix(), append(seg(0), append(seg(1), append(seg(2), other[otherSpans[3].start:]...)...)...)...)
	expectErr("foreign footer", foreignFooter, ErrAuthentication, len(plain))

	// Truncations at record and body boundaries.
	truncations := []struct {
		name string
		cut  int
		want error
		out  int
	}{
		{"only header", HeaderSize, ErrTruncated, 0},
		{"partial first record header", HeaderSize + 5, ErrTruncated, 0},
		{"inside first body", spans[0].start + 8 + 10, ErrTruncated, 0},
		{"exactly after first record", spans[0].end, ErrTruncated, L0},
		{"after second record", spans[1].end, ErrTruncated, L1},
		{"before last data record/footer", spans[2].start, ErrTruncated, L1},
		{"inside footer header", spans[3].start + 4, ErrTruncated, len(plain)},
		{"inside footer body", len(arc) - 20, ErrTruncated, len(plain)},
		{"drop final footer byte", len(arc) - 1, ErrTruncated, len(plain)},
		{"drop entire footer", spans[3].start, ErrTruncated, len(plain)},
	}
	for _, tc := range truncations {
		expectErr(tc.name, cloneBytes(arc[:tc.cut]), tc.want, tc.out)
	}

	// Anything after a valid Footer is trailing data, including zero bytes,
	// a complete extra data record, or another Footer.
	trailingCases := map[string][]byte{
		"one zero byte":     {0},
		"one nonzero byte":  {0xff},
		"extra data record": seg(0),
		"extra footer":      seg(3),
	}
	for name, suffix := range trailingCases {
		bad := append(cloneBytes(arc), suffix...)
		expectErr("trailing "+name, bad, ErrTrailingData, len(plain))
	}
	// Empty archives reject trailing data too.
	emptyArc := mustSeal(t, nil, pass, unitKey, testSealOpts())
	expectErr("trailing after empty-archive footer", append(cloneBytes(emptyArc), 0), ErrTrailingData, 0)
}

func TestForgedChainsNoncanonicalAndCountMismatch(t *testing.T) {
	pass := []byte(unitPass)
	f := newForge(t, pass, unitKey)

	// An independently encoded archive (using the frozen layout directly)
	// must be accepted by the production reader.
	full := patternBytes(ChunkSize, 21)
	short := patternBytes(17, 22)
	indep := f.buildValidRecordChain([][]byte{full, short}, 2, uint64(ChunkSize+17), labelEOF)
	out, err := tryOpen(indep, pass, unitKey, nil)
	if err != nil {
		t.Fatalf("independently forged valid archive rejected: %v", err)
	}
	if !bytes.Equal(out, append(cloneBytes(full), short...)) {
		t.Fatalf("independently forged valid archive decrypted incorrectly")
	}
	// Empty chain, independently encoded.
	emptyIndep := f.buildValidRecordChain(nil, 0, 0, labelEOF)
	if out, err := tryOpen(emptyIndep, pass, unitKey, nil); err != nil || len(out) != 0 {
		t.Fatalf("independently forged empty archive rejected: out=%d err=%v", len(out), err)
	}

	expect := func(name string, bad []byte, want error, wantOut int) {
		t.Helper()
		out, err := tryOpen(bad, pass, unitKey, nil)
		requireSentinel(t, err, want)
		if len(out) != wantOut {
			t.Errorf("%s: out length = %d, want %d", name, len(out), wantOut)
		}
	}
	// Two short blocks: the second data record after a short block is invalid.
	twoShort := f.buildValidRecordChain([][]byte{{1, 2, 3}, {4, 5, 6}}, 2, 6, labelEOF)
	expect("data after short block", twoShort, ErrFormat, 3)

	// A zero-length data record is forbidden even with a valid tag.
	zeroRec, zeroTag := f.dataRecord(0, [16]byte{}, nil, recordTypeData, nil, 0)
	zeroChain := append(cloneBytes(f.rawHdr), zeroRec...)
	zeroChain = append(zeroChain, f.footerRecord(1, 0, zeroTag, labelEOF)...)
	expect("zero-length data record", zeroChain, ErrFormat, 0)

	// A body_len above 1 MiB + tag is rejected before reading the body.
	tooBig, _ := f.dataRecord(0, [16]byte{}, make([]byte, ChunkSize+1), recordTypeData, nil, 0)
	tooBigChain := append(cloneBytes(f.rawHdr), tooBig...)
	tooBigChain = append(tooBigChain, f.footerRecord(0, 0, [16]byte{}, labelEOF)...)
	expect("data record over 1 MiB", tooBigChain, ErrFormat, 0)

	// Footer authenticated but with a noncanonical label or wrong counts.
	badLabel := f.buildValidRecordChain([][]byte{full, short}, 2, uint64(ChunkSize+17), []byte("ARGSEAL1/eof/v2\x00"))
	expect("wrong EOF label", badLabel, ErrFormat, ChunkSize+17)
	var wrongN []byte
	{
		var prev [16]byte
		var chain []byte
		chain = append(chain, f.rawHdr...)
		r0, t0 := f.dataRecord(0, prev, full, recordTypeData, nil, 0)
		chain = append(chain, r0...)
		r1, t1 := f.dataRecord(1, t0, short, recordTypeData, nil, 0)
		chain = append(chain, r1...)
		chain = append(chain, f.footerRecordValues(2, uint64(ChunkSize+17), 1, uint64(ChunkSize+17), t1, labelEOF)...)
		wrongN = chain
	}
	expect("footer record count mismatch", wrongN, ErrFormat, ChunkSize+17)
	wrongTotal := cloneBytes(f.rawHdr)
	{
		var prev [16]byte
		r0, t0 := f.dataRecord(0, prev, full, recordTypeData, nil, 0)
		wrongTotal = append(wrongTotal, r0...)
		r1, t1 := f.dataRecord(1, t0, short, recordTypeData, nil, 0)
		wrongTotal = append(wrongTotal, r1...)
		wrongTotal = append(wrongTotal, f.footerRecordValues(2, uint64(ChunkSize+17), 2, uint64(ChunkSize+18), t1, labelEOF)...)
	}
	expect("footer total length mismatch", wrongTotal, ErrFormat, ChunkSize+17)

	// Footer body_len 47 (with a valid tag over 32 bytes at the right place) is
	// rejected structurally before its tag can be checked.
	badFooterLen := cloneBytes(emptyIndep)
	binary.BigEndian.PutUint32(badFooterLen[HeaderSize+4:HeaderSize+8], 47)
	expect("footer body_len 47", badFooterLen, ErrFormat, 0)

	// Unknown record type and nonzero record flags/reserved.
	for _, tc := range []struct {
		name string
		typ  byte
		flag byte
		res  uint16
	}{
		{"unknown type", 9, 0, 0},
		{"data flags", recordTypeData, 1, 0},
		{"footer flags", recordTypeFooter, 2, 0},
		{"data reserved", recordTypeData, 0, 1},
	} {
		bad := cloneBytes(emptyIndep)
		bad[HeaderSize] = tc.typ
		bad[HeaderSize+1] = tc.flag
		binary.BigEndian.PutUint16(bad[HeaderSize+2:HeaderSize+4], tc.res)
		expect(tc.name, bad, ErrFormat, 0)
	}
}

func TestInspectReadsOnlyHeaderAndDoesNotAuthenticate(t *testing.T) {
	pass := []byte(unitPass)
	arc := mustSeal(t, patternBytes(5000, 31), pass, unitKey, testSealOpts())
	wantH, err := Inspect(bytes.NewReader(arc), nil)
	if err != nil {
		t.Fatal(err)
	}
	if wantH.PayloadKind != KindOpaque || wantH.Params != testParams() || wantH.ChunkSize != ChunkSize {
		t.Fatalf("inspect returned unexpected header: %+v", wantH)
	}
	// Corrupt data ciphertext and truncate the body: only the Header matters.
	bodyBad := cloneBytes(arc)
	bodyBad[HeaderSize+8] ^= 0xff
	if h, err := Inspect(bytes.NewReader(bodyBad[:HeaderSize]), nil); err != nil || *h != *wantH {
		t.Fatalf("Inspect does not stop after the header: h=%+v err=%v", h, err)
	}
	if _, err := Inspect(bytes.NewReader(arc[:HeaderSize-1]), nil); !errors.Is(err, ErrTruncated) {
		t.Fatalf("Inspect of short header error = %v, want ErrTruncated", err)
	}
	badMagic := cloneBytes(arc)
	badMagic[0] = 'X'
	if _, err := Inspect(bytes.NewReader(badMagic), nil); !errors.Is(err, ErrFormat) {
		t.Fatalf("Inspect of bad magic error = %v, want ErrFormat", err)
	}
	// Inspect's reader must not be advanced beyond the 134 bytes it needs.
	lr := &countingLimitReader{r: bytes.NewReader(arc), limit: HeaderSize}
	if _, err := Inspect(lr, nil); err != nil {
		t.Fatalf("Inspect with header-only source: %v", err)
	}
	if lr.n != HeaderSize {
		t.Fatalf("Inspect consumed %d bytes, want only HeaderSize", lr.n)
	}
}

type countingLimitReader struct {
	r     io.Reader
	limit int
	n     int
}

func (c *countingLimitReader) Read(p []byte) (int, error) {
	if c.n >= c.limit {
		return 0, io.EOF
	}
	if len(p) > c.limit-c.n {
		p = p[:c.limit-c.n]
	}
	n, err := c.r.Read(p)
	c.n += n
	return n, err
}

func TestManySmallWritesFormCanonicalBlocks(t *testing.T) {
	pass := []byte(unitPass)
	var buf bytes.Buffer
	w, err := NewEncryptWriter(&buf, pass, unitKey, testSealOpts())
	if err != nil {
		t.Fatal(err)
	}
	plain := patternBytes(2*ChunkSize+4321, 41)
	for off := 0; off < len(plain); {
		n := 4093
		if off+n > len(plain) {
			n = len(plain) - off
		}
		got, err := w.Write(plain[off : off+n])
		if err != nil || got != n {
			t.Fatalf("Write at %d = (%d,%v), want (%d,nil)", off, got, err, n)
		}
		off += n
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	spans := recordSpans(t, buf.Bytes())
	if len(spans) != 4 || spans[0].body != ChunkSize+tagSize || spans[1].body != ChunkSize+tagSize || spans[2].body != 4321+tagSize || spans[3].typ != recordTypeFooter {
		t.Fatalf("many small writes were not coalesced canonically: %s", describeSpans(spans))
	}
	if out, err := tryOpen(buf.Bytes(), pass, unitKey, nil); err != nil || !bytes.Equal(out, plain) {
		t.Fatalf("many-small-writes round trip failed: err=%v", err)
	}
}

func TestWrongPassphraseUnifiedAuthentication(t *testing.T) {
	pass := []byte(unitPass)
	arc := mustSeal(t, []byte("credential test"), pass, unitKey, testSealOpts())
	for _, tc := range []struct {
		name string
		pass []byte
	}{
		{"wrong passphrase", []byte("another valid passphrase")},
		{"short old-style passphrase", []byte("old")},
	} {
		if _, err := tryOpen(arc, tc.pass, unitKey, nil); !errors.Is(err, ErrAuthentication) {
			t.Errorf("%s: error = %v, want ErrAuthentication", tc.name, err)
		}
	}
	if strings.Contains(ErrAuthentication.Error(), "keyfile") == false {
		t.Logf("sentinel text: %v", ErrAuthentication)
	}
}
