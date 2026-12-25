package argoseal

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"

	"golang.org/x/crypto/chacha20poly1305"
)

const unitPass = "ArgoSeal unit-test passphrase"

var unitKey = []byte("unit-test-keyfile\x00raw-bytes")

func testParams() Params {
	return Params{MemoryKiB: 64, Time: 1, Threads: 1, ROMRounds: 8}
}

func testSealOpts() *SealOptions {
	return &SealOptions{Params: testParams()}
}

func patternBytes(n int, seed byte) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte((i*131 + int(seed)*17 + (i >> 8)) & 0xff)
	}
	return b
}

func mustSeal(t *testing.T, plain, pass, key []byte, opts *SealOptions) []byte {
	t.Helper()
	var buf bytes.Buffer
	if _, err := Seal(&buf, bytes.NewReader(plain), pass, key, opts); err != nil {
		t.Fatalf("Seal: %v", err)
	}
	return buf.Bytes()
}

func tryOpen(archive, pass, key []byte, opts *OpenOptions) ([]byte, error) {
	var out bytes.Buffer
	_, err := Open(&out, bytes.NewReader(archive), pass, key, opts)
	return out.Bytes(), err
}

func cloneBytes(b []byte) []byte { return append([]byte(nil), b...) }

type recordSpan struct {
	start int // offset of the 8-byte record header
	end   int // offset just past the record body
	typ   byte
	body  uint32
}

// recordSpans parses only the outer record framing of a valid archive.
func recordSpans(t *testing.T, archive []byte) []recordSpan {
	t.Helper()
	if len(archive) < HeaderSize {
		t.Fatalf("archive shorter than header: %d", len(archive))
	}
	off := HeaderSize
	var out []recordSpan
	for {
		if off+recordHeaderSize > len(archive) {
			t.Fatalf("missing record header at %d (len %d)", off, len(archive))
		}
		typ := archive[off]
		body := binary.BigEndian.Uint32(archive[off+4 : off+8])
		end := off + recordHeaderSize + int(body)
		if end > len(archive) {
			t.Fatalf("record at %d overruns archive (end %d > %d)", off, end, len(archive))
		}
		out = append(out, recordSpan{start: off, end: end, typ: typ, body: body})
		off = end
		if typ == recordTypeFooter {
			break
		}
	}
	if off != len(archive) {
		t.Fatalf("trailing bytes after footer framing: %d", len(archive)-off)
	}
	return out
}

// forge wraps a real encrypted Header so tests can hand-build noncanonical
// record sequences (short non-final blocks, wrong footer counts, ...).
type forge struct {
	t      *testing.T
	pass   []byte
	key    []byte
	header Header
	rawHdr []byte
	h      [32]byte
	dek    [32]byte
	prefix [16]byte
}

func newForge(t *testing.T, pass, key []byte) *forge {
	t.Helper()
	var buf bytes.Buffer
	w, err := NewEncryptWriter(&buf, pass, key, testSealOpts())
	if err != nil {
		t.Fatalf("forge header: %v", err)
	}
	if err := w.Close(); err != nil {
		t.Fatalf("forge header close: %v", err)
	}
	h := w.Header()
	raw, err := marshalHeader(h)
	if err != nil {
		t.Fatal(err)
	}
	kc, _ := kctx(h)
	npw, _ := normalizePassphrase(pass, false)
	present := key != nil
	tr, err := deriveKDF(npw, key, present, kc, h.Salt, h.Params)
	if err != nil {
		t.Fatal(err)
	}
	defer clearTrace(&tr)
	ka, _ := chacha20poly1305.NewX(tr.KEK[:])
	aadWrap := append(append(append([]byte{}, labelWrap...), kc[:]...), h.NoncePrefix[:]...)
	dek, err := ka.Open(nil, nonceWrap(h.NoncePrefix), h.WrappedDEK[:], aadWrap)
	if err != nil || len(dek) != 32 {
		t.Fatalf("forge recover DEK: %v", err)
	}
	f := &forge{t: t, pass: pass, key: key, header: h, rawHdr: raw[:], h: sha256.Sum256(raw[:]), prefix: h.NoncePrefix}
	copy(f.dek[:], dek)
	return f
}

func be64(v uint64) []byte {
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], v)
	return b[:]
}

func (f *forge) nonce(counter uint64) []byte {
	n := make([]byte, 24)
	copy(n[:16], f.prefix[:])
	binary.BigEndian.PutUint64(n[16:], counter)
	return n
}

func (f *forge) dataRecord(i uint64, prev [16]byte, chunk []byte, typ byte, bodyLenOverride *uint32, flags byte) ([]byte, [16]byte) {
	f.t.Helper()
	var tag [16]byte
	bodyLen := uint32(len(chunk) + 16)
	if bodyLenOverride != nil {
		bodyLen = *bodyLenOverride
	}
	var rh [8]byte
	rh[0] = typ
	rh[1] = flags
	binary.BigEndian.PutUint32(rh[4:], bodyLen)
	aad := append([]byte{}, labelChunk...)
	aad = append(aad, rh[:]...)
	aad = append(aad, f.h[:]...)
	aad = append(aad, be64(i)...)
	aad = append(aad, prev[:]...)
	aead, _ := chacha20poly1305.NewX(f.dek[:])
	body := aead.Seal(nil, f.nonce(i), chunk, aad)
	rec := append(rh[:], body...)
	copy(tag[:], body[len(body)-16:])
	return rec, tag
}

func (f *forge) footerRecord(n, total uint64, prev [16]byte, eofLabel []byte) []byte {
	return f.footerRecordValues(n, total, n, total, prev, eofLabel)
}

// footerRecordValues allows the counts used in the AAD to differ from those
// written into the plaintext. The reader authenticates with the actual counts
// it has observed and only then compares the decrypted counts, so this is how
// a tag-valid but semantically wrong footer is constructed.
func (f *forge) footerRecordValues(aadN, aadTotal, plainN, plainTotal uint64, prev [16]byte, eofLabel []byte) []byte {
	f.t.Helper()
	var rh [8]byte
	rh[0] = recordTypeFooter
	binary.BigEndian.PutUint32(rh[4:], 48)
	plain := make([]byte, 32)
	copy(plain[:16], eofLabel)
	binary.BigEndian.PutUint64(plain[16:24], plainN)
	binary.BigEndian.PutUint64(plain[24:32], plainTotal)
	aad := append([]byte{}, labelFooter...)
	aad = append(aad, rh[:]...)
	aad = append(aad, f.h[:]...)
	aad = append(aad, be64(aadN)...)
	aad = append(aad, be64(aadTotal)...)
	aad = append(aad, prev[:]...)
	aead, _ := chacha20poly1305.NewX(f.dek[:])
	body := aead.Seal(nil, f.nonce(counterFooter), plain, aad)
	return append(rh[:], body...)
}

// buildValidRecordChain is a spec-literal encoder used to prove the reader
// accepts an independently constructed archive.
func (f *forge) buildValidRecordChain(chunks [][]byte, n, total uint64, eofLabel []byte) []byte {
	f.t.Helper()
	out := append([]byte{}, f.rawHdr...)
	var prev [16]byte
	for i, c := range chunks {
		rec, tag := f.dataRecord(uint64(i), prev, c, recordTypeData, nil, 0)
		out = append(out, rec...)
		prev = tag
	}
	out = append(out, f.footerRecord(n, total, prev, eofLabel)...)
	return out
}

type trackingReader struct {
	r      io.Reader
	closed bool
}

func (t *trackingReader) Read(p []byte) (int, error) { return t.r.Read(p) }
func (t *trackingReader) Close() error               { t.closed = true; return nil }

type trackingWriter struct {
	w      io.Writer
	closed bool
}

func (t *trackingWriter) Write(p []byte) (int, error) { return t.w.Write(p) }
func (t *trackingWriter) Close() error                { t.closed = true; return nil }

func hexLower(b []byte) string { return hex.EncodeToString(b) }

func requireSentinel(t *testing.T, err error, allowed ...error) {
	t.Helper()
	if err == nil {
		t.Fatalf("expected an error, got nil")
	}
	for _, a := range allowed {
		if errors.Is(err, a) {
			return
		}
	}
	names := make([]string, len(allowed))
	for i, a := range allowed {
		names[i] = a.Error()
	}
	t.Fatalf("error %v does not wrap any of %s", err, strings.Join(names, ", "))
}

func describeSpans(spans []recordSpan) string {
	return fmt.Sprint(spans)
}
