package argoseal

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"math"
	"strings"
	"testing"

	"golang.org/x/crypto/chacha20poly1305"
)

func t1TestArchive(t *testing.T, plain []byte, opts *T1SealOptions) []byte {
	t.Helper()
	if opts == nil {
		opts = &T1SealOptions{Params: selftestParams()}
	}
	var out bytes.Buffer
	if _, err := T1Seal(&out, bytes.NewReader(plain), []byte("ArgoSeal T1 stream test passphrase"), []byte("T1 stream keyfile"), opts); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

type t1TestRecord struct {
	raw  []byte
	hdr  []byte
	body []byte
}

func t1TestRecords(t *testing.T, archive []byte) ([]byte, []t1TestRecord) {
	t.Helper()
	if len(archive) < T1HeaderSize {
		t.Fatalf("archive shorter than T1 header: %d", len(archive))
	}
	header := archive[:T1HeaderSize]
	var out []t1TestRecord
	for off := T1HeaderSize; off < len(archive); {
		if off+8 > len(archive) {
			t.Fatalf("truncated record header at %d", off)
		}
		h := archive[off : off+8]
		bodyLen := int(binary.BigEndian.Uint32(h[4:8]))
		if bodyLen < 0 || off+8+bodyLen > len(archive) {
			t.Fatalf("invalid record body_len %d at %d", bodyLen, off)
		}
		out = append(out, t1TestRecord{raw: archive[off : off+8+bodyLen], hdr: h, body: archive[off+8 : off+8+bodyLen]})
		off += 8 + bodyLen
	}
	return header, out
}

func t1TestJoin(header []byte, recs ...t1TestRecord) []byte {
	out := append([]byte(nil), header...)
	for _, r := range recs {
		out = append(out, r.raw...)
	}
	return out
}

// t1TestDecryptFooter independently decrypts the records and Footer to report
// the authenticated counts emitted by the writer. It is test-only.
func t1TestDecryptFooter(t *testing.T, archive, pass, keyfile []byte) (uint64, uint64) {
	t.Helper()
	r, err := NewT1DecryptReader(bytes.NewReader(archive), pass, keyfile, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer r.release()
	_, recs := t1TestRecords(t, archive)
	aead, err := chacha20poly1305.NewX(r.dek[:])
	if err != nil {
		t.Fatal(err)
	}
	var prev [16]byte
	var index, total uint64
	for i := 0; i+1 < len(recs); i++ {
		rec := recs[i]
		var rh [8]byte
		copy(rh[:], rec.hdr)
		frame, err := aead.Open(nil, nonceData(r.header.NoncePrefix, index), rec.body, t1ChunkAAD(rh, r.h, index, prev))
		if err != nil {
			t.Fatalf("decrypt data record %d: %v", index, err)
		}
		if len(frame) < 8 {
			t.Fatalf("data record frame too short: %d", len(frame))
		}
		total += uint64(binary.BigEndian.Uint32(frame[4:8]))
		copy(prev[:], rec.body[len(rec.body)-tagSize:])
		index++
	}
	footer := recs[len(recs)-1]
	var rh [8]byte
	copy(rh[:], footer.hdr)
	plain, err := aead.Open(nil, nonceFooter(r.header.NoncePrefix), footer.body, t1FooterAAD(rh, r.h, index, total, prev))
	if err != nil {
		t.Fatalf("decrypt footer: %v", err)
	}
	if len(plain) != 32 || !bytes.Equal(plain[:16], t1LabelEOF) {
		t.Fatalf("footer plaintext label/length invalid: %d", len(plain))
	}
	return binary.BigEndian.Uint64(plain[16:24]), binary.BigEndian.Uint64(plain[24:32])
}

func t1TestWriteDataFrame(t *testing.T, w *T1EncryptWriter, frame []byte, totalIncrement uint64) {
	t.Helper()
	aead, err := chacha20poly1305.NewX(w.dek[:])
	if err != nil {
		t.Fatal(err)
	}
	rh := recordHeader(recordTypeData, uint32(len(frame)+tagSize))
	aad := t1ChunkAAD(rh, w.h, w.index, w.prevTag)
	body := aead.Seal(nil, nonceData(w.header.NoncePrefix, w.index), frame, aad)
	rec := append(rh[:], body...)
	if err := writeAll(w.dst, rec); err != nil {
		t.Fatal(err)
	}
	copy(w.prevTag[:], body[len(body)-tagSize:])
	w.index++
	w.total += totalIncrement
}

func TestT1RoundTripSizesRecordStructureAndFooter(t *testing.T) {
	pass := []byte("ArgoSeal T1 stream test passphrase")
	keyfile := []byte("T1 stream keyfile")
	for _, size := range []int{0, 1, ChunkSize - 1, ChunkSize, ChunkSize + 1, 2*ChunkSize + 777} {
		plain := make([]byte, size)
		for i := range plain {
			plain[i] = byte((i*131 + 17) & 0xff)
		}
		var sealed bytes.Buffer
		h, err := T1Seal(&sealed, bytes.NewReader(plain), pass, keyfile, &T1SealOptions{Params: selftestParams(), Codec: T1CodecAuto})
		if err != nil {
			t.Fatalf("size %d seal: %v", size, err)
		}
		if h.Suite != T1Suite || h.TransformID != T1TransformNone || h.PayloadKind != KindOpaque {
			t.Fatalf("size %d unexpected header: %+v", size, h)
		}
		var out bytes.Buffer
		if _, err := T1Open(&out, bytes.NewReader(sealed.Bytes()), pass, keyfile, nil); err != nil {
			t.Fatalf("size %d open: %v", size, err)
		}
		if !bytes.Equal(out.Bytes(), plain) {
			t.Fatalf("size %d plaintext mismatch", size)
		}
		_, recs := t1TestRecords(t, sealed.Bytes())
		wantData := uint64((size + ChunkSize - 1) / ChunkSize)
		if uint64(len(recs)-1) != wantData {
			t.Errorf("size %d: %d data records, want %d", size, len(recs)-1, wantData)
		}
		for i, rec := range recs {
			if i < len(recs)-1 {
				if rec.hdr[0] != recordTypeData {
					t.Errorf("size %d record %d type=%d, want data", size, i, rec.hdr[0])
				}
				bodyLen := int(binary.BigEndian.Uint32(rec.hdr[4:8]))
				if bodyLen < 25 || bodyLen > t1MaxRecordBodyLen {
					t.Errorf("size %d record %d body_len %d out of range", size, i, bodyLen)
				}
				encodedLen := bodyLen - 24
				if encodedLen < 1 || encodedLen > ChunkSize {
					t.Errorf("size %d record %d encoded_len %d out of range", size, i, encodedLen)
				}
				if got := len(rec.body) - tagSize; got != encodedLen+t1FrameHeaderSize {
					t.Errorf("size %d record %d decrypted frame len=%d, want encoded_len+8=%d", size, i, got, encodedLen+8)
				}
			} else {
				if rec.hdr[0] != recordTypeFooter || len(rec.body) != 48 {
					t.Errorf("size %d final record is not a 48-byte footer", size)
				}
			}
		}
		n, total := t1TestDecryptFooter(t, sealed.Bytes(), pass, keyfile)
		if n != wantData || total != uint64(size) {
			t.Errorf("size %d Footer counts n=%d total=%d, want %d/%d", size, n, total, wantData, size)
		}
		if size == 0 && len(sealed.Bytes()) != T1HeaderSize+8+48 {
			t.Errorf("empty archive length=%d, want header+footer only", len(sealed.Bytes()))
		}
	}
}

func TestT1RecordTamperReorderDeleteTruncateTrailingAndSplice(t *testing.T) {
	pass := []byte("ArgoSeal T1 stream test passphrase")
	keyfile := []byte("T1 stream keyfile")
	plain := make([]byte, 2*ChunkSize+777)
	for i := range plain {
		plain[i] = byte((i*29 + 7) & 0xff)
	}
	base := t1TestArchive(t, plain, nil)
	header, recs := t1TestRecords(t, base)
	if len(recs) != 4 {
		t.Fatalf("expected 3 data records + footer, got %d", len(recs))
	}
	otherPlain := make([]byte, ChunkSize+5)
	for i := range otherPlain {
		otherPlain[i] = byte(i*7 + 3)
	}
	other := t1TestArchive(t, otherPlain, nil)
	otherHeader, otherRecs := t1TestRecords(t, other)

	expectFail := func(name string, data []byte, want error) {
		t.Helper()
		var out bytes.Buffer
		_, err := T1Open(&out, bytes.NewReader(data), pass, keyfile, nil)
		if err == nil {
			t.Errorf("%s: T1Open succeeded", name)
			return
		}
		if want != nil && !errors.Is(err, want) {
			t.Errorf("%s: err=%v, want %v", name, err, want)
		}
	}
	detached := func() ([]byte, []t1TestRecord) {
		bad := append([]byte(nil), base...)
		_, rs := t1TestRecords(t, bad)
		return bad, rs
	}
	bad, rs := detached()
	rs[0].hdr[1] ^= 0x01 // record flags
	expectFail("data record flags", bad, ErrFormat)
	bad, rs = detached()
	rs[0].body[0] ^= 0x01
	expectFail("first data ciphertext", bad, ErrAuthentication)
	bad, rs = detached()
	rs[1].body[len(rs[1].body)-1] ^= 0x01
	expectFail("second data tag", bad, ErrAuthentication)
	bad, rs = detached()
	rs[len(rs)-1].body[len(rs[len(rs)-1].body)-1] ^= 0x01
	expectFail("footer tag", bad, ErrAuthentication)
	bad, rs = detached()
	rs[0].hdr[4] = 0xff
	rs[0].hdr[5] = 0xff
	rs[0].hdr[6] = 0xff
	rs[0].hdr[7] = 0xff
	expectFail("oversized body_len", bad, nil)

	expectFail("reorder records", t1TestJoin(header, recs[1], recs[0], recs[2], recs[3]), ErrAuthentication)
	expectFail("duplicate first record", t1TestJoin(header, recs[0], recs[0], recs[1], recs[2], recs[3]), ErrAuthentication)
	expectFail("delete middle record", t1TestJoin(header, recs[0], recs[2], recs[3]), ErrAuthentication)
	expectFail("truncate data record", base[:len(base)-100], nil)
	expectFail("remove footer", base[:len(base)-56], ErrTruncated)
	expectFail("truncate footer", base[:len(base)-1], ErrTruncated)

	expectFail("append zero byte", append(append([]byte(nil), base...), 0), ErrTrailingData)
	expectFail("append one byte", append(append([]byte(nil), base...), 0x42), ErrTrailingData)
	expectFail("append second archive", append(append([]byte(nil), base...), other...), ErrTrailingData)
	expectFail("append a data record after footer", t1TestJoin(header, recs[0], recs[1], recs[2], recs[3], recs[0]), ErrTrailingData)
	expectFail("replace footer from another archive", t1TestJoin(header, recs[0], recs[1], recs[2], otherRecs[len(otherRecs)-1]), ErrAuthentication)
	expectFail("replace first data record with other archive record", t1TestJoin(header, otherRecs[0], recs[1], recs[2], recs[3]), ErrAuthentication)
	expectFail("other archive header with this archive records", t1TestJoin(otherHeader, recs[0], recs[1], recs[2], recs[3]), ErrAuthentication)
	expectFail("header from other archive with full other records", t1TestJoin(otherHeader, recs[0], recs[1], recs[2], recs[3]), ErrAuthentication)

	// A failed frame must not leak any of that frame's plaintext. Tampering the
	// first data record of a one-record archive yields zero output; tampering
	// the second record of a multi-record archive yields only the first frame.
	single := t1TestArchive(t, []byte("one short frame that must not leak on authentication failure"), nil)
	_, singleRecs := t1TestRecords(t, single)
	singleBad := append([]byte(nil), single...)
	_, singleBadRecs := t1TestRecords(t, singleBad)
	singleBadRecs[0].body[0] ^= 0x01
	var singleOut bytes.Buffer
	if _, err := T1Open(&singleOut, bytes.NewReader(singleBad), pass, keyfile, nil); !errors.Is(err, ErrAuthentication) || singleOut.Len() != 0 {
		t.Errorf("tampered one-record archive: out=%d err=%v", singleOut.Len(), err)
	}

	multiBad := append([]byte(nil), base...)
	_, multiBadRecs := t1TestRecords(t, multiBad)
	multiBadRecs[1].body[0] ^= 0x01
	r, err := NewT1DecryptReader(bytes.NewReader(multiBad), pass, keyfile, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer r.release()
	first := make([]byte, ChunkSize)
	if n, err := io.ReadFull(r, first); err != nil || n != ChunkSize {
		t.Fatalf("read first authenticated frame: n=%d err=%v", n, err)
	}
	var one [1]byte
	if n, err := r.Read(one[:]); n != 0 || !errors.Is(err, ErrAuthentication) {
		t.Errorf("read tampered second frame: n=%d err=%v, want 0/ErrAuthentication", n, err)
	}
	_ = singleRecs
}

func TestT1ShortFrameFollowedByDataAndEmptyDataFrame(t *testing.T) {
	pass := []byte("ArgoSeal T1 stream test passphrase")
	keyfile := []byte("T1 stream keyfile")
	var buf bytes.Buffer
	w, err := NewT1EncryptWriter(&buf, pass, keyfile, &T1SealOptions{Params: selftestParams(), Codec: T1CodecRaw})
	if err != nil {
		t.Fatal(err)
	}
	if err := w.encryptAndWrite([]byte("short frame")); err != nil {
		t.Fatal(err)
	}
	if err := w.encryptAndWrite(make([]byte, ChunkSize)); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if _, err := T1Open(&out, bytes.NewReader(buf.Bytes()), pass, keyfile, nil); !errors.Is(err, ErrFormat) {
		t.Errorf("short frame followed by data: err=%v, want ErrFormat", err)
	}

	// A syntactically valid AEAD record containing a Frame with decoded_len=0
	// must fail decoding (there is no empty data frame in the format).
	var emptyBuf bytes.Buffer
	ew, err := NewT1EncryptWriter(&emptyBuf, pass, keyfile, &T1SealOptions{Params: selftestParams(), Codec: T1CodecRaw})
	if err != nil {
		t.Fatal(err)
	}
	emptyFrame := t1TestFrame(T1FrameCodecRaw, 0, []byte{0})
	t1TestWriteDataFrame(t, ew, emptyFrame, 0)
	if err := ew.Close(); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if _, err := T1Open(&out, bytes.NewReader(emptyBuf.Bytes()), pass, keyfile, nil); !errors.Is(err, ErrFormat) {
		t.Errorf("empty decoded data frame: err=%v, want ErrFormat", err)
	}
	if out.Len() != 0 {
		t.Errorf("empty decoded data frame leaked %d bytes", out.Len())
	}
}

func TestT1MaxOutputBytesBoundaryAndOverflowSafeCheck(t *testing.T) {
	pass := []byte("ArgoSeal T1 stream test passphrase")
	keyfile := []byte("T1 stream keyfile")
	plain := make([]byte, 2*ChunkSize+777)
	for i := range plain {
		plain[i] = byte((i*17 + 5) & 0xff)
	}
	archive := t1TestArchive(t, plain, nil)
	total := uint64(len(plain))
	for _, tc := range []struct {
		name  string
		limit uint64
		want  error
	}{
		{"exact total allowed", total, nil},
		{"one byte over", total - 1, ErrResourceLimit},
		{"exactly one frame allowed", ChunkSize, ErrResourceLimit},
		{"less than first frame", ChunkSize - 1, ErrResourceLimit},
		{"much smaller", 1, ErrResourceLimit},
	} {
		var out bytes.Buffer
		_, err := T1Open(&out, bytes.NewReader(archive), pass, keyfile, &T1OpenOptions{MaxOutputBytes: tc.limit})
		if tc.want == nil {
			if err != nil || !bytes.Equal(out.Bytes(), plain) {
				t.Errorf("%s: err=%v out=%d", tc.name, err, out.Len())
			}
		} else if !errors.Is(err, tc.want) {
			t.Errorf("%s: err=%v, want %v", tc.name, err, tc.want)
		}
	}
	var out bytes.Buffer
	_, _ = T1Open(&out, bytes.NewReader(archive), pass, keyfile, &T1OpenOptions{MaxOutputBytes: ChunkSize - 1})
	if out.Len() != 0 {
		t.Errorf("limit below first frame leaked %d bytes", out.Len())
	}
	if !t1OutputWouldExceed(math.MaxUint64-10, 20, math.MaxUint64) {
		t.Error("overflow-safe cumulative limit check missed overflow")
	}
	if t1OutputWouldExceed(math.MaxUint64-5, 5, math.MaxUint64) {
		t.Error("exact uint64 maximum cumulative length was rejected")
	}
	if t1OutputWouldExceed(10, 5, 15) || !t1OutputWouldExceed(11, 5, 15) {
		t.Error("ordinary cumulative limit boundary is wrong")
	}
}

func TestT1CredentialsNFCAndKeyfileRules(t *testing.T) {
	passNFC := []byte(strings.Repeat("é", 12))
	passNFD := []byte(strings.Repeat("e\u0301", 12))
	plain := []byte("T1 NFC and keyfile credential test")
	var sealed bytes.Buffer
	if _, err := T1Seal(&sealed, bytes.NewReader(plain), passNFD, nil, &T1SealOptions{Params: selftestParams()}); err != nil {
		t.Fatalf("seal with decomposed passphrase: %v", err)
	}
	var out bytes.Buffer
	if _, err := T1Open(&out, bytes.NewReader(sealed.Bytes()), passNFC, nil, nil); err != nil || !bytes.Equal(out.Bytes(), plain) {
		t.Errorf("NFC/NFD equivalent passphrases did not round trip: err=%v", err)
	}
	shortPass := []byte(strings.Repeat("é", 11))
	if _, err := T1Seal(&out, bytes.NewReader(plain), shortPass, nil, &T1SealOptions{Params: selftestParams()}); !errors.Is(err, ErrInvalidArgument) {
		t.Errorf("new encryption with 11 code points: err=%v, want ErrInvalidArgument", err)
	}
	if _, err := T1Seal(&out, bytes.NewReader(plain), passNFC, []byte{}, &T1SealOptions{Params: selftestParams()}); !errors.Is(err, ErrInvalidArgument) {
		t.Errorf("non-nil empty keyfile: err=%v, want ErrInvalidArgument", err)
	}
	if _, err := T1Seal(&out, bytes.NewReader(plain), []byte{0xff, 0xfe}, nil, &T1SealOptions{Params: selftestParams()}); !errors.Is(err, ErrInvalidArgument) {
		t.Errorf("invalid UTF-8 passphrase: err=%v, want ErrInvalidArgument", err)
	}
}

func TestT1HeaderHashHelperUsesFullHeader(t *testing.T) {
	archive := t1TestArchive(t, []byte("hash coverage"), nil)
	h, raw, err := readT1Header(bytes.NewReader(archive))
	if err != nil {
		t.Fatal(err)
	}
	if h.Suite != T1Suite {
		t.Fatalf("suite=%d", h.Suite)
	}
	if got := sha256.Sum256(raw[:]); got != t1HeaderHash(raw) {
		t.Error("T1 header hash helper does not hash all 134 bytes")
	}
}
