package argoseal

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
)

func a2TestRecords(t *testing.T, archive []byte) (header []byte, recs []t1TestRecord) {
	t.Helper()
	h, err := A2Inspect(bytes.NewReader(archive), nil)
	if err != nil {
		t.Fatal(err)
	}
	off := int(h.HeaderLen)
	if off > len(archive) {
		t.Fatalf("A2 header length %d exceeds archive %d", off, len(archive))
	}
	header = archive[:off]
	for off < len(archive) {
		if off+8 > len(archive) {
			t.Fatalf("truncated A2 record header at %d", off)
		}
		rh := archive[off : off+8]
		bodyLen := int(binary.BigEndian.Uint32(rh[4:8]))
		if off+8+bodyLen > len(archive) {
			t.Fatalf("invalid A2 record body_len %d at %d", bodyLen, off)
		}
		recs = append(recs, t1TestRecord{raw: archive[off : off+8+bodyLen], hdr: rh, body: archive[off+8 : off+8+bodyLen]})
		off += 8 + bodyLen
	}
	return header, recs
}

func TestA2RoundTripSizesCodecsAndInspect(t *testing.T) {
	v, rec, _ := a2TestVault(t, "ArgoSeal A2 protocol roundtrip passphrase")
	defer v.Close()
	for _, size := range []int{0, 1, ChunkSize - 1, ChunkSize, ChunkSize + 1, 2*ChunkSize + 777} {
		plain := make([]byte, size)
		for i := range plain {
			plain[i] = byte((i*131 + 17) & 0xff)
		}
		var sealed bytes.Buffer
		h, err := A2Seal(&sealed, bytes.NewReader(plain), []*RecipientPublic{rec}, &A2SealOptions{Codec: T1CodecAuto})
		if err != nil {
			t.Fatalf("size %d seal: %v", size, err)
		}
		if h.Version != A2Version || h.Suite != A2SuiteStable || h.TransformID != A2TransformNone || h.PayloadKind != KindOpaque || h.SlotCount != 1 {
			t.Fatalf("size %d unexpected header: %+v", size, h)
		}
		var out bytes.Buffer
		if _, err := A2Open(&out, bytes.NewReader(sealed.Bytes()), v, nil); err != nil {
			t.Fatalf("size %d open: %v", size, err)
		}
		if !bytes.Equal(out.Bytes(), plain) {
			t.Fatalf("size %d plaintext mismatch", size)
		}
		header, recs := a2TestRecords(t, sealed.Bytes())
		wantData := (size + ChunkSize - 1) / ChunkSize
		if len(recs) != wantData+1 || len(header) != A2HeaderSize(1) {
			t.Errorf("size %d records=%d header=%d, want data=%d + footer", size, len(recs), len(header), wantData)
		}
		for i, r := range recs[:len(recs)-1] {
			if r.hdr[0] != recordTypeData || len(r.body) < 25 || len(r.body) > a2MaxRecordBodyLen {
				t.Errorf("size %d record %d is not a valid data record", size, i)
			}
		}
		if last := recs[len(recs)-1]; last.hdr[0] != recordTypeFooter || len(last.body) != 48 {
			t.Errorf("size %d final record is not a 48-byte footer", size)
		}
		insp, err := A2Inspect(bytes.NewReader(sealed.Bytes()), nil)
		if err != nil || insp.Suite != A2SuiteStable || insp.SlotCount != 1 || insp.HeaderLen != uint32(A2HeaderSize(1)) || insp.ChunkSize != A2ChunkSize {
			t.Errorf("size %d inspect: %+v err=%v", size, insp, err)
		}
	}
	plain := bytes.Repeat([]byte("A2 codec roundtrip compressible text 0123456789\n"), 1000)
	for _, codec := range []T1CodecPolicy{T1CodecAuto, T1CodecRaw, T1CodecDeflate, T1CodecZstd} {
		var sealed, out bytes.Buffer
		h, err := A2Seal(&sealed, bytes.NewReader(plain), []*RecipientPublic{rec}, &A2SealOptions{Codec: codec})
		if err != nil {
			t.Fatalf("codec %d seal: %v", codec, err)
		}
		if _, err := A2Open(&out, bytes.NewReader(sealed.Bytes()), v, nil); err != nil || !bytes.Equal(out.Bytes(), plain) {
			t.Errorf("codec %d round trip: err=%v", codec, err)
		}
		if h.Suite != A2SuiteStable {
			t.Errorf("codec %d changed suite: %+v", codec, h)
		}
	}
}

func TestA2HeaderSlotTamperAndCrossFormat(t *testing.T) {
	v1, r1, _ := a2TestVault(t, "ArgoSeal A2 header tamper vault one")
	defer v1.Close()
	v2, r2, _ := a2TestVault(t, "ArgoSeal A2 header tamper vault two")
	defer v2.Close()
	plain := bytes.Repeat([]byte("A2 header and slot binding payload\n"), 100)
	var sealed bytes.Buffer
	h, err := A2Seal(&sealed, bytes.NewReader(plain), []*RecipientPublic{r1, r2}, &A2SealOptions{Codec: T1CodecAuto})
	if err != nil {
		t.Fatal(err)
	}
	if h.SlotCount != 2 {
		t.Fatalf("slot count=%d", h.SlotCount)
	}
	archive := sealed.Bytes()
	headerLen := A2HeaderSize(2)
	for off := 0; off < headerLen; off++ {
		bad := append([]byte(nil), archive...)
		bad[off] ^= 0x01
		var out bytes.Buffer
		if _, err := A2Open(&out, bytes.NewReader(bad), v1, nil); err == nil {
			t.Errorf("A2Open accepted header byte %d mutation", off)
		}
		if out.Len() != 0 {
			t.Errorf("header byte %d mutation released plaintext", off)
		}
	}
	// Swap the two slots: even v2 (now in position 0) must fail because slot AAD
	// binds the index and HBIND changes.
	bad := append([]byte(nil), archive...)
	slot0 := bad[48 : 48+A2SlotSize]
	slot1 := bad[48+A2SlotSize : 48+2*A2SlotSize]
	tmp := append([]byte(nil), slot0...)
	copy(slot0, slot1)
	copy(slot1, tmp)
	for _, v := range []*Vault{v1, v2} {
		var out bytes.Buffer
		if _, err := A2Open(&out, bytes.NewReader(bad), v, nil); !errors.Is(err, ErrAuthentication) {
			t.Errorf("swapped slots with vault: err=%v, want ErrAuthentication", err)
		}
	}
	// Replace r1's hint with r2's; v1 loses its only candidate.
	bad = append([]byte(nil), archive...)
	copy(bad[48:64], r2.Hint[:])
	var out bytes.Buffer
	if _, err := A2Open(&out, bytes.NewReader(bad), v1, nil); !errors.Is(err, ErrAuthentication) {
		t.Errorf("hint replaced: err=%v, want ErrAuthentication", err)
	}
	// Raw slot deletion/insertion without a valid header update.
	if _, err := A2Open(&out, bytes.NewReader(append(append([]byte(nil), archive[:48]...), archive[48+A2SlotSize:]...)), v1, nil); err == nil {
		t.Error("slot deleted without header update was accepted")
	}
	// Change suite 4 -> suite 5 and transform 0 -> 2. A2Open rejects it as the
	// wrong suite; A2XOpen must not accept it without a valid header_tag.
	bad = append([]byte(nil), archive...)
	binary.BigEndian.PutUint16(bad[10:12], A2SuiteTensor)
	bad[15] = A2TransformT64V2
	if _, err := A2Open(&out, bytes.NewReader(bad), v1, nil); !errors.Is(err, ErrUnsupported) {
		t.Errorf("A2Open suite changed: %v", err)
	}
	if _, err := A2XOpen(&out, bytes.NewReader(bad), v1, nil); err == nil {
		t.Error("A2XOpen accepted suite-changed A2 archive")
	}
	// A2-S rejects A2-X, A2-X rejects A2-S.
	var x bytes.Buffer
	if _, err := A2XSeal(&x, bytes.NewReader(plain), []*RecipientPublic{r1}, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := A2Open(&out, bytes.NewReader(x.Bytes()), v1, nil); !errors.Is(err, ErrUnsupported) {
		t.Errorf("A2Open accepted A2X: %v", err)
	}
	if _, err := A2XOpen(&out, bytes.NewReader(archive), v1, nil); !errors.Is(err, ErrUnsupported) {
		t.Errorf("A2XOpen accepted A2: %v", err)
	}
	// Old formats are rejected by A2, and old readers reject A2.
	var t1buf, a1buf bytes.Buffer
	if _, err := T1Seal(&t1buf, bytes.NewReader(plain), []byte("ArgoSeal T1 cross format passphrase"), nil, &T1SealOptions{Params: selftestParams()}); err != nil {
		t.Fatal(err)
	}
	if _, err := Seal(&a1buf, bytes.NewReader(plain), []byte("ArgoSeal A1 cross format passphrase"), nil, &SealOptions{Params: selftestParams()}); err != nil {
		t.Fatal(err)
	}
	for _, data := range [][]byte{t1buf.Bytes(), a1buf.Bytes()} {
		if _, err := A2Open(&out, bytes.NewReader(data), v1, nil); !errors.Is(err, ErrUnsupported) {
			t.Errorf("A2Open accepted old format: %v", err)
		}
	}
	if _, err := T1Open(&out, bytes.NewReader(archive), nil, nil, nil); err == nil {
		t.Error("T1Open accepted A2")
	}
	if _, err := Open(&out, bytes.NewReader(archive), nil, nil, nil); err == nil {
		t.Error("A1 Open accepted A2")
	}
}

func TestA2RecordTamperChainAndMaxOutput(t *testing.T) {
	v, rec, _ := a2TestVault(t, "ArgoSeal A2 record chain test passphrase")
	defer v.Close()
	plain := make([]byte, 2*ChunkSize+777)
	for i := range plain {
		plain[i] = byte((i*29 + 7) & 0xff)
	}
	var sealed bytes.Buffer
	if _, err := A2Seal(&sealed, bytes.NewReader(plain), []*RecipientPublic{rec}, &A2SealOptions{Codec: T1CodecAuto}); err != nil {
		t.Fatal(err)
	}
	archive := sealed.Bytes()
	header, recs := a2TestRecords(t, archive)
	if len(recs) != 4 {
		t.Fatalf("records=%d, want 4", len(recs))
	}
	expectFail := func(name string, data []byte, want error) {
		t.Helper()
		var out bytes.Buffer
		_, err := A2Open(&out, bytes.NewReader(data), v, nil)
		if err == nil {
			t.Errorf("%s: A2Open succeeded", name)
		} else if want != nil && !errors.Is(err, want) {
			t.Errorf("%s: err=%v, want %v", name, err, want)
		}
	}
	bad := append([]byte(nil), archive...)
	_, rs := a2TestRecords(t, bad)
	rs[0].body[0] ^= 0x01
	expectFail("data ciphertext", bad, ErrAuthentication)
	bad = append([]byte(nil), archive...)
	_, rs = a2TestRecords(t, bad)
	rs[1].body[len(rs[1].body)-1] ^= 0x01
	expectFail("data tag", bad, ErrAuthentication)
	bad = append([]byte(nil), archive...)
	_, rs = a2TestRecords(t, bad)
	rs[3].body[len(rs[3].body)-1] ^= 0x01
	expectFail("footer tag", bad, ErrAuthentication)
	expectFail("reorder data records", t1TestJoin(header, recs[1], recs[0], recs[2], recs[3]), ErrAuthentication)
	expectFail("duplicate data record", t1TestJoin(header, recs[0], recs[0], recs[1], recs[2], recs[3]), ErrAuthentication)
	expectFail("delete data record", t1TestJoin(header, recs[0], recs[2], recs[3]), ErrAuthentication)
	expectFail("truncate footer", archive[:len(archive)-1], ErrTruncated)
	expectFail("remove footer", archive[:len(archive)-56], ErrTruncated)
	expectFail("trailing zero", append(append([]byte(nil), archive...), 0), ErrTrailingData)
	expectFail("trailing second archive", append(append([]byte(nil), archive...), archive...), ErrTrailingData)

	total := uint64(len(plain))
	for _, tc := range []struct {
		limit uint64
		want  error
	}{{total, nil}, {total - 1, ErrResourceLimit}, {ChunkSize - 1, ErrResourceLimit}, {1, ErrResourceLimit}} {
		var out bytes.Buffer
		_, err := A2Open(&out, bytes.NewReader(archive), v, &A2OpenOptions{MaxOutputBytes: tc.limit})
		if tc.want == nil {
			if err != nil || !bytes.Equal(out.Bytes(), plain) {
				t.Errorf("limit %d: err=%v out=%d", tc.limit, err, out.Len())
			}
		} else if !errors.Is(err, tc.want) {
			t.Errorf("limit %d: err=%v, want %v", tc.limit, err, tc.want)
		}
	}
	var out bytes.Buffer
	_, _ = A2Open(&out, bytes.NewReader(archive), v, &A2OpenOptions{MaxOutputBytes: ChunkSize - 1})
	if out.Len() != 0 {
		t.Errorf("limit below first frame released %d bytes", out.Len())
	}
}

func TestA2XExperimentalOrderAndT64Isolation(t *testing.T) {
	v, rec, _ := a2TestVault(t, "ArgoSeal A2X experimental test passphrase")
	defer v.Close()
	plain := bytes.Repeat([]byte("A2X T64-2 frame ordering payload\n"), 100)
	var x bytes.Buffer
	if _, err := A2XSeal(&x, bytes.NewReader(plain), []*RecipientPublic{rec}, &A2SealOptions{Codec: T1CodecAuto}); err != nil {
		t.Fatal(err)
	}
	header, recs := a2TestRecords(t, x.Bytes())
	if len(recs) != 2 {
		t.Fatalf("A2X records=%d", len(recs))
	}
	// Positive control: the inverse hook is entered for authenticated A2-X data.
	r, err := newA2DecryptReader(bytes.NewReader(x.Bytes()), v, nil, A2SuiteTensor)
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	orig := r.t64v2.inverseFrame
	r.t64Inverse = func(frame []byte) []byte {
		calls++
		return orig(frame)
	}
	if _, err := io.Copy(io.Discard, r); err != nil {
		t.Fatal(err)
	}
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	if calls == 0 {
		t.Error("A2X authenticated path never entered T64-2 inverse")
	}
	// AEAD failure must return before T64 inverse is called.
	bad := append([]byte(nil), x.Bytes()...)
	_, br := a2TestRecords(t, bad)
	br[0].body[0] ^= 0x01
	r2, err := newA2DecryptReader(bytes.NewReader(bad), v, nil, A2SuiteTensor)
	if err != nil {
		t.Fatal(err)
	}
	defer r2.release()
	r2.t64Inverse = func([]byte) []byte {
		panic("T64-2 inverse ran before AEAD authentication")
	}
	var one [1]byte
	if n, err := r2.Read(one[:]); n != 0 || !errors.Is(err, ErrAuthentication) {
		t.Errorf("AEAD-failed A2-X frame with inverse probe: n=%d err=%v", n, err)
	}
	// Stable A2 must not install T64-2 state.
	var stable bytes.Buffer
	if _, err := A2Seal(&stable, bytes.NewReader(plain), []*RecipientPublic{rec}, nil); err != nil {
		t.Fatal(err)
	}
	r3, err := newA2DecryptReader(bytes.NewReader(stable.Bytes()), v, nil, A2SuiteStable)
	if err != nil {
		t.Fatal(err)
	}
	defer r3.release()
	if r3.t64v2 != nil || r3.t64Inverse != nil {
		t.Error("stable A2 reader installed T64-2 state")
	}
	// A2-X small boundaries and pack/unpack.
	for _, n := range []int{0, 1, 63, 64, 65, 128, 129, 4096} {
		plain2 := t1TestPattern(n)
		var xb, out bytes.Buffer
		if _, err := A2XSeal(&xb, bytes.NewReader(plain2), []*RecipientPublic{rec}, nil); err != nil {
			t.Fatalf("A2X size %d seal: %v", n, err)
		}
		if _, err := A2XOpen(&out, bytes.NewReader(xb.Bytes()), v, nil); err != nil || !bytes.Equal(out.Bytes(), plain2) {
			t.Errorf("A2X size %d open: err=%v", n, err)
		}
	}
	_ = header
}

func TestA2PackUnpackRoundTripAndKindLimit(t *testing.T) {
	v, rec, _ := a2TestVault(t, "ArgoSeal A2 pack/unpack passphrase")
	defer v.Close()
	src := makeT1PackSource(t)
	var packed bytes.Buffer
	h, err := A2Pack(&packed, src, []*RecipientPublic{rec}, &A2SealOptions{Codec: T1CodecAuto})
	if err != nil || h.PayloadKind != KindTar || h.Suite != A2SuiteStable {
		t.Fatalf("A2Pack: h=%+v err=%v", h, err)
	}
	dst := filepath.Join(t.TempDir(), "out")
	if _, err := A2Unpack(dst, bytes.NewReader(packed.Bytes()), v, nil); err != nil {
		t.Fatal(err)
	}
	assertT1PackExtracted(t, src, dst)
	var xpacked bytes.Buffer
	if _, err := A2XPack(&xpacked, src, []*RecipientPublic{rec}, &A2SealOptions{Codec: T1CodecAuto}); err != nil {
		t.Fatal(err)
	}
	xdst := filepath.Join(t.TempDir(), "out-x")
	if _, err := A2XUnpack(xdst, bytes.NewReader(xpacked.Bytes()), v, nil); err != nil {
		t.Fatal(err)
	}
	assertT1PackExtracted(t, src, xdst)
	// Kind=1 archives are rejected before creating the final directory.
	parent := t.TempDir()
	opaque := filepath.Join(parent, "opaque")
	if _, err := A2Unpack(opaque, bytes.NewReader(stableOpaqueA2(t, rec)), v, nil); !errors.Is(err, ErrUnsupported) {
		t.Errorf("A2Unpack kind=1: %v", err)
	}
	if _, err := os.Lstat(opaque); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("kind=1 unpack created destination")
	}
	// Limit failure cleans staging.
	limited := filepath.Join(parent, "limited")
	if _, err := A2Unpack(limited, bytes.NewReader(packed.Bytes()), v, &A2UnpackOptions{MaxOutputBytes: 16}); !errors.Is(err, ErrResourceLimit) {
		t.Errorf("limited A2Unpack: %v", err)
	}
	if _, err := os.Lstat(limited); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("limited unpack created destination")
	}
	if left := t1StagingEntries(t, parent); len(left) != 0 {
		t.Errorf("A2Unpack left staging: %v", left)
	}
}

func stableOpaqueA2(t *testing.T, rec *RecipientPublic) []byte {
	t.Helper()
	var b bytes.Buffer
	if _, err := A2Seal(&b, bytes.NewReader([]byte("opaque kind 1")), []*RecipientPublic{rec}, nil); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}
