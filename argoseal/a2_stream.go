package argoseal

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"io"

	"filippo.io/mlkem768/xwing"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/hkdf"
)

const a2MaxRecordBodyLen = A2ChunkSize + 24

func a2HKDF32(ikm, salt, info []byte) [32]byte {
	var out [32]byte
	rd := hkdf.New(sha256.New, ikm, salt, info)
	_, _ = io.ReadFull(rd, out[:])
	return out
}

func a2SlotInfo(prefix []byte, hb [32]byte, i int) (keyInfo, aad []byte) {
	var idx [2]byte
	binary.BigEndian.PutUint16(idx[:], uint16(i))
	keyInfo = make([]byte, 0, len(a2LabelSlotKey)+len(hb)+2)
	keyInfo = append(keyInfo, a2LabelSlotKey...)
	keyInfo = append(keyInfo, hb[:]...)
	keyInfo = append(keyInfo, idx[:]...)
	aad = make([]byte, 0, len(a2LabelSlotAAD)+len(hb)+2)
	aad = append(aad, a2LabelSlotAAD...)
	aad = append(aad, hb[:]...)
	aad = append(aad, idx[:]...)
	_ = prefix
	return keyInfo, aad
}

func a2HeaderTagAAD(raw []byte, prefixLen int) []byte {
	aad := make([]byte, 0, len(a2LabelHTag)+prefixLen)
	aad = append(aad, a2LabelHTag...)
	aad = append(aad, raw[:prefixLen]...)
	return aad
}

// buildA2ArchiveHeader validates recipients, encapsulates AK to every slot,
// authenticates all slots/header_tag and returns the key material needed by
// the record writer. No T64 state is created here.
func buildA2ArchiveHeader(recipients []*RecipientPublic, kind uint8, suite uint16) (A2Header, []byte, [32]byte, [32]byte, [32]byte, error) {
	var h A2Header
	var hfull, ak, kaead [32]byte
	if len(recipients) < 1 || len(recipients) > A2MaxSlots {
		return h, nil, hfull, ak, kaead, fmt.Errorf("%w: A2 requires 1..%d recipients", ErrInvalidArgument, A2MaxSlots)
	}
	for _, r := range recipients {
		if err := validateRecipient(r); err != nil {
			return h, nil, hfull, ak, kaead, err
		}
	}
	transform, err := a2TransformForSuite(suite)
	if err != nil {
		return h, nil, hfull, ak, kaead, err
	}
	n := len(recipients)
	h = A2Header{
		Version: A2Version, Suite: suite, Flags: 0, PayloadKind: kind,
		TransformID: transform, ChunkSize: A2ChunkSize, SlotCount: uint16(n),
		HeaderLen: uint32(a2HeaderLenForSlots(n)),
	}
	if _, err := io.ReadFull(rand.Reader, h.NoncePrefix[:]); err != nil {
		return h, nil, hfull, ak, kaead, fmt.Errorf("argoseal: random source failed for A2 nonce prefix: %w", err)
	}
	if _, err := io.ReadFull(rand.Reader, ak[:]); err != nil {
		return h, nil, hfull, ak, kaead, fmt.Errorf("argoseal: random source failed for A2 archive key: %w", err)
	}
	prefix, err := marshalA2Prefix(h)
	if err != nil {
		return h, nil, hfull, ak, kaead, err
	}
	raw := make([]byte, int(h.HeaderLen))
	copy(raw[:A2HeaderPrefixSize], prefix[:])
	shared := make([][]byte, n)
	defer func() {
		for i := range shared {
			zero(shared[i])
		}
	}()
	for i, r := range recipients {
		ct, ss, err := xwing.Encapsulate(r.PublicKey)
		if err != nil {
			return h, nil, hfull, ak, kaead, fmt.Errorf("argoseal: X-Wing encapsulation failed for slot %d: %w", i, err)
		}
		if len(ct) != xwing.CiphertextSize || len(ss) != xwing.SharedKeySize {
			zero(ct)
			zero(ss)
			return h, nil, hfull, ak, kaead, fmt.Errorf("%w: unexpected X-Wing output size", ErrFormat)
		}
		shared[i] = ss
		slot := raw[A2HeaderPrefixSize+A2SlotSize*i:]
		copy(slot[a2SlotHintOffset:a2SlotHintOffset+16], r.Hint[:])
		if _, err := io.ReadFull(rand.Reader, slot[a2SlotNonceOffset:a2SlotNonceOffset+24]); err != nil {
			zero(ct)
			return h, nil, hfull, ak, kaead, fmt.Errorf("argoseal: random source failed for A2 slot nonce: %w", err)
		}
		copy(slot[a2SlotKEMOffset:a2SlotKEMOffset+xwing.CiphertextSize], ct)
		zero(ct)
	}
	hb := a2HBind(raw, n)
	prefixLen := A2HeaderPrefixSize + A2SlotSize*n
	for i, r := range recipients {
		slot := raw[A2HeaderPrefixSize+A2SlotSize*i:]
		nonce := slot[a2SlotNonceOffset : a2SlotNonceOffset+24]
		keyInfo, aad := a2SlotInfo(prefix[:], hb, i)
		ks := a2HKDF32(shared[i], nonce, keyInfo)
		aead, err := chacha20poly1305.NewX(ks[:])
		clearKey(&ks)
		if err != nil {
			return h, nil, hfull, ak, kaead, fmt.Errorf("argoseal: initialize A2 slot XChaCha20-Poly1305: %w", err)
		}
		wrapped := aead.Seal(nil, nonce, ak[:], aad)
		if len(wrapped) != 48 {
			return h, nil, hfull, ak, kaead, fmt.Errorf("%w: unexpected A2 wrapped_ak length", ErrFormat)
		}
		copy(slot[a2SlotWrappedOffset:a2SlotWrappedOffset+48], wrapped)
		zero(wrapped)
		_ = r
	}
	tagAEAD, err := chacha20poly1305.NewX(ak[:])
	if err != nil {
		return h, nil, hfull, ak, kaead, fmt.Errorf("argoseal: initialize A2 header XChaCha20-Poly1305: %w", err)
	}
	tag := tagAEAD.Seal(nil, nonceHeader(h.NoncePrefix), nil, a2HeaderTagAAD(raw, prefixLen))
	if len(tag) != A2HeaderTagSize {
		return h, nil, hfull, ak, kaead, fmt.Errorf("%w: unexpected A2 header_tag length", ErrFormat)
	}
	copy(raw[prefixLen:prefixLen+A2HeaderTagSize], tag)
	zero(tag)
	hfull = sha256.Sum256(raw)
	kInfo := make([]byte, 0, len(a2LabelAEADKey)+len(hfull))
	kInfo = append(kInfo, a2LabelAEADKey...)
	kInfo = append(kInfo, hfull[:]...)
	kaead = a2HKDF32(ak[:], h.NoncePrefix[:], kInfo)
	return h, raw, hfull, ak, kaead, nil
}

// openA2Header tries matching-hint slots in file order, unwraps AK and verifies
// header_tag. Every candidate failure is collapsed into ErrAuthentication.
func openA2Header(parsed a2ParsedHeader, vault *Vault) ([32]byte, [32]byte, error) {
	var ak, kaead [32]byte
	dk, err := vault.decapsulationKey()
	if err != nil {
		return ak, kaead, err
	}
	n := int(parsed.Header.SlotCount)
	for i := 0; i < n; i++ {
		slot := parsed.Raw[A2HeaderPrefixSize+A2SlotSize*i:]
		if !bytes.Equal(slot[a2SlotHintOffset:a2SlotHintOffset+16], vault.recipient.Hint[:]) {
			continue
		}
		ct := slot[a2SlotKEMOffset : a2SlotKEMOffset+xwing.CiphertextSize]
		ss, err := xwing.Decapsulate(dk, ct)
		if err != nil || len(ss) != xwing.SharedKeySize {
			zero(ss)
			continue
		}
		nonce := slot[a2SlotNonceOffset : a2SlotNonceOffset+24]
		keyInfo, aad := a2SlotInfo(parsed.Prefix, parsed.HBind, i)
		ks := a2HKDF32(ss, nonce, keyInfo)
		zero(ss)
		aead, err := chacha20poly1305.NewX(ks[:])
		clearKey(&ks)
		if err != nil {
			continue
		}
		candidate, err := aead.Open(nil, nonce, slot[a2SlotWrappedOffset:a2SlotWrappedOffset+48], aad)
		if err != nil || len(candidate) != 32 {
			zero(candidate)
			continue
		}
		tagAEAD, err := chacha20poly1305.NewX(candidate)
		if err != nil {
			zero(candidate)
			continue
		}
		tag, err := tagAEAD.Open(nil, nonceHeader(parsed.Header.NoncePrefix), parsed.Raw[parsed.PrefixLen:parsed.PrefixLen+A2HeaderTagSize], a2HeaderTagAAD(parsed.Raw, parsed.PrefixLen))
		if err != nil || len(tag) != 0 {
			zero(candidate)
			zero(tag)
			continue
		}
		copy(ak[:], candidate)
		zero(candidate)
		info := make([]byte, 0, len(a2LabelAEADKey)+len(parsed.HFull))
		info = append(info, a2LabelAEADKey...)
		info = append(info, parsed.HFull[:]...)
		kaead = a2HKDF32(ak[:], parsed.Header.NoncePrefix[:], info)
		return ak, kaead, nil
	}
	return ak, kaead, fmt.Errorf("%w: no recipient slot could be authenticated", ErrAuthentication)
}

func a2ChunkAAD(rh [8]byte, h [32]byte, i uint64, prev [16]byte) []byte {
	a := make([]byte, 0, len(a2LabelChunk)+8+32+8+16)
	a = append(a, a2LabelChunk...)
	a = append(a, rh[:]...)
	a = append(a, h[:]...)
	var n [8]byte
	binary.BigEndian.PutUint64(n[:], i)
	a = append(a, n[:]...)
	a = append(a, prev[:]...)
	return a
}

func a2FooterAAD(rh [8]byte, h [32]byte, n, total uint64, prev [16]byte) []byte {
	a := make([]byte, 0, len(a2LabelFooter)+8+32+8+8+16)
	a = append(a, a2LabelFooter...)
	a = append(a, rh[:]...)
	a = append(a, h[:]...)
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], n)
	a = append(a, b[:]...)
	binary.BigEndian.PutUint64(b[:], total)
	a = append(a, b[:]...)
	a = append(a, prev[:]...)
	return a
}

// A2EncryptWriter is a streaming A2/A2-X writer.
type A2EncryptWriter struct {
	dst      io.Writer
	header   A2Header
	raw      []byte
	hfull    [32]byte
	kaead    [32]byte
	t64v2    *t64v2Cipher
	codec    T1CodecPolicy
	buf      []byte
	bufLen   int
	rec      []byte
	index    uint64
	total    uint64
	prevTag  [16]byte
	closed   bool
	aborted  bool
	err      error
	closeErr error
}

func newA2EncryptWriter(dst io.Writer, recipients []*RecipientPublic, opts *A2SealOptions, kind uint8, suite uint16) (*A2EncryptWriter, error) {
	if dst == nil {
		return nil, fmt.Errorf("%w: nil destination writer", ErrInvalidArgument)
	}
	if kind != KindOpaque && kind != KindTar {
		return nil, fmt.Errorf("%w: invalid payload kind %d", ErrInvalidArgument, kind)
	}
	codec := T1CodecAuto
	if opts != nil {
		codec = opts.Codec
	}
	if !validT1CodecPolicy(codec) {
		return nil, fmt.Errorf("%w: unknown A2 codec policy %d", ErrInvalidArgument, codec)
	}
	h, raw, hfull, ak, kaead, err := buildA2ArchiveHeader(recipients, kind, suite)
	if err != nil {
		return nil, err
	}
	defer clearKey(&ak)
	var t64c *t64v2Cipher
	if suite == A2SuiteTensor {
		t64c, err = newT64V2Cipher(ak, hfull)
		if err != nil {
			return nil, fmt.Errorf("argoseal: initialize T64-2 experimental transform: %w", err)
		}
	}
	w := &A2EncryptWriter{
		dst: dst, header: h, raw: raw, hfull: hfull, kaead: kaead, t64v2: t64c, codec: codec,
		buf: make([]byte, A2ChunkSize),
		rec: make([]byte, recordHeaderSize+a2MaxRecordBodyLen),
	}
	if err := writeAll(dst, raw); err != nil {
		w.clear()
		return nil, fmt.Errorf("argoseal: write A2 header: %w", err)
	}
	return w, nil
}

// Header returns the A2 archive header and remains valid after Close/Abort.
func (w *A2EncryptWriter) Header() A2Header { return w.header }

func (w *A2EncryptWriter) encryptAndWrite(chunk []byte) error {
	L := len(chunk)
	if L < 1 || L > A2ChunkSize {
		return fmt.Errorf("%w: internal A2 chunk length %d", ErrFormat, L)
	}
	if w.index >= maxDataRecordCount {
		return fmt.Errorf("%w: A2 data record counter reached 2^62", ErrResourceLimit)
	}
	if uint64(L) > ^uint64(0)-w.total {
		return fmt.Errorf("%w: A2 plaintext length overflow", ErrResourceLimit)
	}
	frame, err := encodeT1Frame(chunk, w.codec)
	if err != nil {
		return err
	}
	if w.t64v2 != nil {
		transformed := w.t64v2.forwardFrame(frame)
		zero(frame)
		frame = transformed
	}
	encodedLen := len(frame) - t1FrameHeaderSize
	if encodedLen < 1 || encodedLen > A2ChunkSize {
		zero(frame)
		return fmt.Errorf("%w: internal A2 encoded frame length %d", ErrFormat, encodedLen)
	}
	rh := recordHeader(recordTypeData, uint32(encodedLen+24))
	aad := a2ChunkAAD(rh, w.hfull, w.index, w.prevTag)
	aead, err := chacha20poly1305.NewX(w.kaead[:])
	if err != nil {
		zero(frame)
		return fmt.Errorf("argoseal: initialize A2 XChaCha20-Poly1305: %w", err)
	}
	copy(w.rec[0:8], rh[:])
	out := aead.Seal(w.rec[8:8], nonceData(w.header.NoncePrefix, w.index), frame, aad)
	if len(out) != len(frame)+tagSize {
		zero(frame)
		return fmt.Errorf("argoseal: internal error: A2 data record body has length %d", len(out))
	}
	if err := writeAll(w.dst, w.rec[:8+len(out)]); err != nil {
		zero(frame)
		return fmt.Errorf("argoseal: write A2 data record: %w", err)
	}
	copy(w.prevTag[:], out[len(frame):])
	w.index++
	w.total += uint64(L)
	zero(frame)
	return nil
}

// Write buffers at most one MiB and emits every complete chunk.
func (w *A2EncryptWriter) Write(p []byte) (int, error) {
	if w.closed {
		if w.closeErr != nil {
			return 0, w.closeErr
		}
		return 0, errWriterClosed
	}
	if w.aborted {
		return 0, errWriterAborted
	}
	if w.err != nil {
		return 0, w.err
	}
	written := 0
	for len(p) > 0 {
		if w.bufLen > 0 {
			n := copy(w.buf[w.bufLen:], p)
			w.bufLen += n
			p = p[n:]
			written += n
			if w.bufLen == A2ChunkSize {
				if err := w.encryptAndWrite(w.buf); err != nil {
					w.err = err
					return written, err
				}
				w.bufLen = 0
			}
			continue
		}
		if len(p) >= A2ChunkSize {
			if err := w.encryptAndWrite(p[:A2ChunkSize]); err != nil {
				w.err = err
				return written, err
			}
			p = p[A2ChunkSize:]
			written += A2ChunkSize
			continue
		}
		n := copy(w.buf, p)
		w.bufLen = n
		written += n
		p = p[n:]
	}
	return written, nil
}

func (w *A2EncryptWriter) writeFooter() error {
	rh := recordHeader(recordTypeFooter, 32+tagSize)
	var plain [32]byte
	copy(plain[0:16], a2LabelEOF)
	binary.BigEndian.PutUint64(plain[16:24], w.index)
	binary.BigEndian.PutUint64(plain[24:32], w.total)
	aad := a2FooterAAD(rh, w.hfull, w.index, w.total, w.prevTag)
	aead, err := chacha20poly1305.NewX(w.kaead[:])
	if err != nil {
		zero(plain[:])
		return fmt.Errorf("argoseal: initialize A2 XChaCha20-Poly1305: %w", err)
	}
	var rec [8 + 32 + tagSize]byte
	copy(rec[0:8], rh[:])
	out := aead.Seal(rec[8:8], nonceFooter(w.header.NoncePrefix), plain[:], aad)
	zero(plain[:])
	if len(out) != 32+tagSize {
		return fmt.Errorf("argoseal: internal error: A2 footer body has length %d", len(out))
	}
	if err := writeAll(w.dst, rec[:]); err != nil {
		return fmt.Errorf("argoseal: write A2 footer: %w", err)
	}
	return nil
}

func (w *A2EncryptWriter) clear() {
	zero(w.buf)
	zero(w.rec)
	zero(w.prevTag[:])
	if w.t64v2 != nil {
		w.t64v2.clear()
		w.t64v2 = nil
	}
	clearKey(&w.kaead)
	w.bufLen = 0
}

// Close writes the final short frame (if any) and Footer. It does not close dst.
func (w *A2EncryptWriter) Close() error {
	if w.closed {
		return w.closeErr
	}
	w.closed = true
	if w.err != nil {
		w.closeErr = w.err
		w.clear()
		return w.closeErr
	}
	if w.aborted {
		w.closeErr = errWriterAborted
		w.clear()
		return w.closeErr
	}
	if w.bufLen > 0 {
		if err := w.encryptAndWrite(w.buf[:w.bufLen]); err != nil {
			w.err = err
			w.closeErr = err
			w.clear()
			return w.closeErr
		}
		w.bufLen = 0
	}
	w.closeErr = w.writeFooter()
	w.clear()
	return w.closeErr
}

// Abort discards state without writing a Footer and never closes dst.
func (w *A2EncryptWriter) Abort() {
	if w.aborted || w.closed {
		return
	}
	w.aborted = true
	w.closed = true
	w.closeErr = errWriterAborted
	w.clear()
}

func a2SealWithSuite(dst io.Writer, src io.Reader, recipients []*RecipientPublic, opts *A2SealOptions, suite uint16) (*A2Header, error) {
	w, err := newA2EncryptWriter(dst, recipients, opts, KindOpaque, suite)
	if err != nil {
		return nil, err
	}
	h := w.Header()
	buf := make([]byte, A2ChunkSize)
	if _, err := io.CopyBuffer(w, src, buf); err != nil {
		w.Abort()
		return &h, err
	}
	if err := w.Close(); err != nil {
		return &h, err
	}
	return &h, nil
}

// A2Seal encrypts src into a suite=4 A2 archive for the recipients.
func A2Seal(dst io.Writer, src io.Reader, recipients []*RecipientPublic, opts *A2SealOptions) (*A2Header, error) {
	return a2SealWithSuite(dst, src, recipients, opts, A2SuiteStable)
}

// A2XSeal encrypts src into a suite=5 A2-X archive.
//
// EXPERIMENTAL: A2-X applies the unverified T64-2/TEM-512 transform and makes
// no additional security claim. Callers must explicitly opt in.
func A2XSeal(dst io.Writer, src io.Reader, recipients []*RecipientPublic, opts *A2SealOptions) (*A2Header, error) {
	return a2SealWithSuite(dst, src, recipients, opts, A2SuiteTensor)
}

// A2DecryptReader is a streaming A2/A2-X reader.
type A2DecryptReader struct {
	src        io.Reader
	header     A2Header
	hfull      [32]byte
	kaead      [32]byte
	t64v2      *t64v2Cipher
	t64Inverse func([]byte) []byte
	rec        []byte
	frame      []byte
	pending    []byte
	index      uint64
	total      uint64
	prevTag    [16]byte
	sawShort   bool
	terminal   error
	closed     bool
	closeErr   error
	done       bool
	maxOutput  uint64
}

func newA2DecryptReader(src io.Reader, vault *Vault, opts *A2OpenOptions, suite uint16) (*A2DecryptReader, error) {
	if src == nil {
		return nil, fmt.Errorf("%w: nil source reader", ErrInvalidArgument)
	}
	if !a2SuiteAllowed(suite) {
		return nil, fmt.Errorf("%w: A2 suite %d", ErrUnsupported, suite)
	}
	if _, err := vault.decapsulationKey(); err != nil {
		return nil, err
	}
	maxOutput := defaultMaxT1OutputBytes
	if opts != nil && opts.MaxOutputBytes != 0 {
		maxOutput = opts.MaxOutputBytes
	}
	parsed, err := readA2Header(src)
	if err != nil {
		return nil, err
	}
	if parsed.Header.Suite != suite {
		if suite == A2SuiteStable {
			return nil, fmt.Errorf("%w: A2Open requires suite 4, got %d", ErrUnsupported, parsed.Header.Suite)
		}
		return nil, fmt.Errorf("%w: A2XOpen requires suite 5, got %d", ErrUnsupported, parsed.Header.Suite)
	}
	ak, kaead, err := openA2Header(parsed, vault)
	if err != nil {
		return nil, err
	}
	defer clearKey(&ak)
	r := &A2DecryptReader{
		src: src, header: parsed.Header, hfull: parsed.HFull, kaead: kaead,
		maxOutput: maxOutput, rec: make([]byte, recordHeaderSize+a2MaxRecordBodyLen),
	}
	if suite == A2SuiteTensor {
		r.t64v2, err = newT64V2Cipher(ak, parsed.HFull)
		if err != nil {
			clearKey(&r.kaead)
			return nil, fmt.Errorf("argoseal: initialize T64-2 experimental transform: %w", err)
		}
		r.t64Inverse = r.t64v2.inverseFrame
	}
	return r, nil
}

// Header returns the A2 archive header.
func (r *A2DecryptReader) Header() A2Header { return r.header }

func (r *A2DecryptReader) setTerminal(err error) error {
	r.terminal = err
	return err
}

func (r *A2DecryptReader) advance() error {
	if r.terminal != nil {
		return r.terminal
	}
	if r.done {
		return io.EOF
	}
	rhBytes := r.rec[0:recordHeaderSize]
	if _, err := io.ReadFull(r.src, rhBytes); err != nil {
		if err == io.EOF || err == io.ErrUnexpectedEOF {
			return r.setTerminal(fmt.Errorf("%w: A2 archive ends before footer", ErrTruncated))
		}
		return r.setTerminal(err)
	}
	var rh [recordHeaderSize]byte
	copy(rh[:], rhBytes)
	typ := rh[0]
	flags := rh[1]
	reserved := binary.BigEndian.Uint16(rh[2:4])
	bodyLen := binary.BigEndian.Uint32(rh[4:8])
	if flags != 0 || reserved != 0 {
		return r.setTerminal(fmt.Errorf("%w: non-zero A2 record flags or reserved field", ErrFormat))
	}
	switch typ {
	case recordTypeData:
		if r.sawShort {
			return r.setTerminal(fmt.Errorf("%w: A2 data record follows a short final data record", ErrFormat))
		}
		if bodyLen < 25 || bodyLen > a2MaxRecordBodyLen {
			return r.setTerminal(fmt.Errorf("%w: A2 data record body_len %d out of range", ErrFormat, bodyLen))
		}
		if r.index >= maxDataRecordCount {
			return r.setTerminal(fmt.Errorf("%w: A2 data record counter reached 2^62", ErrResourceLimit))
		}
		body := r.rec[recordHeaderSize : recordHeaderSize+int(bodyLen)]
		if _, err := io.ReadFull(r.src, body); err != nil {
			if err == io.EOF || err == io.ErrUnexpectedEOF {
				return r.setTerminal(fmt.Errorf("%w: truncated A2 data record", ErrTruncated))
			}
			return r.setTerminal(err)
		}
		aead, err := chacha20poly1305.NewX(r.kaead[:])
		if err != nil {
			return r.setTerminal(fmt.Errorf("argoseal: initialize A2 XChaCha20-Poly1305: %w", err))
		}
		aad := a2ChunkAAD(rh, r.hfull, r.index, r.prevTag)
		frame, err := aead.Open(r.frame[:0], nonceData(r.header.NoncePrefix, r.index), body, aad)
		if err != nil {
			return r.setTerminal(fmt.Errorf("%w: A2 data record %d", ErrAuthentication, r.index))
		}
		encodedLen := int(bodyLen) - 24
		if len(frame) != t1FrameHeaderSize+encodedLen {
			return r.setTerminal(fmt.Errorf("%w: A2 decrypted frame length %d is inconsistent", ErrFormat, len(frame)))
		}
		// T64-2 inverse is reached only after the AEAD Open above succeeded.
		if r.t64Inverse != nil {
			inverted := r.t64Inverse(frame)
			zero(frame)
			frame = inverted
		}
		plain, err := decodeT1Frame(frame, encodedLen)
		zero(frame)
		if err != nil {
			return r.setTerminal(err)
		}
		decodedLen := uint64(len(plain))
		if t1OutputWouldExceed(r.total, decodedLen, r.maxOutput) {
			zero(plain)
			return r.setTerminal(fmt.Errorf("%w: A2 total decoded output would exceed limit %d", ErrResourceLimit, r.maxOutput))
		}
		if decodedLen < A2ChunkSize {
			r.sawShort = true
		}
		r.total += decodedLen
		r.index++
		copy(r.prevTag[:], body[len(body)-tagSize:])
		r.pending = plain
		return nil

	case recordTypeFooter:
		if bodyLen != 32+tagSize {
			return r.setTerminal(fmt.Errorf("%w: A2 footer body_len %d is not 48", ErrFormat, bodyLen))
		}
		body := r.rec[recordHeaderSize : recordHeaderSize+48]
		if _, err := io.ReadFull(r.src, body); err != nil {
			if err == io.EOF || err == io.ErrUnexpectedEOF {
				return r.setTerminal(fmt.Errorf("%w: truncated A2 footer", ErrTruncated))
			}
			return r.setTerminal(err)
		}
		aead, err := chacha20poly1305.NewX(r.kaead[:])
		if err != nil {
			return r.setTerminal(fmt.Errorf("argoseal: initialize A2 XChaCha20-Poly1305: %w", err))
		}
		aad := a2FooterAAD(rh, r.hfull, r.index, r.total, r.prevTag)
		plain, err := aead.Open(r.frame[:0], nonceFooter(r.header.NoncePrefix), body, aad)
		if err != nil {
			return r.setTerminal(fmt.Errorf("%w: A2 footer could not be authenticated", ErrAuthentication))
		}
		if len(plain) != 32 || !bytes.Equal(plain[:16], a2LabelEOF) {
			return r.setTerminal(fmt.Errorf("%w: A2 footer end-of-file label is invalid", ErrFormat))
		}
		if got := binary.BigEndian.Uint64(plain[16:24]); got != r.index {
			return r.setTerminal(fmt.Errorf("%w: A2 footer record count %d does not match %d", ErrFormat, got, r.index))
		}
		if got := binary.BigEndian.Uint64(plain[24:32]); got != r.total {
			return r.setTerminal(fmt.Errorf("%w: A2 footer plaintext length %d does not match %d", ErrFormat, got, r.total))
		}
		for {
			var one [1]byte
			n, err := r.src.Read(one[:])
			if n > 0 {
				return r.setTerminal(fmt.Errorf("%w: %d byte(s) after A2 footer", ErrTrailingData, n))
			}
			if err == io.EOF {
				r.done = true
				return r.setTerminal(io.EOF)
			}
			if err != nil {
				return r.setTerminal(err)
			}
		}

	default:
		return r.setTerminal(fmt.Errorf("%w: unknown A2 record type 0x%02x", ErrFormat, typ))
	}
}

// Read returns only complete frames that passed AEAD, optional T64-2 inverse and
// codec decoding.
func (r *A2DecryptReader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if r.closed {
		if r.closeErr != nil {
			return 0, r.closeErr
		}
		return 0, io.EOF
	}
	for {
		if len(r.pending) > 0 {
			n := copy(p, r.pending)
			r.pending = r.pending[n:]
			return n, nil
		}
		if r.terminal != nil {
			return 0, r.terminal
		}
		if err := r.advance(); err != nil {
			return 0, err
		}
	}
}

func (r *A2DecryptReader) wipe() {
	if r.t64v2 != nil {
		r.t64v2.clear()
		r.t64v2 = nil
	}
	r.t64Inverse = nil
	zero(r.rec)
	zero(r.frame)
	zero(r.prevTag[:])
	clearKey(&r.kaead)
	r.pending = nil
}

// Close drains and validates the Footer/counts/EOF, then wipes secrets.
func (r *A2DecryptReader) Close() error {
	if r.closed {
		return r.closeErr
	}
	r.closed = true
	for r.terminal == nil {
		if len(r.pending) > 0 {
			zero(r.pending)
			r.pending = nil
		}
		if err := r.advance(); err != nil {
			if err == io.EOF {
				r.closeErr = nil
			} else {
				r.closeErr = err
			}
			break
		}
	}
	if r.terminal == io.EOF {
		r.closeErr = nil
	} else if r.terminal != nil {
		r.closeErr = r.terminal
	}
	r.wipe()
	return r.closeErr
}

func (r *A2DecryptReader) release() {
	if r.closed {
		return
	}
	r.closed = true
	r.closeErr = errReaderClosed
	r.wipe()
}

func a2OpenWithSuite(dst io.Writer, src io.Reader, vault *Vault, opts *A2OpenOptions, suite uint16) (*A2Header, error) {
	r, err := newA2DecryptReader(src, vault, opts, suite)
	if err != nil {
		return nil, err
	}
	h := r.Header()
	buf := make([]byte, A2ChunkSize)
	if _, err := io.CopyBuffer(dst, r, buf); err != nil {
		_ = r.Close()
		return &h, err
	}
	if err := r.Close(); err != nil {
		return &h, err
	}
	return &h, nil
}

// A2Open decrypts a suite=4 A2 archive (payload_kind 1 or 2).
func A2Open(dst io.Writer, src io.Reader, vault *Vault, opts *A2OpenOptions) (*A2Header, error) {
	return a2OpenWithSuite(dst, src, vault, opts, A2SuiteStable)
}

// A2XOpen decrypts a suite=5 A2-X archive.
//
// EXPERIMENTAL: A2-X applies the unverified T64-2/TEM-512 transform and makes
// no additional security claim.
func A2XOpen(dst io.Writer, src io.Reader, vault *Vault, opts *A2OpenOptions) (*A2Header, error) {
	return a2OpenWithSuite(dst, src, vault, opts, A2SuiteTensor)
}

// A2Inspect parses only the A2/A2-X Header. It does not unwrap slots, verify
// header_tag, derive AK/K_aead or read records.
func A2Inspect(src io.Reader, limits *Limits) (*A2Header, error) {
	if src == nil {
		return nil, fmt.Errorf("%w: nil source reader", ErrInvalidArgument)
	}
	_ = limits
	parsed, err := readA2Header(src)
	if err != nil {
		return nil, err
	}
	h := parsed.Header
	return &h, nil
}
