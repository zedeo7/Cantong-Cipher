package argoseal

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"io"

	"golang.org/x/crypto/chacha20poly1305"
)

const (
	t1MaxEncodedFrameLen = t1FrameHeaderSize + ChunkSize
	t1MaxRecordBodyLen   = ChunkSize + 24
)

func resolveT1SealOptions(opts *T1SealOptions) (Params, T1CodecPolicy, *Limits, error) {
	var o T1SealOptions
	if opts != nil {
		o = *opts
	}
	p := o.Params
	if p == (Params{}) {
		p = DefaultParams()
	} else if msg := paramsProblem(p); msg != "" {
		return Params{}, 0, nil, fmt.Errorf("%w: %s", ErrInvalidArgument, msg)
	}
	if err := checkLimits(p, o.Limits); err != nil {
		return Params{}, 0, nil, err
	}
	if !validT1CodecPolicy(o.Codec) {
		return Params{}, 0, nil, fmt.Errorf("%w: unknown T1 codec policy %d", ErrInvalidArgument, o.Codec)
	}
	return p, o.Codec, o.Limits, nil
}

// T1EncryptWriter is a streaming T1 or T1X encoder. It never closes dst.
type T1EncryptWriter struct {
	dst      io.Writer
	header   T1Header
	raw      [T1HeaderSize]byte
	h        [32]byte
	dek      [32]byte
	t64      *t64Cipher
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

func newT1EncryptWriter(dst io.Writer, passphrase, keyfile []byte, opts *T1SealOptions, kind uint8, suite uint16) (*T1EncryptWriter, error) {
	if dst == nil {
		return nil, fmt.Errorf("%w: nil destination writer", ErrInvalidArgument)
	}
	if kind != KindOpaque && kind != KindTar {
		return nil, fmt.Errorf("%w: invalid payload kind %d", ErrInvalidArgument, kind)
	}
	transform, err := t1TransformForSuite(suite)
	if err != nil {
		return nil, err
	}
	p, codec, _, err := resolveT1SealOptions(opts)
	if err != nil {
		return nil, err
	}
	pw, err := normalizePassphrase(passphrase, true)
	if err != nil {
		return nil, err
	}
	defer zero(pw)
	present, err := keyfileState(keyfile)
	if err != nil {
		return nil, err
	}

	h := T1Header{
		Version: T1Version, Suite: suite, KDF: T1KDF, Flags: 0,
		PayloadKind: kind, TransformID: transform, ChunkSize: ChunkSize, Params: p,
	}
	if _, err := io.ReadFull(rand.Reader, h.Salt[:]); err != nil {
		return nil, fmt.Errorf("argoseal: random source failed for T1 salt: %w", err)
	}
	if _, err := io.ReadFull(rand.Reader, h.NoncePrefix[:]); err != nil {
		return nil, fmt.Errorf("argoseal: random source failed for T1 nonce prefix: %w", err)
	}
	var dek [32]byte
	if _, err := io.ReadFull(rand.Reader, dek[:]); err != nil {
		return nil, fmt.Errorf("argoseal: random source failed for T1 DEK: %w", err)
	}
	defer clearKey(&dek)

	kc, err := t1KCTX(h)
	if err != nil {
		return nil, err
	}
	tr, err := deriveT1KDF(pw, keyfile, present, kc, h.Salt, p)
	if err != nil {
		clearT1Trace(&tr)
		return nil, err
	}
	var kek [32]byte
	copy(kek[:], tr.KEK[:])
	clearT1Trace(&tr)
	defer clearKey(&kek)

	wrapAEAD, err := chacha20poly1305.NewX(kek[:])
	if err != nil {
		return nil, fmt.Errorf("argoseal: initialize T1 XChaCha20-Poly1305: %w", err)
	}
	aadWrap := make([]byte, 0, len(t1LabelWrap)+len(kc)+len(h.NoncePrefix))
	aadWrap = append(aadWrap, t1LabelWrap...)
	aadWrap = append(aadWrap, kc[:]...)
	aadWrap = append(aadWrap, h.NoncePrefix[:]...)
	wrapped := wrapAEAD.Seal(nil, nonceWrap(h.NoncePrefix), dek[:], aadWrap)
	if len(wrapped) != 48 {
		return nil, fmt.Errorf("argoseal: internal error: T1 wrapped DEK has length %d", len(wrapped))
	}
	defer zero(wrapped)

	raw, err := marshalT1Header(h)
	if err != nil {
		return nil, err
	}
	copy(raw[70:118], wrapped)
	dekAEAD, err := chacha20poly1305.NewX(dek[:])
	if err != nil {
		return nil, fmt.Errorf("argoseal: initialize T1 XChaCha20-Poly1305: %w", err)
	}
	aadHeader := make([]byte, 0, len(t1LabelHeader)+118)
	aadHeader = append(aadHeader, t1LabelHeader...)
	aadHeader = append(aadHeader, raw[0:118]...)
	headerTag := dekAEAD.Seal(nil, nonceHeader(h.NoncePrefix), nil, aadHeader)
	if len(headerTag) != 16 {
		return nil, fmt.Errorf("argoseal: internal error: T1 header tag has length %d", len(headerTag))
	}
	copy(raw[118:134], headerTag)
	zero(headerTag)
	hh := sha256.Sum256(raw[:])

	var t64c *t64Cipher
	if suite == T1XSuite {
		t64c, err = newT64Cipher(dek, hh)
		if err != nil {
			return nil, fmt.Errorf("argoseal: initialize T64-1 experimental transform: %w", err)
		}
	}

	w := &T1EncryptWriter{
		dst: dst, header: h, raw: raw, h: hh, dek: dek, t64: t64c, codec: codec,
		buf: make([]byte, ChunkSize),
		rec: make([]byte, recordHeaderSize+t1MaxRecordBodyLen),
	}
	if err := writeAll(dst, raw[:]); err != nil {
		w.clear()
		return nil, fmt.Errorf("argoseal: write T1 header: %w", err)
	}
	return w, nil
}

// NewT1EncryptWriter starts a new suite=2 opaque T1 archive.
func NewT1EncryptWriter(dst io.Writer, passphrase, keyfile []byte, opts *T1SealOptions) (*T1EncryptWriter, error) {
	return newT1EncryptWriter(dst, passphrase, keyfile, opts, KindOpaque, T1Suite)
}

// NewT1XEncryptWriter starts a new suite=3 opaque T1X archive.
//
// EXPERIMENTAL: T1X applies the unverified T64-1 tensor transform and makes no
// additional cryptographic security claim. Callers must require an explicit
// experimental opt-in before selecting this constructor.
func NewT1XEncryptWriter(dst io.Writer, passphrase, keyfile []byte, opts *T1SealOptions) (*T1EncryptWriter, error) {
	return newT1EncryptWriter(dst, passphrase, keyfile, opts, KindOpaque, T1XSuite)
}

// Header returns the archive header and remains valid after Close or Abort.
func (w *T1EncryptWriter) Header() T1Header { return w.header }

func t1ChunkAAD(rh [8]byte, h [32]byte, i uint64, prev [16]byte) []byte {
	a := make([]byte, 0, len(t1LabelChunk)+8+32+8+16)
	a = append(a, t1LabelChunk...)
	a = append(a, rh[:]...)
	a = append(a, h[:]...)
	var n [8]byte
	binary.BigEndian.PutUint64(n[:], i)
	a = append(a, n[:]...)
	a = append(a, prev[:]...)
	return a
}

func t1FooterAAD(rh [8]byte, h [32]byte, n, total uint64, prev [16]byte) []byte {
	a := make([]byte, 0, len(t1LabelFooter)+8+32+8+8+16)
	a = append(a, t1LabelFooter...)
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

// encryptAndWrite compresses, optionally applies T64, authenticates and writes
// one complete non-empty frame.
func (w *T1EncryptWriter) encryptAndWrite(chunk []byte) error {
	L := len(chunk)
	if L < 1 || L > ChunkSize {
		return fmt.Errorf("%w: internal T1 chunk length %d", ErrFormat, L)
	}
	if w.index >= maxDataRecordCount {
		return fmt.Errorf("%w: T1 data record counter reached 2^62", ErrResourceLimit)
	}
	if uint64(L) > ^uint64(0)-w.total {
		return fmt.Errorf("%w: T1 plaintext length overflow", ErrResourceLimit)
	}
	frame, err := encodeT1Frame(chunk, w.codec)
	if err != nil {
		return err
	}
	if w.t64 != nil {
		transformed := w.t64.forwardFrame(frame)
		zero(frame)
		frame = transformed
	}
	encodedLen := len(frame) - t1FrameHeaderSize
	if encodedLen < 1 || encodedLen > ChunkSize {
		return fmt.Errorf("%w: internal T1 encoded frame length %d", ErrFormat, encodedLen)
	}
	bodyLen := uint32(encodedLen + 24)
	rh := recordHeader(recordTypeData, bodyLen)
	aad := t1ChunkAAD(rh, w.h, w.index, w.prevTag)
	aead, err := chacha20poly1305.NewX(w.dek[:])
	if err != nil {
		zero(frame)
		return fmt.Errorf("argoseal: initialize T1 XChaCha20-Poly1305: %w", err)
	}
	copy(w.rec[0:8], rh[:])
	out := aead.Seal(w.rec[8:8], nonceData(w.header.NoncePrefix, w.index), frame, aad)
	if len(out) != len(frame)+tagSize {
		zero(frame)
		return fmt.Errorf("argoseal: internal error: T1 data record body has length %d", len(out))
	}
	if err := writeAll(w.dst, w.rec[:8+len(out)]); err != nil {
		zero(frame)
		return fmt.Errorf("argoseal: write T1 data record: %w", err)
	}
	copy(w.prevTag[:], out[len(frame):])
	w.index++
	w.total += uint64(L)
	zero(frame)
	return nil
}

// Write buffers at most one MiB and emits each complete chunk immediately.
func (w *T1EncryptWriter) Write(p []byte) (int, error) {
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
			if w.bufLen == ChunkSize {
				if err := w.encryptAndWrite(w.buf); err != nil {
					w.err = err
					return written, err
				}
				w.bufLen = 0
			}
			continue
		}
		if len(p) >= ChunkSize {
			if err := w.encryptAndWrite(p[:ChunkSize]); err != nil {
				w.err = err
				return written, err
			}
			p = p[ChunkSize:]
			written += ChunkSize
			continue
		}
		n := copy(w.buf, p)
		w.bufLen = n
		written += n
		p = p[n:]
	}
	return written, nil
}

func (w *T1EncryptWriter) writeFooter() error {
	rh := recordHeader(recordTypeFooter, 32+tagSize)
	var plain [32]byte
	copy(plain[0:16], t1LabelEOF)
	binary.BigEndian.PutUint64(plain[16:24], w.index)
	binary.BigEndian.PutUint64(plain[24:32], w.total)
	aad := t1FooterAAD(rh, w.h, w.index, w.total, w.prevTag)
	aead, err := chacha20poly1305.NewX(w.dek[:])
	if err != nil {
		zero(plain[:])
		return fmt.Errorf("argoseal: initialize T1 XChaCha20-Poly1305: %w", err)
	}
	var rec [8 + 32 + tagSize]byte
	copy(rec[0:8], rh[:])
	out := aead.Seal(rec[8:8], nonceFooter(w.header.NoncePrefix), plain[:], aad)
	zero(plain[:])
	if len(out) != 32+tagSize {
		return fmt.Errorf("argoseal: internal error: T1 footer body has length %d", len(out))
	}
	if err := writeAll(w.dst, rec[:]); err != nil {
		return fmt.Errorf("argoseal: write T1 footer: %w", err)
	}
	return nil
}

func (w *T1EncryptWriter) clear() {
	zero(w.buf)
	zero(w.rec)
	zero(w.prevTag[:])
	if w.t64 != nil {
		w.t64.clear()
		w.t64 = nil
	}
	clearKey(&w.dek)
	w.bufLen = 0
}

// Close writes the final short frame (if any) and the Footer. It does not close
// dst and is idempotent. After an earlier Write error or Abort, no Footer is
// written.
func (w *T1EncryptWriter) Close() error {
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
func (w *T1EncryptWriter) Abort() {
	if w.aborted || w.closed {
		return
	}
	w.aborted = true
	w.closed = true
	w.closeErr = errWriterAborted
	w.clear()
}

func t1SealWithSuite(dst io.Writer, src io.Reader, passphrase, keyfile []byte, opts *T1SealOptions, suite uint16) (*T1Header, error) {
	w, err := newT1EncryptWriter(dst, passphrase, keyfile, opts, KindOpaque, suite)
	if err != nil {
		return nil, err
	}
	h := w.Header()
	buf := make([]byte, ChunkSize)
	if _, err := io.CopyBuffer(w, src, buf); err != nil {
		w.Abort()
		return &h, err
	}
	if err := w.Close(); err != nil {
		return &h, err
	}
	return &h, nil
}

// T1Seal encrypts src into dst as an opaque suite=2 T1 archive.
func T1Seal(dst io.Writer, src io.Reader, passphrase, keyfile []byte, opts *T1SealOptions) (*T1Header, error) {
	return t1SealWithSuite(dst, src, passphrase, keyfile, opts, T1Suite)
}

// T1XSeal encrypts src into dst as an opaque suite=3 T1X archive.
//
// EXPERIMENTAL: T1X applies the unverified T64-1 tensor transform. It is not
// part of default T1 and provides no additional security claim.
func T1XSeal(dst io.Writer, src io.Reader, passphrase, keyfile []byte, opts *T1SealOptions) (*T1Header, error) {
	return t1SealWithSuite(dst, src, passphrase, keyfile, opts, T1XSuite)
}

// T1DecryptReader is a streaming T1/T1X decoder. Read only returns plaintext
// from fully authenticated and fully decoded frames. Close must be called and
// its result checked to verify the Footer, counts and EOF.
type T1DecryptReader struct {
	src        io.Reader
	header     T1Header
	raw        [T1HeaderSize]byte
	h          [32]byte
	dek        [32]byte
	t64        *t64Cipher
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

func newT1DecryptReader(src io.Reader, passphrase, keyfile []byte, opts *T1OpenOptions, suite uint16) (*T1DecryptReader, error) {
	if src == nil {
		return nil, fmt.Errorf("%w: nil source reader", ErrInvalidArgument)
	}
	if !t1SuiteAllowed(suite) {
		return nil, fmt.Errorf("%w: T1 suite %d", ErrUnsupported, suite)
	}
	var lim *Limits
	maxOutput := defaultMaxT1OutputBytes
	if opts != nil {
		lim = opts.Limits
		if opts.MaxOutputBytes != 0 {
			maxOutput = opts.MaxOutputBytes
		}
	}
	h, raw, err := readT1Header(src)
	if err != nil {
		return nil, err
	}
	if h.Suite != suite {
		if suite == T1Suite {
			return nil, fmt.Errorf("%w: T1Open requires suite 2, got %d", ErrUnsupported, h.Suite)
		}
		return nil, fmt.Errorf("%w: T1XOpen requires suite 3, got %d", ErrUnsupported, h.Suite)
	}
	if err := checkLimits(h.Params, lim); err != nil {
		return nil, err
	}
	pw, err := normalizePassphrase(passphrase, false)
	if err != nil {
		return nil, err
	}
	defer zero(pw)
	present, err := keyfileState(keyfile)
	if err != nil {
		return nil, err
	}
	kc, err := t1KCTX(h)
	if err != nil {
		return nil, err
	}
	tr, err := deriveT1KDF(pw, keyfile, present, kc, h.Salt, h.Params)
	if err != nil {
		clearT1Trace(&tr)
		return nil, err
	}
	var kek [32]byte
	copy(kek[:], tr.KEK[:])
	clearT1Trace(&tr)
	defer clearKey(&kek)

	wrapAEAD, err := chacha20poly1305.NewX(kek[:])
	if err != nil {
		return nil, fmt.Errorf("argoseal: initialize T1 XChaCha20-Poly1305: %w", err)
	}
	aadWrap := make([]byte, 0, len(t1LabelWrap)+len(kc)+len(h.NoncePrefix))
	aadWrap = append(aadWrap, t1LabelWrap...)
	aadWrap = append(aadWrap, kc[:]...)
	aadWrap = append(aadWrap, h.NoncePrefix[:]...)
	dek, err := wrapAEAD.Open(nil, nonceWrap(h.NoncePrefix), raw[70:118], aadWrap)
	if err != nil || len(dek) != keySize {
		zero(dek)
		return nil, fmt.Errorf("%w: T1 wrapped DEK could not be authenticated", ErrAuthentication)
	}
	defer zero(dek)

	aadHeader := make([]byte, 0, len(t1LabelHeader)+118)
	aadHeader = append(aadHeader, t1LabelHeader...)
	aadHeader = append(aadHeader, raw[0:118]...)
	dekAEAD, err := chacha20poly1305.NewX(dek)
	if err != nil {
		return nil, fmt.Errorf("argoseal: initialize T1 XChaCha20-Poly1305: %w", err)
	}
	if _, err := dekAEAD.Open(nil, nonceHeader(h.NoncePrefix), raw[118:134], aadHeader); err != nil {
		return nil, fmt.Errorf("%w: T1 header tag could not be authenticated", ErrAuthentication)
	}
	hh := sha256.Sum256(raw[:])

	r := &T1DecryptReader{
		src: src, header: h, raw: raw, h: hh, maxOutput: maxOutput,
		rec: make([]byte, recordHeaderSize+t1MaxRecordBodyLen),
	}
	copy(r.dek[:], dek)
	if suite == T1XSuite {
		r.t64, err = newT64Cipher(r.dek, r.h)
		if err != nil {
			clearKey(&r.dek)
			return nil, fmt.Errorf("argoseal: initialize T64-1 experimental transform: %w", err)
		}
		r.t64Inverse = r.t64.inverseFrame
	}
	return r, nil
}

// NewT1DecryptReader opens a streaming suite=2 T1 reader.
func NewT1DecryptReader(src io.Reader, passphrase, keyfile []byte, opts *T1OpenOptions) (*T1DecryptReader, error) {
	return newT1DecryptReader(src, passphrase, keyfile, opts, T1Suite)
}

// NewT1XDecryptReader opens a streaming suite=3 T1X reader.
//
// EXPERIMENTAL: T1X applies the unverified T64-1 tensor transform. T64 inverse
// is entered only after the enclosing AEAD tag has authenticated.
func NewT1XDecryptReader(src io.Reader, passphrase, keyfile []byte, opts *T1OpenOptions) (*T1DecryptReader, error) {
	return newT1DecryptReader(src, passphrase, keyfile, opts, T1XSuite)
}

// Header returns the T1/T1X archive header.
func (r *T1DecryptReader) Header() T1Header { return r.header }

func (r *T1DecryptReader) setTerminal(err error) error {
	r.terminal = err
	return err
}

// t1OutputWouldExceed checks total+add > limit without overflowing uint64.
func t1OutputWouldExceed(total, add, limit uint64) bool {
	return add > limit || total > limit-add
}

// advance reads exactly one record, authenticates it before interpreting the
// frame, and publishes plaintext only after the full frame has decoded.
func (r *T1DecryptReader) advance() error {
	if r.terminal != nil {
		return r.terminal
	}
	if r.done {
		return io.EOF
	}
	rhBytes := r.rec[0:recordHeaderSize]
	if _, err := io.ReadFull(r.src, rhBytes); err != nil {
		if err == io.EOF || err == io.ErrUnexpectedEOF {
			return r.setTerminal(fmt.Errorf("%w: T1 archive ends before footer", ErrTruncated))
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
		return r.setTerminal(fmt.Errorf("%w: non-zero T1 record flags or reserved field", ErrFormat))
	}
	switch typ {
	case recordTypeData:
		if r.sawShort {
			return r.setTerminal(fmt.Errorf("%w: T1 data record follows a short final data record", ErrFormat))
		}
		if bodyLen < 25 || bodyLen > t1MaxRecordBodyLen {
			return r.setTerminal(fmt.Errorf("%w: T1 data record body_len %d out of range", ErrFormat, bodyLen))
		}
		if r.index >= maxDataRecordCount {
			return r.setTerminal(fmt.Errorf("%w: T1 data record counter reached 2^62", ErrResourceLimit))
		}
		body := r.rec[recordHeaderSize : recordHeaderSize+int(bodyLen)]
		if _, err := io.ReadFull(r.src, body); err != nil {
			if err == io.EOF || err == io.ErrUnexpectedEOF {
				return r.setTerminal(fmt.Errorf("%w: truncated T1 data record", ErrTruncated))
			}
			return r.setTerminal(err)
		}
		aead, err := chacha20poly1305.NewX(r.dek[:])
		if err != nil {
			return r.setTerminal(fmt.Errorf("argoseal: initialize T1 XChaCha20-Poly1305: %w", err))
		}
		aad := t1ChunkAAD(rh, r.h, r.index, r.prevTag)
		frame, err := aead.Open(r.frame[:0], nonceData(r.header.NoncePrefix, r.index), body, aad)
		if err != nil {
			return r.setTerminal(fmt.Errorf("%w: T1 data record %d", ErrAuthentication, r.index))
		}
		encodedLen := int(bodyLen) - 24
		if len(frame) != t1FrameHeaderSize+encodedLen {
			return r.setTerminal(fmt.Errorf("%w: T1 decrypted frame length %d is inconsistent", ErrFormat, len(frame)))
		}
		// This is the only T64 inverse call: the AEAD Open above has succeeded.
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
			return r.setTerminal(fmt.Errorf("%w: T1 total decoded output would exceed limit %d", ErrResourceLimit, r.maxOutput))
		}
		if decodedLen < ChunkSize {
			r.sawShort = true
		}
		r.total += decodedLen
		r.index++
		copy(r.prevTag[:], body[len(body)-tagSize:])
		r.pending = plain
		return nil

	case recordTypeFooter:
		if bodyLen != 32+tagSize {
			return r.setTerminal(fmt.Errorf("%w: T1 footer body_len %d is not 48", ErrFormat, bodyLen))
		}
		body := r.rec[recordHeaderSize : recordHeaderSize+48]
		if _, err := io.ReadFull(r.src, body); err != nil {
			if err == io.EOF || err == io.ErrUnexpectedEOF {
				return r.setTerminal(fmt.Errorf("%w: truncated T1 footer", ErrTruncated))
			}
			return r.setTerminal(err)
		}
		aead, err := chacha20poly1305.NewX(r.dek[:])
		if err != nil {
			return r.setTerminal(fmt.Errorf("argoseal: initialize T1 XChaCha20-Poly1305: %w", err))
		}
		aad := t1FooterAAD(rh, r.h, r.index, r.total, r.prevTag)
		plain, err := aead.Open(r.frame[:0], nonceFooter(r.header.NoncePrefix), body, aad)
		if err != nil {
			return r.setTerminal(fmt.Errorf("%w: T1 footer could not be authenticated", ErrAuthentication))
		}
		if len(plain) != 32 || !bytes.Equal(plain[:16], t1LabelEOF) {
			return r.setTerminal(fmt.Errorf("%w: T1 footer end-of-file label is invalid", ErrFormat))
		}
		if got := binary.BigEndian.Uint64(plain[16:24]); got != r.index {
			return r.setTerminal(fmt.Errorf("%w: T1 footer record count %d does not match %d", ErrFormat, got, r.index))
		}
		if got := binary.BigEndian.Uint64(plain[24:32]); got != r.total {
			return r.setTerminal(fmt.Errorf("%w: T1 footer plaintext length %d does not match %d", ErrFormat, got, r.total))
		}
		for {
			var one [1]byte
			n, err := r.src.Read(one[:])
			if n > 0 {
				return r.setTerminal(fmt.Errorf("%w: %d byte(s) after T1 footer", ErrTrailingData, n))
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
		return r.setTerminal(fmt.Errorf("%w: unknown T1 record type 0x%02x", ErrFormat, typ))
	}
}

// Read returns only complete frames whose AEAD, optional T64 inverse and codec
// decoding all succeeded. Later calls can still return Footer/EOF errors.
func (r *T1DecryptReader) Read(p []byte) (int, error) {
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

func (r *T1DecryptReader) wipe() {
	if r.t64 != nil {
		r.t64.clear()
		r.t64 = nil
	}
	zero(r.rec)
	zero(r.frame)
	zero(r.prevTag[:])
	clearKey(&r.dek)
	r.pending = nil
}

// Close drains all remaining decoded plaintext, verifies the T1 Footer/counts
// and EOF, wipes secrets, and is idempotent.
func (r *T1DecryptReader) Close() error {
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

func (r *T1DecryptReader) release() {
	if r.closed {
		return
	}
	r.closed = true
	r.closeErr = errReaderClosed
	r.wipe()
}

func t1OpenWithSuite(dst io.Writer, src io.Reader, passphrase, keyfile []byte, opts *T1OpenOptions, suite uint16) (*T1Header, error) {
	r, err := newT1DecryptReader(src, passphrase, keyfile, opts, suite)
	if err != nil {
		return nil, err
	}
	h := r.Header()
	buf := make([]byte, ChunkSize)
	if _, err := io.CopyBuffer(dst, r, buf); err != nil {
		_ = r.Close()
		return &h, err
	}
	if err := r.Close(); err != nil {
		return &h, err
	}
	return &h, nil
}

// T1Open decrypts a suite=2 T1 archive, accepting payload_kind 1 and 2.
func T1Open(dst io.Writer, src io.Reader, passphrase, keyfile []byte, opts *T1OpenOptions) (*T1Header, error) {
	return t1OpenWithSuite(dst, src, passphrase, keyfile, opts, T1Suite)
}

// T1XOpen decrypts a suite=3 T1X archive, accepting payload_kind 1 and 2.
//
// EXPERIMENTAL: T1X applies the unverified T64-1 tensor transform and provides
// no additional security claim.
func T1XOpen(dst io.Writer, src io.Reader, passphrase, keyfile []byte, opts *T1OpenOptions) (*T1Header, error) {
	return t1OpenWithSuite(dst, src, passphrase, keyfile, opts, T1XSuite)
}

// T1Inspect strictly parses a suite=2 T1 or suite=3 T1X Header. It does not
// authenticate, derive keys, or read records.
func T1Inspect(src io.Reader, limits *Limits) (*T1Header, error) {
	if src == nil {
		return nil, fmt.Errorf("%w: nil source reader", ErrInvalidArgument)
	}
	h, _, err := readT1Header(src)
	if err != nil {
		return nil, err
	}
	if err := checkLimits(h.Params, limits); err != nil {
		return nil, err
	}
	return &h, nil
}
