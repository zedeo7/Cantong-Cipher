package argoseal

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"

	"golang.org/x/crypto/chacha20poly1305"
)

var (
	errWriterClosed  = fmt.Errorf("%w: encrypt writer is closed", ErrInvalidArgument)
	errWriterAborted = fmt.Errorf("%w: encrypt writer was aborted", ErrInvalidArgument)
	errReaderClosed  = fmt.Errorf("%w: decrypt reader is closed", ErrInvalidArgument)
)

// resolveSealOptions turns the zero Params into the balanced profile and
// enforces both hard format ranges and the caller's local limits.
func resolveSealOptions(opts *SealOptions) (Params, *Limits, error) {
	var o SealOptions
	if opts != nil {
		o = *opts
	}
	p := o.Params
	if p == (Params{}) {
		p = DefaultParams()
	} else if msg := paramsProblem(p); msg != "" {
		return Params{}, nil, fmt.Errorf("%w: %s", ErrInvalidArgument, msg)
	}
	if err := checkLimits(p, o.Limits); err != nil {
		return Params{}, nil, err
	}
	return p, o.Limits, nil
}

// EncryptWriter is a streaming ArgoSeal encoder. It never closes dst.
type EncryptWriter struct {
	dst      io.Writer
	header   Header
	raw      [HeaderSize]byte
	h        [32]byte
	dek      [32]byte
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

// NewEncryptWriter starts an opaque (payload_kind=1) archive. Randomness comes
// from crypto/rand; on any failure nothing is written.
func NewEncryptWriter(dst io.Writer, passphrase, keyfile []byte, opts *SealOptions) (*EncryptWriter, error) {
	return newEncryptWriter(dst, passphrase, keyfile, opts, KindOpaque)
}

func newEncryptWriter(dst io.Writer, passphrase, keyfile []byte, opts *SealOptions, kind uint8) (*EncryptWriter, error) {
	if dst == nil {
		return nil, fmt.Errorf("%w: nil destination writer", ErrInvalidArgument)
	}
	if kind != KindOpaque && kind != KindTar {
		return nil, fmt.Errorf("%w: invalid payload kind %d", ErrInvalidArgument, kind)
	}
	p, lim, err := resolveSealOptions(opts)
	if err != nil {
		return nil, err
	}
	_ = lim
	pw, err := normalizePassphrase(passphrase, true)
	if err != nil {
		return nil, err
	}
	defer zero(pw)
	present, err := keyfileState(keyfile)
	if err != nil {
		return nil, err
	}

	h := newHeader(p, kind)
	if _, err := io.ReadFull(rand.Reader, h.Salt[:]); err != nil {
		return nil, fmt.Errorf("argoseal: random source failed for salt: %w", err)
	}
	if _, err := io.ReadFull(rand.Reader, h.NoncePrefix[:]); err != nil {
		return nil, fmt.Errorf("argoseal: random source failed for nonce prefix: %w", err)
	}
	var dek [32]byte
	if _, err := io.ReadFull(rand.Reader, dek[:]); err != nil {
		return nil, fmt.Errorf("argoseal: random source failed for DEK: %w", err)
	}
	defer clearKey(&dek)

	kc, err := kctx(h)
	if err != nil {
		return nil, err
	}
	tr, err := deriveKDF(pw, keyfile, present, kc, h.Salt, p)
	if err != nil {
		return nil, err
	}
	var kek [32]byte
	copy(kek[:], tr.KEK[:])
	clearTrace(&tr)
	defer clearKey(&kek)

	aead, err := chacha20poly1305.NewX(kek[:])
	if err != nil {
		return nil, fmt.Errorf("argoseal: initialize XChaCha20-Poly1305: %w", err)
	}
	aadWrap := make([]byte, 0, len(labelWrap)+len(kc)+len(h.NoncePrefix))
	aadWrap = append(aadWrap, labelWrap...)
	aadWrap = append(aadWrap, kc[:]...)
	aadWrap = append(aadWrap, h.NoncePrefix[:]...)
	wrapped := aead.Seal(nil, nonceWrap(h.NoncePrefix), dek[:], aadWrap)
	if len(wrapped) != len(h.WrappedDEK) {
		return nil, fmt.Errorf("argoseal: internal error: wrapped DEK has length %d", len(wrapped))
	}
	copy(h.WrappedDEK[:], wrapped)
	zero(wrapped)

	dekAEAD, err := chacha20poly1305.NewX(dek[:])
	if err != nil {
		return nil, fmt.Errorf("argoseal: initialize XChaCha20-Poly1305: %w", err)
	}
	aadHeader := make([]byte, 0, len(labelHeader)+118)
	aadHeader = append(aadHeader, labelHeader...)
	prefix, err := marshalHeader(h)
	if err != nil {
		return nil, err
	}
	aadHeader = append(aadHeader, prefix[0:118]...)
	// The Header tag is keyed by the unwrapped DEK, never by the KEK.
	headerTag := dekAEAD.Seal(nil, nonceHeader(h.NoncePrefix), nil, aadHeader)
	if len(headerTag) != len(h.HeaderTag) {
		return nil, fmt.Errorf("argoseal: internal error: header tag has length %d", len(headerTag))
	}
	copy(h.HeaderTag[:], headerTag)
	zero(headerTag)

	raw, err := marshalHeader(h)
	if err != nil {
		return nil, err
	}
	w := &EncryptWriter{
		dst:    dst,
		header: h,
		raw:    raw,
		dek:    dek,
		buf:    make([]byte, ChunkSize),
		rec:    make([]byte, recordHeaderSize+ChunkSize+tagSize),
	}
	w.h = sha256.Sum256(raw[:])
	if err := writeAll(dst, raw[:]); err != nil {
		zero(w.buf)
		zero(w.rec)
		clearKey(&w.dek)
		return nil, fmt.Errorf("argoseal: write header: %w", err)
	}
	return w, nil
}

// Header returns the archive header. It remains valid after Close or Abort.
func (w *EncryptWriter) Header() Header { return w.header }

// writeAll writes all of p, turning a zero-length write into io.ErrShortWrite.
func writeAll(dst io.Writer, p []byte) error {
	for len(p) > 0 {
		n, err := dst.Write(p)
		if n < 0 || n > len(p) {
			return fmt.Errorf("argoseal: invalid write count %d", n)
		}
		if n > 0 {
			p = p[n:]
		}
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
	}
	return nil
}

func nonceWrap(prefix [16]byte) []byte {
	n := nonceFor(prefix, counterWrap)
	return n[:]
}
func nonceFooter(prefix [16]byte) []byte {
	n := nonceFor(prefix, counterFooter)
	return n[:]
}
func nonceHeader(prefix [16]byte) []byte {
	n := nonceFor(prefix, counterHeaderTag)
	return n[:]
}
func nonceData(prefix [16]byte, i uint64) []byte {
	n := nonceFor(prefix, counterData+i)
	return n[:]
}

func chunkAAD(rh [8]byte, h [32]byte, i uint64, prev [16]byte) []byte {
	a := make([]byte, 0, len(labelChunk)+8+32+8+16)
	a = append(a, labelChunk...)
	a = append(a, rh[:]...)
	a = append(a, h[:]...)
	var n [8]byte
	binary.BigEndian.PutUint64(n[:], i)
	a = append(a, n[:]...)
	a = append(a, prev[:]...)
	return a
}

func footerAAD(rh [8]byte, h [32]byte, n, total uint64, prev [16]byte) []byte {
	a := make([]byte, 0, len(labelFooter)+8+32+8+8+16)
	a = append(a, labelFooter...)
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

// encryptAndWrite encrypts one complete non-empty chunk and appends a record.
func (w *EncryptWriter) encryptAndWrite(chunk []byte) error {
	L := len(chunk)
	if L < 1 || L > ChunkSize {
		return fmt.Errorf("%w: internal chunk length %d", ErrFormat, L)
	}
	if w.index >= maxDataRecordCount {
		return fmt.Errorf("%w: data record counter reached 2^62", ErrResourceLimit)
	}
	if uint64(L) > ^uint64(0)-w.total {
		return fmt.Errorf("%w: plaintext length overflow", ErrResourceLimit)
	}
	aead, err := chacha20poly1305.NewX(w.dek[:])
	if err != nil {
		return fmt.Errorf("argoseal: initialize XChaCha20-Poly1305: %w", err)
	}
	rh := recordHeader(recordTypeData, uint32(L+tagSize))
	copy(w.rec[0:8], rh[:])
	aad := chunkAAD(rh, w.h, w.index, w.prevTag)
	out := aead.Seal(w.rec[8:8], nonceData(w.header.NoncePrefix, w.index), chunk, aad)
	if len(out) != L+tagSize {
		return fmt.Errorf("argoseal: internal error: data record body has length %d", len(out))
	}
	if err := writeAll(w.dst, w.rec[:8+L+tagSize]); err != nil {
		return fmt.Errorf("argoseal: write data record: %w", err)
	}
	copy(w.prevTag[:], w.rec[8+L:8+L+tagSize])
	w.index++
	w.total += uint64(L)
	return nil
}

// Write buffers at most one MiB, emits every complete chunk, and never writes a
// zero-length data record. Bytes only become a record once a full chunk exists;
// the final short chunk is emitted by Close.
func (w *EncryptWriter) Write(p []byte) (int, error) {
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

func (w *EncryptWriter) writeFooter() error {
	rh := recordHeader(recordTypeFooter, 32+tagSize)
	var plain [32]byte
	copy(plain[0:16], labelEOF)
	binary.BigEndian.PutUint64(plain[16:24], w.index)
	binary.BigEndian.PutUint64(plain[24:32], w.total)
	aead, err := chacha20poly1305.NewX(w.dek[:])
	if err != nil {
		return fmt.Errorf("argoseal: initialize XChaCha20-Poly1305: %w", err)
	}
	aad := footerAAD(rh, w.h, w.index, w.total, w.prevTag)
	var rec [8 + 32 + tagSize]byte
	copy(rec[0:8], rh[:])
	out := aead.Seal(rec[8:8], nonceFooter(w.header.NoncePrefix), plain[:], aad)
	if len(out) != 32+tagSize {
		return fmt.Errorf("argoseal: internal error: footer body has length %d", len(out))
	}
	if err := writeAll(w.dst, rec[:]); err != nil {
		return fmt.Errorf("argoseal: write footer: %w", err)
	}
	zero(plain[:])
	return nil
}

// Close emits the final short chunk (if any) and the Footer. It does not close
// dst. Repeated calls return the same result. If any earlier write failed, or
// Abort was called, no Footer is written.
func (w *EncryptWriter) Close() error {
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

// clear wipes secret state after the writer reaches a terminal state.
func (w *EncryptWriter) clear() {
	zero(w.buf)
	zero(w.rec)
	zero(w.prevTag[:])
	clearKey(&w.dek)
	w.bufLen = 0
}

// Abort discards all state without writing a Footer and does not close dst.
// It is safe to call more than once and safe to omit Close afterwards.
func (w *EncryptWriter) Abort() {
	if w.aborted || w.closed {
		return
	}
	w.aborted = true
	w.closed = true
	w.closeErr = errWriterAborted
	w.clear()
}

// Seal encrypts src into dst as an opaque archive. It never closes either
// caller-owned stream. On a source or destination error it Aborts the writer,
// so no Footer is emitted.
func Seal(dst io.Writer, src io.Reader, passphrase, keyfile []byte, opts *SealOptions) (*Header, error) {
	w, err := NewEncryptWriter(dst, passphrase, keyfile, opts)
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

// DecryptReader is a streaming ArgoSeal decoder. Read only returns plaintext
// from fully authenticated data records. Call Close (and check its error) to
// verify the Footer, counts and absence of trailing data.
type DecryptReader struct {
	src      io.Reader
	header   Header
	raw      [HeaderSize]byte
	h        [32]byte
	dek      [32]byte
	rec      []byte
	plain    []byte
	pending  []byte
	index    uint64
	total    uint64
	prevTag  [16]byte
	sawShort bool
	terminal error // nil, io.EOF, or a terminal error
	closed   bool
	closeErr error
	done     bool
}

// NewDecryptReader parses and authenticates the Header, derives the KEK, and
// unwraps the DEK. It does not read any data record.
func NewDecryptReader(src io.Reader, passphrase, keyfile []byte, opts *OpenOptions) (*DecryptReader, error) {
	if src == nil {
		return nil, fmt.Errorf("%w: nil source reader", ErrInvalidArgument)
	}
	var lim *Limits
	if opts != nil {
		lim = opts.Limits
	}
	h, raw, err := readHeader(src)
	if err != nil {
		return nil, err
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
	kc, err := kctx(h)
	if err != nil {
		return nil, err
	}
	tr, err := deriveKDF(pw, keyfile, present, kc, h.Salt, h.Params)
	if err != nil {
		return nil, err
	}
	var kek [32]byte
	copy(kek[:], tr.KEK[:])
	clearTrace(&tr)
	defer clearKey(&kek)

	aead, err := chacha20poly1305.NewX(kek[:])
	if err != nil {
		return nil, fmt.Errorf("argoseal: initialize XChaCha20-Poly1305: %w", err)
	}
	aadWrap := make([]byte, 0, len(labelWrap)+len(kc)+len(h.NoncePrefix))
	aadWrap = append(aadWrap, labelWrap...)
	aadWrap = append(aadWrap, kc[:]...)
	aadWrap = append(aadWrap, h.NoncePrefix[:]...)
	dek, err := aead.Open(nil, nonceWrap(h.NoncePrefix), h.WrappedDEK[:], aadWrap)
	if err != nil || len(dek) != keySize {
		zero(dek)
		return nil, fmt.Errorf("%w: wrapped DEK could not be authenticated", ErrAuthentication)
	}
	defer func() {
		zero(dek)
	}()

	aadHeader := make([]byte, 0, len(labelHeader)+118)
	aadHeader = append(aadHeader, labelHeader...)
	aadHeader = append(aadHeader, raw[0:118]...)
	dekAEAD, err := chacha20poly1305.NewX(dek)
	if err != nil {
		return nil, fmt.Errorf("argoseal: initialize XChaCha20-Poly1305: %w", err)
	}
	if _, err := dekAEAD.Open(nil, nonceHeader(h.NoncePrefix), h.HeaderTag[:], aadHeader); err != nil {
		return nil, fmt.Errorf("%w: header tag could not be authenticated", ErrAuthentication)
	}

	r := &DecryptReader{
		src:    src,
		header: h,
		raw:    raw,
		dek:    [32]byte{},
		rec:    make([]byte, recordHeaderSize+ChunkSize+tagSize),
		plain:  make([]byte, 0, ChunkSize),
	}
	copy(r.dek[:], dek)
	r.h = sha256.Sum256(raw[:])
	return r, nil
}

// Header returns the archive header.
func (r *DecryptReader) Header() Header { return r.header }

func (r *DecryptReader) setTerminal(err error) error {
	r.terminal = err
	return err
}

// advance reads exactly one record. It places authenticated data plaintext in
// r.pending or sets r.terminal (io.EOF after a fully verified archive).
func (r *DecryptReader) advance() error {
	if r.terminal != nil {
		return r.terminal
	}
	if r.done {
		return io.EOF
	}
	rhBytes := r.rec[0:recordHeaderSize]
	if _, err := io.ReadFull(r.src, rhBytes); err != nil {
		if err == io.EOF || err == io.ErrUnexpectedEOF {
			return r.setTerminal(fmt.Errorf("%w: archive ends before footer", ErrTruncated))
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
		return r.setTerminal(fmt.Errorf("%w: non-zero record flags or reserved field", ErrFormat))
	}
	switch typ {
	case recordTypeData:
		if r.sawShort {
			return r.setTerminal(fmt.Errorf("%w: data record follows a short final data record", ErrFormat))
		}
		if bodyLen < 1+tagSize || bodyLen > ChunkSize+tagSize {
			return r.setTerminal(fmt.Errorf("%w: data record body_len %d out of range", ErrFormat, bodyLen))
		}
		if r.index >= maxDataRecordCount {
			return r.setTerminal(fmt.Errorf("%w: data record counter reached 2^62", ErrResourceLimit))
		}
		body := r.rec[recordHeaderSize : recordHeaderSize+int(bodyLen)]
		if _, err := io.ReadFull(r.src, body); err != nil {
			if err == io.EOF || err == io.ErrUnexpectedEOF {
				return r.setTerminal(fmt.Errorf("%w: truncated data record", ErrTruncated))
			}
			return r.setTerminal(err)
		}
		L := int(bodyLen) - tagSize
		tag := body[L:]
		aead, err := chacha20poly1305.NewX(r.dek[:])
		if err != nil {
			return r.setTerminal(fmt.Errorf("argoseal: initialize XChaCha20-Poly1305: %w", err))
		}
		aad := chunkAAD(rh, r.h, r.index, r.prevTag)
		// Open expects ciphertext || tag, i.e. the entire record body.
		plain, err := aead.Open(r.plain[:0], nonceData(r.header.NoncePrefix, r.index), body, aad)
		if err != nil {
			return r.setTerminal(fmt.Errorf("%w: data record %d", ErrAuthentication, r.index))
		}
		copy(r.prevTag[:], tag)
		r.index++
		if uint64(L) > ^uint64(0)-r.total {
			return r.setTerminal(fmt.Errorf("%w: plaintext length overflow", ErrResourceLimit))
		}
		r.total += uint64(L)
		if L < ChunkSize {
			r.sawShort = true
		}
		r.pending = plain[:L]
		return nil

	case recordTypeFooter:
		if bodyLen != 32+tagSize {
			return r.setTerminal(fmt.Errorf("%w: footer body_len %d is not 48", ErrFormat, bodyLen))
		}
		body := r.rec[recordHeaderSize : recordHeaderSize+48]
		if _, err := io.ReadFull(r.src, body); err != nil {
			if err == io.EOF || err == io.ErrUnexpectedEOF {
				return r.setTerminal(fmt.Errorf("%w: truncated footer", ErrTruncated))
			}
			return r.setTerminal(err)
		}
		aead, err := chacha20poly1305.NewX(r.dek[:])
		if err != nil {
			return r.setTerminal(fmt.Errorf("argoseal: initialize XChaCha20-Poly1305: %w", err))
		}
		aad := footerAAD(rh, r.h, r.index, r.total, r.prevTag)
		// The 48-byte footer body is 32 bytes of ciphertext plus the 16-byte tag.
		plain, err := aead.Open(r.plain[:0], nonceFooter(r.header.NoncePrefix), body, aad)
		if err != nil {
			return r.setTerminal(fmt.Errorf("%w: footer could not be authenticated", ErrAuthentication))
		}
		if len(plain) != 32 || !bytes.Equal(plain[:16], labelEOF) {
			return r.setTerminal(fmt.Errorf("%w: footer end-of-file label is invalid", ErrFormat))
		}
		if got := binary.BigEndian.Uint64(plain[16:24]); got != r.index {
			return r.setTerminal(fmt.Errorf("%w: footer record count %d does not match %d", ErrFormat, got, r.index))
		}
		if got := binary.BigEndian.Uint64(plain[24:32]); got != r.total {
			return r.setTerminal(fmt.Errorf("%w: footer plaintext length %d does not match %d", ErrFormat, got, r.total))
		}
		// A valid footer is not the end until the source is at EOF.
		for {
			var one [1]byte
			n, err := r.src.Read(one[:])
			if n > 0 {
				return r.setTerminal(fmt.Errorf("%w: %d byte(s) after footer", ErrTrailingData, n))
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
		return r.setTerminal(fmt.Errorf("%w: unknown record type 0x%02x", ErrFormat, typ))
	}
}

// Read returns only complete, already authenticated data-record plaintext. A
// later call can still return ErrAuthentication, ErrTruncated or
// ErrTrailingData; callers needing all-or-nothing output must stage it.
func (r *DecryptReader) Read(p []byte) (int, error) {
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

// Close drains all remaining authenticated plaintext, verifies the Footer and
// EOF, and wipes secrets. It is idempotent and returns the same result on every
// call. An archive-level error returned by Read is also returned by Close.
func (r *DecryptReader) Close() error {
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
		// advance produced plaintext; the loop discards it without exposing it.
	}
	if r.terminal == io.EOF {
		r.closeErr = nil
	} else if r.terminal != nil {
		r.closeErr = r.terminal
	}
	r.pending = nil
	zero(r.plain)
	zero(r.rec)
	zero(r.prevTag[:])
	clearKey(&r.dek)
	return r.closeErr
}

// release wipes a reader without draining it. It is used only by internal
// callers that have already decided to reject the archive (for example because
// Unpack saw payload_kind=1).
func (r *DecryptReader) release() {
	if r.closed {
		return
	}
	r.closed = true
	r.closeErr = errReaderClosed
	r.pending = nil
	zero(r.plain)
	zero(r.rec)
	zero(r.prevTag[:])
	clearKey(&r.dek)
}

// Open decrypts src into dst, accepting payload_kind 1 and 2. It never closes
// the caller-owned streams. On success it has also verified the Footer and the
// absence of trailing data.
func Open(dst io.Writer, src io.Reader, passphrase, keyfile []byte, opts *OpenOptions) (*Header, error) {
	r, err := NewDecryptReader(src, passphrase, keyfile, opts)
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

// Inspect reads and strictly parses only the 134-byte Header and applies the
// local KDF limits. It does not derive any key or authenticate anything.
func Inspect(src io.Reader, limits *Limits) (*Header, error) {
	if src == nil {
		return nil, fmt.Errorf("%w: nil source reader", ErrInvalidArgument)
	}
	h, _, err := readHeader(src)
	if err != nil {
		return nil, err
	}
	if err := checkLimits(h.Params, limits); err != nil {
		return nil, err
	}
	return &h, nil
}

// ErrorsIsAuthentication is a tiny convenience for callers that only need a
// boolean; it is not required by the frozen API.
func ErrorsIsAuthentication(err error) bool { return errors.Is(err, ErrAuthentication) }
