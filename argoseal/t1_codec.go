package argoseal

import (
	"bytes"
	"compress/flate"
	"encoding/binary"
	"fmt"
	"io"

	"github.com/klauspost/compress/zstd"
)

const t1FrameHeaderSize = 8

func validT1CodecPolicy(p T1CodecPolicy) bool {
	return p == T1CodecAuto || p == T1CodecRaw || p == T1CodecDeflate || p == T1CodecZstd
}

func t1FrameHeader(codec uint8, decodedLen int) [t1FrameHeaderSize]byte {
	var f [t1FrameHeaderSize]byte
	f[0] = T1FrameVersion
	f[1] = codec
	f[2] = 0
	f[3] = 0
	binary.BigEndian.PutUint32(f[4:8], uint32(decodedLen))
	return f
}

func deflateT1Payload(plain []byte) ([]byte, error) {
	var buf bytes.Buffer
	w, err := flate.NewWriter(&buf, flate.BestCompression)
	if err != nil {
		return nil, err
	}
	if _, err := w.Write(plain); err != nil {
		_ = w.Close()
		return nil, err
	}
	if err := w.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func zstdT1Payload(plain []byte) ([]byte, error) {
	w, err := zstd.NewWriter(nil,
		zstd.WithEncoderLevel(zstd.SpeedBestCompression),
		zstd.WithEncoderConcurrency(1),
		zstd.WithEncoderCRC(true),
		zstd.WithWindowSize(ChunkSize),
	)
	if err != nil {
		return nil, err
	}
	out := w.EncodeAll(plain, nil)
	if err := w.Close(); err != nil {
		return nil, err
	}
	return out, nil
}

// chooseT1FramePayload implements the deterministic candidate rule. raw is
// always available; nil deflated/zstd payloads mean that candidate was not
// selected by the policy. Candidates replace the incumbent only when strictly
// smaller, so ties resolve raw -> DEFLATE -> zstd.
func chooseT1FramePayload(plain, deflated, zstded []byte) (uint8, []byte) {
	bestCodec := T1FrameCodecRaw
	bestPayload := plain
	if deflated != nil && len(deflated) < len(bestPayload) {
		bestCodec, bestPayload = T1FrameCodecDeflate, deflated
	}
	if zstded != nil && len(zstded) < len(bestPayload) {
		bestCodec, bestPayload = T1FrameCodecZstd, zstded
	}
	return bestCodec, bestPayload
}

// encodeT1Frame picks the smallest candidate according to SPEC-T1 4.2. Raw is
// always present and wins ties. A candidate replaces the current choice only
// when it is strictly smaller, which also implements raw -> DEFLATE -> zstd.
func encodeT1Frame(plain []byte, policy T1CodecPolicy) ([]byte, error) {
	if len(plain) < 1 || len(plain) > ChunkSize {
		return nil, fmt.Errorf("%w: T1 frame plaintext length %d out of range", ErrInvalidArgument, len(plain))
	}
	if !validT1CodecPolicy(policy) {
		return nil, fmt.Errorf("%w: unknown T1 codec policy %d", ErrInvalidArgument, policy)
	}

	var deflated, zstded []byte
	if policy == T1CodecAuto || policy == T1CodecDeflate {
		if candidate, err := deflateT1Payload(plain); err == nil {
			deflated = candidate
		} else {
			return nil, fmt.Errorf("argoseal: DEFLATE encode failed: %w", err)
		}
	}
	if policy == T1CodecAuto || policy == T1CodecZstd {
		candidate, err := zstdT1Payload(plain)
		if err != nil {
			return nil, fmt.Errorf("argoseal: zstd encode failed: %w", err)
		}
		zstded = candidate
	}
	bestCodec, bestPayload := chooseT1FramePayload(plain, deflated, zstded)

	frame := make([]byte, t1FrameHeaderSize+len(bestPayload))
	header := t1FrameHeader(bestCodec, len(plain))
	copy(frame[:t1FrameHeaderSize], header[:])
	copy(frame[t1FrameHeaderSize:], bestPayload)
	return frame, nil
}

// strictCountReader implements flate.Reader (Read and ReadByte) so compress/flate
// does not place its own buffering layer between us and the encoded payload.
// It counts every byte handed to the decoder, allowing an exact-consumption
// check after the stream ends.
type strictCountReader struct {
	r *bytes.Reader
	n int
}

func (r *strictCountReader) Read(p []byte) (int, error) {
	n, err := r.r.Read(p)
	r.n += n
	return n, err
}

func (r *strictCountReader) ReadByte() (byte, error) {
	b, err := r.r.ReadByte()
	if err == nil {
		r.n++
	}
	return b, err
}

func decodeDeflateT1Payload(payload []byte, decodedLen int) ([]byte, error) {
	cr := &strictCountReader{r: bytes.NewReader(payload)}
	fr := flate.NewReader(cr)
	defer fr.Close()
	out, err := io.ReadAll(io.LimitReader(fr, int64(decodedLen)+1))
	if err != nil {
		return nil, fmt.Errorf("%w: DEFLATE decode failed", ErrFormat)
	}
	if len(out) != decodedLen {
		return nil, fmt.Errorf("%w: DEFLATE output length %d does not match decoded_len %d", ErrFormat, len(out), decodedLen)
	}
	if cr.n != len(payload) {
		return nil, fmt.Errorf("%w: DEFLATE consumed %d of %d encoded bytes", ErrFormat, cr.n, len(payload))
	}
	return out, nil
}

// zstdFrameExtent validates the RFC 8878 framing of exactly one ordinary zstd
// frame and returns its byte boundary. It deliberately rejects skippable
// frames, dictionaries, reserved bits, reserved block types, and any second
// frame or trailing byte. The actual block contents are decoded by the zstd
// library with bounded memory and window options.
func zstdFrameExtent(payload []byte) (int, error) {
	if len(payload) < 4 || !bytes.Equal(payload[0:4], []byte{0x28, 0xb5, 0x2f, 0xfd}) {
		return 0, fmt.Errorf("%w: zstd frame magic is invalid", ErrFormat)
	}
	pos := 4
	if pos >= len(payload) {
		return 0, fmt.Errorf("%w: truncated zstd frame header", ErrFormat)
	}
	fhd := payload[pos]
	pos++
	fcsFlag := fhd >> 6
	singleSegment := (fhd >> 5) & 1
	unused := (fhd >> 4) & 1
	reserved := (fhd >> 3) & 1
	checksum := (fhd >> 2) & 1
	dictFlag := fhd & 3
	if unused != 0 || reserved != 0 {
		return 0, fmt.Errorf("%w: reserved zstd frame header bit is set", ErrFormat)
	}
	if singleSegment == 0 {
		if pos >= len(payload) {
			return 0, fmt.Errorf("%w: truncated zstd window descriptor", ErrFormat)
		}
		wd := payload[pos]
		pos++
		exponent := uint64(wd >> 3)
		mantissa := uint64(wd & 7)
		base := uint64(1) << (10 + exponent)
		window := base + (base/8)*mantissa
		if window > ChunkSize {
			return 0, fmt.Errorf("%w: zstd window %d exceeds %d", ErrFormat, window, ChunkSize)
		}
	}

	dictBytes := [...]int{0, 1, 2, 4}[dictFlag]
	if pos+dictBytes > len(payload) {
		return 0, fmt.Errorf("%w: truncated zstd dictionary id", ErrFormat)
	}
	var dictID uint32
	switch dictBytes {
	case 1:
		dictID = uint32(payload[pos])
	case 2:
		dictID = uint32(binary.LittleEndian.Uint16(payload[pos : pos+2]))
	case 4:
		dictID = binary.LittleEndian.Uint32(payload[pos : pos+4])
	}
	pos += dictBytes
	if dictID != 0 {
		return 0, fmt.Errorf("%w: zstd frame requires dictionary %d", ErrUnsupported, dictID)
	}

	fcsBytes := 0
	if singleSegment != 0 && fcsFlag == 0 {
		fcsBytes = 1
	} else {
		switch fcsFlag {
		case 0:
			fcsBytes = 0
		case 1:
			fcsBytes = 2
		case 2:
			fcsBytes = 4
		case 3:
			fcsBytes = 8
		}
	}
	if pos+fcsBytes > len(payload) {
		return 0, fmt.Errorf("%w: truncated zstd frame content size", ErrFormat)
	}
	var fcs uint64
	switch fcsBytes {
	case 1:
		fcs = uint64(payload[pos])
	case 2:
		fcs = uint64(binary.LittleEndian.Uint16(payload[pos:pos+2])) + 256
	case 4:
		fcs = uint64(binary.LittleEndian.Uint32(payload[pos : pos+4]))
	case 8:
		fcs = binary.LittleEndian.Uint64(payload[pos : pos+8])
	}
	pos += fcsBytes
	if fcsBytes != 0 && fcs > ChunkSize {
		return 0, fmt.Errorf("%w: zstd frame content size %d exceeds %d", ErrFormat, fcs, ChunkSize)
	}

	for {
		if pos+3 > len(payload) {
			return 0, fmt.Errorf("%w: truncated zstd block header", ErrFormat)
		}
		h := uint32(payload[pos]) | uint32(payload[pos+1])<<8 | uint32(payload[pos+2])<<16
		pos += 3
		last := h & 1
		blockType := (h >> 1) & 3
		blockSize := int(h >> 3)
		if blockType == 3 {
			return 0, fmt.Errorf("%w: reserved zstd block type", ErrFormat)
		}
		need := blockSize
		if blockType == 1 { // RLE: one byte expands to blockSize bytes.
			need = 1
		}
		if pos+need > len(payload) {
			return 0, fmt.Errorf("%w: truncated zstd block", ErrFormat)
		}
		pos += need
		if last != 0 {
			break
		}
	}
	if checksum != 0 {
		if pos+4 > len(payload) {
			return 0, fmt.Errorf("%w: truncated zstd content checksum", ErrFormat)
		}
		pos += 4
	}
	return pos, nil
}

func decodeZstdT1Payload(payload []byte, decodedLen int) ([]byte, error) {
	end, err := zstdFrameExtent(payload)
	if err != nil {
		return nil, err
	}
	if end != len(payload) {
		return nil, fmt.Errorf("%w: zstd payload has %d trailing or second-frame bytes", ErrFormat, len(payload)-end)
	}
	cr := &strictCountReader{r: bytes.NewReader(payload)}
	dec, err := zstd.NewReader(cr,
		zstd.WithDecoderConcurrency(1),
		zstd.WithDecoderMaxWindow(ChunkSize),
		zstd.WithDecoderMaxMemory(64<<20),
		zstd.WithDecoderLowmem(true),
	)
	if err != nil {
		return nil, fmt.Errorf("%w: initialize zstd decoder", ErrFormat)
	}
	defer dec.Close()
	out, err := io.ReadAll(io.LimitReader(dec, int64(decodedLen)+1))
	if err != nil {
		return nil, fmt.Errorf("%w: zstd decode failed", ErrFormat)
	}
	if len(out) != decodedLen {
		return nil, fmt.Errorf("%w: zstd output length %d does not match decoded_len %d", ErrFormat, len(out), decodedLen)
	}
	if cr.n != len(payload) {
		return nil, fmt.Errorf("%w: zstd consumed %d of %d encoded bytes", ErrFormat, cr.n, len(payload))
	}
	return out, nil
}

// decodeT1Frame validates an already-decrypted Frame and returns its plaintext.
// It selects exactly one decoder from the authenticated codec identifier and
// never falls back to a different codec or raw.
func decodeT1Frame(frame []byte, encodedLen int) ([]byte, error) {
	if len(frame) < t1FrameHeaderSize {
		return nil, fmt.Errorf("%w: T1 frame is shorter than its header", ErrFormat)
	}
	if frame[0] != T1FrameVersion {
		return nil, fmt.Errorf("%w: unsupported T1 frame version %d", ErrFormat, frame[0])
	}
	codec := frame[1]
	if codec > T1FrameCodecZstd {
		return nil, fmt.Errorf("%w: unknown T1 frame codec %d", ErrUnsupported, codec)
	}
	if frame[2] != 0 || frame[3] != 0 {
		return nil, fmt.Errorf("%w: T1 frame flags/reserved must be zero", ErrFormat)
	}
	decodedLen := int(binary.BigEndian.Uint32(frame[4:8]))
	if decodedLen < 1 || decodedLen > ChunkSize {
		return nil, fmt.Errorf("%w: T1 frame decoded_len %d out of range", ErrFormat, decodedLen)
	}
	if encodedLen < 1 || encodedLen > ChunkSize {
		return nil, fmt.Errorf("%w: T1 frame encoded_len %d out of range", ErrFormat, encodedLen)
	}
	if len(frame) != t1FrameHeaderSize+encodedLen {
		return nil, fmt.Errorf("%w: T1 frame length %d does not match encoded_len %d", ErrFormat, len(frame), encodedLen)
	}
	payload := frame[t1FrameHeaderSize:]
	switch codec {
	case T1FrameCodecRaw:
		if encodedLen != decodedLen {
			return nil, fmt.Errorf("%w: raw T1 frame encoded_len %d != decoded_len %d", ErrFormat, encodedLen, decodedLen)
		}
		return append([]byte(nil), payload...), nil
	case T1FrameCodecDeflate:
		if encodedLen >= decodedLen {
			return nil, fmt.Errorf("%w: DEFLATE T1 frame encoded_len %d is not smaller than decoded_len %d", ErrFormat, encodedLen, decodedLen)
		}
		return decodeDeflateT1Payload(payload, decodedLen)
	case T1FrameCodecZstd:
		if encodedLen >= decodedLen {
			return nil, fmt.Errorf("%w: zstd T1 frame encoded_len %d is not smaller than decoded_len %d", ErrFormat, encodedLen, decodedLen)
		}
		return decodeZstdT1Payload(payload, decodedLen)
	default:
		return nil, fmt.Errorf("%w: unknown T1 frame codec %d", ErrUnsupported, codec)
	}
}
