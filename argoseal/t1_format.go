package argoseal

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"io"
)

// T1 / T1X on-disk identifiers. A1 keeps its original constants in format.go.
const (
	T1Version       uint16 = 2
	T1Suite         uint16 = 2
	T1XSuite        uint16 = 3
	T1KDF           uint16 = 2
	T1HeaderSize           = 134
	T1TransformNone uint8  = 0
	T1TransformT64  uint8  = 1
	T1FrameVersion  uint8  = 1
)

// T1 frame codec identifiers. T1CodecPolicy separately controls which
// candidates an encoder tries; it is never stored on disk.
const (
	T1FrameCodecRaw     uint8 = 0
	T1FrameCodecDeflate uint8 = 1
	T1FrameCodecZstd    uint8 = 2
)

// T1CodecPolicy selects encoder candidates. Its zero value is auto.
type T1CodecPolicy uint8

const (
	T1CodecAuto T1CodecPolicy = iota
	T1CodecRaw
	T1CodecDeflate
	T1CodecZstd
)

// T1Header is the unauthenticated, parsed 134-byte T1/T1X header.
// WrappedDEK and HeaderTag are intentionally not retained here.
type T1Header struct {
	Version     uint16
	Suite       uint16
	KDF         uint16
	Flags       uint16
	PayloadKind uint8
	TransformID uint8
	ChunkSize   uint32
	Params      Params
	Salt        [16]byte
	NoncePrefix [16]byte
}

// T1SealOptions controls new T1 or T1X encryption.
type T1SealOptions struct {
	Params Params
	Limits *Limits
	Codec  T1CodecPolicy
}

// T1OpenOptions controls T1 or T1X decryption. Zero MaxOutputBytes means
// 64 GiB.
type T1OpenOptions struct {
	Limits         *Limits
	MaxOutputBytes uint64
}

// T1UnpackOptions controls T1 or T1X tar extraction.
type T1UnpackOptions struct {
	Limits         *Limits
	MaxOutputBytes uint64
	ExtractLimits  ExtractLimits
}

const defaultMaxT1OutputBytes uint64 = 64 << 30

var (
	t1Magic = []byte("ARGSEAL2")

	// T1 KDF and AEAD domain labels. The trailing NUL is part of every label.
	t1LabelPre    = []byte("ARGSEAL2/prehash/v1\x00")
	t1LabelKF     = []byte("ARGSEAL2/keyfile/v1\x00")
	t1LabelROM    = []byte("ARGSEAL2/public-rom/v1\x00")
	t1LabelRSel   = []byte("ARGSEAL2/rom-select/v1\x00")
	t1LabelRMix   = []byte("ARGSEAL2/rom-mix/v1\x00")
	t1LabelKEK    = []byte("ARGSEAL2/kek/v1\x00")
	t1LabelWrap   = []byte("ARGSEAL2/wrap/v1\x00")
	t1LabelHeader = []byte("ARGSEAL2/header/v1\x00")
	t1LabelChunk  = []byte("ARGSEAL2/chunk/v1\x00")
	t1LabelFooter = []byte("ARGSEAL2/footer/v1\x00")
	t1LabelEOF    = []byte("ARGSEAL2/eof/v1\x00")
)

func t1SuiteAllowed(suite uint16) bool {
	return suite == T1Suite || suite == T1XSuite
}

func t1TransformForSuite(suite uint16) (uint8, error) {
	switch suite {
	case T1Suite:
		return T1TransformNone, nil
	case T1XSuite:
		return T1TransformT64, nil
	default:
		return 0, fmt.Errorf("%w: T1 suite %d", ErrUnsupported, suite)
	}
}

// validateT1Header checks every fixed field of a parsed or assembled header.
func validateT1Header(h T1Header) error {
	if h.Version != T1Version {
		return fmt.Errorf("%w: T1 header version %d", ErrUnsupported, h.Version)
	}
	if !t1SuiteAllowed(h.Suite) {
		return fmt.Errorf("%w: T1 suite %d", ErrUnsupported, h.Suite)
	}
	if h.KDF != T1KDF {
		return fmt.Errorf("%w: T1 kdf %d", ErrUnsupported, h.KDF)
	}
	if h.Flags != 0 {
		return fmt.Errorf("%w: header flags must be zero", ErrFormat)
	}
	if h.PayloadKind != KindOpaque && h.PayloadKind != KindTar {
		return fmt.Errorf("%w: unsupported payload_kind %d", ErrUnsupported, h.PayloadKind)
	}
	wantTransform, _ := t1TransformForSuite(h.Suite)
	if h.TransformID != wantTransform {
		return fmt.Errorf("%w: transform_id %d is invalid for T1 suite %d", ErrFormat, h.TransformID, h.Suite)
	}
	if h.ChunkSize != ChunkSize {
		return fmt.Errorf("%w: chunk_size %d is not %d", ErrFormat, h.ChunkSize, ChunkSize)
	}
	return validateParams(h.Params)
}

// marshalT1Header encodes h with zero wrapped_dek and header_tag. The output is
// suitable for KDF contexts and for building the authenticated prefix.
func marshalT1Header(h T1Header) ([T1HeaderSize]byte, error) {
	var out [T1HeaderSize]byte
	if err := validateT1Header(h); err != nil {
		return out, err
	}
	copy(out[0:8], t1Magic)
	binary.BigEndian.PutUint16(out[8:10], h.Version)
	binary.BigEndian.PutUint16(out[10:12], h.Suite)
	binary.BigEndian.PutUint16(out[12:14], h.KDF)
	binary.BigEndian.PutUint16(out[14:16], h.Flags)
	out[16] = h.PayloadKind
	out[17] = h.TransformID
	binary.BigEndian.PutUint32(out[18:22], T1HeaderSize)
	binary.BigEndian.PutUint32(out[22:26], h.ChunkSize)
	binary.BigEndian.PutUint32(out[26:30], h.Params.MemoryKiB)
	binary.BigEndian.PutUint32(out[30:34], h.Params.Time)
	out[34] = h.Params.Threads
	out[35] = 0
	binary.BigEndian.PutUint16(out[36:38], h.Params.ROMRounds)
	copy(out[38:54], h.Salt[:])
	copy(out[54:70], h.NoncePrefix[:])
	return out, nil
}

// parseT1HeaderBytes strictly parses a 134-byte T1 magic header. Local resource
// limits are checked separately and before any KDF allocation.
func parseT1HeaderBytes(b []byte) (T1Header, error) {
	var h T1Header
	if len(b) < T1HeaderSize {
		return h, fmt.Errorf("%w: header needs %d bytes, got %d", ErrTruncated, T1HeaderSize, len(b))
	}
	if len(b) != T1HeaderSize {
		return h, fmt.Errorf("%w: header must be exactly %d bytes", ErrFormat, T1HeaderSize)
	}
	if !bytes.Equal(b[0:8], t1Magic) {
		return h, fmt.Errorf("%w: bad T1 magic", ErrUnsupported)
	}
	h.Version = binary.BigEndian.Uint16(b[8:10])
	if h.Version != T1Version {
		return h, fmt.Errorf("%w: unsupported T1 header version %d", ErrUnsupported, h.Version)
	}
	h.Suite = binary.BigEndian.Uint16(b[10:12])
	if !t1SuiteAllowed(h.Suite) {
		return h, fmt.Errorf("%w: unsupported T1 suite %d", ErrUnsupported, h.Suite)
	}
	h.KDF = binary.BigEndian.Uint16(b[12:14])
	if h.KDF != T1KDF {
		return h, fmt.Errorf("%w: unsupported T1 kdf %d", ErrUnsupported, h.KDF)
	}
	h.Flags = binary.BigEndian.Uint16(b[14:16])
	if h.Flags != 0 {
		return h, fmt.Errorf("%w: header flags must be zero", ErrFormat)
	}
	h.PayloadKind = b[16]
	if h.PayloadKind != KindOpaque && h.PayloadKind != KindTar {
		return h, fmt.Errorf("%w: unsupported payload_kind %d", ErrUnsupported, h.PayloadKind)
	}
	h.TransformID = b[17]
	wantTransform, _ := t1TransformForSuite(h.Suite)
	if h.TransformID != wantTransform {
		return h, fmt.Errorf("%w: transform_id %d is invalid for T1 suite %d", ErrFormat, h.TransformID, h.Suite)
	}
	if got := binary.BigEndian.Uint32(b[18:22]); got != T1HeaderSize {
		return h, fmt.Errorf("%w: header_len %d is not %d", ErrFormat, got, T1HeaderSize)
	}
	h.ChunkSize = binary.BigEndian.Uint32(b[22:26])
	if h.ChunkSize != ChunkSize {
		return h, fmt.Errorf("%w: chunk_size %d is not %d", ErrFormat, h.ChunkSize, ChunkSize)
	}
	h.Params.MemoryKiB = binary.BigEndian.Uint32(b[26:30])
	h.Params.Time = binary.BigEndian.Uint32(b[30:34])
	h.Params.Threads = b[34]
	if b[35] != 0 {
		return h, fmt.Errorf("%w: reserved1 must be zero", ErrFormat)
	}
	h.Params.ROMRounds = binary.BigEndian.Uint16(b[36:38])
	if err := validateParams(h.Params); err != nil {
		return h, err
	}
	copy(h.Salt[:], b[38:54])
	copy(h.NoncePrefix[:], b[54:70])
	return h, nil
}

// readT1Header reads exactly 134 bytes. Unlike A1's readHeader, an A1 magic is
// reported as unsupported rather than as a generic bad-magic format error.
func readT1Header(r io.Reader) (T1Header, [T1HeaderSize]byte, error) {
	var raw [T1HeaderSize]byte
	n, err := io.ReadFull(r, raw[:])
	if err != nil {
		if err == io.EOF || err == io.ErrUnexpectedEOF {
			return T1Header{}, raw, fmt.Errorf("%w: incomplete T1 header (%d of %d bytes)", ErrTruncated, n, T1HeaderSize)
		}
		return T1Header{}, raw, err
	}
	if !bytes.Equal(raw[0:8], t1Magic) {
		return T1Header{}, raw, fmt.Errorf("%w: not an ARGSEAL2 header", ErrUnsupported)
	}
	h, err := parseT1HeaderBytes(raw[:])
	return h, raw, err
}

func t1KCTX(h T1Header) ([54]byte, error) {
	var out [54]byte
	b, err := marshalT1Header(h)
	if err != nil {
		return out, err
	}
	copy(out[:], b[0:54])
	return out, nil
}

func t1HeaderHash(raw [T1HeaderSize]byte) [32]byte {
	return sha256.Sum256(raw[:])
}
