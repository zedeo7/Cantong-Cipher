package argoseal

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"io"
)

// A2 fixed identifiers and sizes from docs/SPEC-A2.md.
const (
	A2Magic             = "ARGSEAL3"
	A2Version           = 3
	A2SuiteStable       = 4
	A2SuiteTensor       = 5
	A2TransformNone     = 0
	A2TransformT64V2    = 2
	A2ChunkSize         = 1 << 20
	A2HeaderPrefixSize  = 48
	A2SlotPublicSize    = 1160
	A2SlotSize          = 1208
	A2MaxSlots          = 256
	A2HeaderTagSize     = 16
	a2SlotHintOffset    = 0
	a2SlotNonceOffset   = 16
	a2SlotKEMOffset     = 40
	a2SlotWrappedOffset = 1160
)

// A2HeaderSize returns the full on-disk Header size for slotCount recipients.
func A2HeaderSize(slotCount int) int {
	return A2HeaderPrefixSize + A2SlotSize*slotCount + A2HeaderTagSize
}

// A2Header is the unauthenticated parsed A2/A2-X header.
type A2Header struct {
	Version     uint16
	Suite       uint16
	Flags       uint16
	PayloadKind uint8
	TransformID uint8
	ChunkSize   uint32
	NoncePrefix [16]byte
	SlotCount   uint16
	HeaderLen   uint32
}

// A2SealOptions controls A2/A2-X archive creation. Codec is reused from T1.
type A2SealOptions struct {
	Codec T1CodecPolicy
}

// A2OpenOptions controls A2/A2-X decryption.
type A2OpenOptions struct {
	MaxOutputBytes uint64
}

// A2UnpackOptions controls A2/A2-X tar extraction.
type A2UnpackOptions struct {
	MaxOutputBytes uint64
	ExtractLimits  ExtractLimits
}

var (
	a2Magic = []byte(A2Magic)

	a2LabelHBind         = []byte("ARGSEAL3/header-bind/v1\x00")
	a2LabelSlotKey       = []byte("ARGSEAL3/slot-key/v1\x00")
	a2LabelSlotAAD       = []byte("ARGSEAL3/slot-aad/v1\x00")
	a2LabelHTag          = []byte("ARGSEAL3/header-tag/v1\x00")
	a2LabelAEADKey       = []byte("ARGSEAL3/aead-key/v1\x00")
	a2LabelChunk         = []byte("ARGSEAL3/chunk/v1\x00")
	a2LabelFooter        = []byte("ARGSEAL3/footer/v1\x00")
	a2LabelEOF           = []byte("ARGSEAL3/eof/v1\x00")
	a2LabelT64In         = []byte("ARGSEAL3/tensor64-v2/key-in/v1\x00")
	a2LabelT64Out        = []byte("ARGSEAL3/tensor64-v2/key-out/v1\x00")
	a2LabelRecipientHint = []byte("ARGSEAL3/recipient-hint/v1\x00")
)

func a2TransformForSuite(suite uint16) (uint8, error) {
	switch suite {
	case A2SuiteStable:
		return A2TransformNone, nil
	case A2SuiteTensor:
		return A2TransformT64V2, nil
	default:
		return 0, fmt.Errorf("%w: A2 suite %d", ErrUnsupported, suite)
	}
}

func a2SuiteAllowed(suite uint16) bool {
	return suite == A2SuiteStable || suite == A2SuiteTensor
}

func a2HeaderLenForSlots(slotCount int) int {
	return A2HeaderPrefixSize + A2SlotSize*slotCount + A2HeaderTagSize
}

func validateA2HeaderPrefix(prefix []byte) (A2Header, error) {
	var h A2Header
	if len(prefix) != A2HeaderPrefixSize {
		return h, fmt.Errorf("%w: A2 prefix must be %d bytes", ErrFormat, A2HeaderPrefixSize)
	}
	if !bytes.Equal(prefix[0:8], a2Magic) {
		return h, fmt.Errorf("%w: not an ARGSEAL3 header", ErrUnsupported)
	}
	h.Version = binary.BigEndian.Uint16(prefix[8:10])
	if h.Version != A2Version {
		return h, fmt.Errorf("%w: unsupported A2 version %d", ErrUnsupported, h.Version)
	}
	h.Suite = binary.BigEndian.Uint16(prefix[10:12])
	wantTransform, err := a2TransformForSuite(h.Suite)
	if err != nil {
		return h, err
	}
	h.Flags = binary.BigEndian.Uint16(prefix[12:14])
	if h.Flags != 0 {
		return h, fmt.Errorf("%w: A2 flags must be zero", ErrFormat)
	}
	h.PayloadKind = prefix[14]
	if h.PayloadKind != KindOpaque && h.PayloadKind != KindTar {
		return h, fmt.Errorf("%w: unsupported A2 payload_kind %d", ErrUnsupported, h.PayloadKind)
	}
	h.TransformID = prefix[15]
	if h.TransformID != wantTransform {
		return h, fmt.Errorf("%w: A2 transform_id %d is invalid for suite %d", ErrFormat, h.TransformID, h.Suite)
	}
	h.HeaderLen = binary.BigEndian.Uint32(prefix[16:20])
	h.ChunkSize = binary.BigEndian.Uint32(prefix[20:24])
	if h.ChunkSize != A2ChunkSize {
		return h, fmt.Errorf("%w: A2 chunk_size %d is not %d", ErrFormat, h.ChunkSize, A2ChunkSize)
	}
	copy(h.NoncePrefix[:], prefix[24:40])
	h.SlotCount = binary.BigEndian.Uint16(prefix[40:42])
	if h.SlotCount < 1 || h.SlotCount > A2MaxSlots {
		return h, fmt.Errorf("%w: A2 slot_count %d out of range", ErrFormat, h.SlotCount)
	}
	if binary.BigEndian.Uint16(prefix[42:44]) != 0 || binary.BigEndian.Uint32(prefix[44:48]) != 0 {
		return h, fmt.Errorf("%w: A2 reserved fields must be zero", ErrFormat)
	}
	wantLen := a2HeaderLenForSlots(int(h.SlotCount))
	if int(h.HeaderLen) != wantLen {
		return h, fmt.Errorf("%w: A2 header_len %d does not match slot_count %d", ErrFormat, h.HeaderLen, h.SlotCount)
	}
	return h, nil
}

func marshalA2Prefix(h A2Header) ([A2HeaderPrefixSize]byte, error) {
	var out [A2HeaderPrefixSize]byte
	if h.Version != A2Version {
		return out, fmt.Errorf("%w: A2 header version %d", ErrUnsupported, h.Version)
	}
	wantTransform, err := a2TransformForSuite(h.Suite)
	if err != nil {
		return out, err
	}
	if h.Flags != 0 {
		return out, fmt.Errorf("%w: A2 flags must be zero", ErrFormat)
	}
	if h.PayloadKind != KindOpaque && h.PayloadKind != KindTar {
		return out, fmt.Errorf("%w: unsupported A2 payload_kind %d", ErrUnsupported, h.PayloadKind)
	}
	if h.TransformID != wantTransform {
		return out, fmt.Errorf("%w: A2 transform_id %d is invalid for suite %d", ErrFormat, h.TransformID, h.Suite)
	}
	if h.ChunkSize != A2ChunkSize {
		return out, fmt.Errorf("%w: A2 chunk_size must be %d", ErrFormat, A2ChunkSize)
	}
	if h.SlotCount < 1 || h.SlotCount > A2MaxSlots {
		return out, fmt.Errorf("%w: A2 slot_count %d out of range", ErrFormat, h.SlotCount)
	}
	if int(h.HeaderLen) != a2HeaderLenForSlots(int(h.SlotCount)) {
		return out, fmt.Errorf("%w: A2 header_len does not match slot_count", ErrFormat)
	}
	copy(out[0:8], a2Magic)
	binary.BigEndian.PutUint16(out[8:10], h.Version)
	binary.BigEndian.PutUint16(out[10:12], h.Suite)
	binary.BigEndian.PutUint16(out[12:14], h.Flags)
	out[14] = h.PayloadKind
	out[15] = h.TransformID
	binary.BigEndian.PutUint32(out[16:20], h.HeaderLen)
	binary.BigEndian.PutUint32(out[20:24], h.ChunkSize)
	copy(out[24:40], h.NoncePrefix[:])
	binary.BigEndian.PutUint16(out[40:42], h.SlotCount)
	// reserved0 and reserved1 remain zero
	return out, nil
}

// a2HBind computes SHA-256(label || prefix || public parts of every slot).
func a2HBind(raw []byte, slotCount int) [32]byte {
	h := sha256.New()
	_, _ = h.Write(a2LabelHBind)
	_, _ = h.Write(raw[0:A2HeaderPrefixSize])
	for i := 0; i < slotCount; i++ {
		start := A2HeaderPrefixSize + A2SlotSize*i
		_, _ = h.Write(raw[start : start+A2SlotPublicSize])
	}
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

func a2HeaderHash(raw []byte) [32]byte {
	return sha256.Sum256(raw)
}

type a2ParsedHeader struct {
	Header    A2Header
	Raw       []byte
	Prefix    []byte
	PrefixLen int
	HBind     [32]byte
	HFull     [32]byte
}

func parseA2HeaderBytes(raw []byte) (a2ParsedHeader, error) {
	var parsed a2ParsedHeader
	if len(raw) < A2HeaderPrefixSize {
		return parsed, fmt.Errorf("%w: incomplete A2 header (%d bytes)", ErrTruncated, len(raw))
	}
	h, err := validateA2HeaderPrefix(raw[:A2HeaderPrefixSize])
	if err != nil {
		return parsed, err
	}
	if len(raw) != int(h.HeaderLen) {
		return parsed, fmt.Errorf("%w: A2 header length %d does not match header_len %d", ErrFormat, len(raw), h.HeaderLen)
	}
	prefixLen := A2HeaderPrefixSize + A2SlotSize*int(h.SlotCount)
	parsed.Header = h
	parsed.Raw = raw
	parsed.Prefix = raw[:A2HeaderPrefixSize]
	parsed.PrefixLen = prefixLen
	parsed.HBind = a2HBind(raw, int(h.SlotCount))
	parsed.HFull = a2HeaderHash(raw)
	return parsed, nil
}

func readA2Header(r io.Reader) (a2ParsedHeader, error) {
	var parsed a2ParsedHeader
	var prefix [A2HeaderPrefixSize]byte
	n, err := io.ReadFull(r, prefix[:])
	if err != nil {
		if err == io.EOF || err == io.ErrUnexpectedEOF {
			return parsed, fmt.Errorf("%w: incomplete A2 header prefix (%d of %d bytes)", ErrTruncated, n, A2HeaderPrefixSize)
		}
		return parsed, err
	}
	if !bytes.Equal(prefix[0:8], a2Magic) {
		return parsed, fmt.Errorf("%w: not an ARGSEAL3 header", ErrUnsupported)
	}
	h, err := validateA2HeaderPrefix(prefix[:])
	if err != nil {
		return parsed, err
	}
	total := int(h.HeaderLen)
	raw := make([]byte, total)
	copy(raw[:A2HeaderPrefixSize], prefix[:])
	if _, err := io.ReadFull(r, raw[A2HeaderPrefixSize:]); err != nil {
		if err == io.EOF || err == io.ErrUnexpectedEOF {
			return parsed, fmt.Errorf("%w: truncated A2 header", ErrTruncated)
		}
		return parsed, err
	}
	return parseA2HeaderBytes(raw)
}

func a2RecipientHint(publicKey []byte) [16]byte {
	h := sha256.New()
	_, _ = h.Write(a2LabelRecipientHint)
	_, _ = h.Write(publicKey)
	sum := h.Sum(nil)
	var out [16]byte
	copy(out[:], sum[:16])
	return out
}
