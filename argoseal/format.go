package argoseal

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

// Version is the implementation version (not the on-disk format version).
const Version = "3.0.0"

// Fixed v1 sizes.
const (
	HeaderSize = 134
	ChunkSize  = 1 << 20
)

// On-disk format constants. These are frozen by docs/SPEC.md.
const (
	formatVersion   = 1
	formatSuite     = 1
	formatKDF       = 1
	formatFlags     = 0
	formatHeaderLen = 134
	formatChunkSize = 1 << 20

	KindOpaque uint8 = 1
	KindTar    uint8 = 2

	recordHeaderSize = 8
	recordTypeData   = 0x01
	recordTypeFooter = 0x02
	tagSize          = 16
	keySize          = 32
	noncePrefixSize  = 16
	nonceSize        = 24

	counterData        uint64 = 0
	counterWrap        uint64 = 1 << 62
	counterFooter      uint64 = 1 << 63
	counterHeaderTag   uint64 = 3 << 62
	maxDataRecordCount uint64 = 1 << 62
)

// Domain labels. The trailing NUL is part of every label.
var (
	labelPre    = []byte("ARGSEAL1/prehash/v1\x00")
	labelKF     = []byte("ARGSEAL1/keyfile/v1\x00")
	labelROM    = []byte("ARGSEAL1/public-rom/v1\x00")
	labelRSel   = []byte("ARGSEAL1/rom-select/v1\x00")
	labelRMix   = []byte("ARGSEAL1/rom-mix/v1\x00")
	labelKEK    = []byte("ARGSEAL1/kek/v1\x00")
	labelWrap   = []byte("ARGSEAL1/wrap/v1\x00")
	labelHeader = []byte("ARGSEAL1/header/v1\x00")
	labelChunk  = []byte("ARGSEAL1/chunk/v1\x00")
	labelFooter = []byte("ARGSEAL1/footer/v1\x00")
	labelEOF    = []byte("ARGSEAL1/eof/v1\x00")
)

// Sentinel errors. All errors returned for these conditions wrap one of them,
// so callers should use errors.Is.
var (
	ErrAuthentication    = errors.New("argoseal: authentication failed")
	ErrFormat            = errors.New("argoseal: invalid format")
	ErrUnsupported       = errors.New("argoseal: unsupported format or algorithm")
	ErrTruncated         = errors.New("argoseal: truncated archive")
	ErrTrailingData      = errors.New("argoseal: trailing data after footer")
	ErrResourceLimit     = errors.New("argoseal: resource limit exceeded")
	ErrInvalidArgument   = errors.New("argoseal: invalid argument")
	ErrUnsafeArchive     = errors.New("argoseal: unsafe archive entry")
	ErrArchiveCollision  = errors.New("argoseal: archive entry collision")
	ErrDestinationExists = errors.New("argoseal: destination exists")
)

// Params are the cost parameters stored in the Header.
type Params struct {
	MemoryKiB uint32
	Time      uint32
	Threads   uint8
	ROMRounds uint16
}

// Header is the parsed fixed 134-byte archive header. WrappedDEK and HeaderTag
// are exported as a convenience for inspection tools; they are ciphertext and
// carry no authentication guarantee until the archive has been opened.
type Header struct {
	Version     uint16
	Suite       uint16
	KDF         uint16
	Flags       uint16
	PayloadKind uint8
	ChunkSize   uint32
	Params      Params
	Salt        [16]byte
	NoncePrefix [16]byte
	WrappedDEK  [48]byte
	HeaderTag   [16]byte
}

// Limits tightens the local resource limits. A zero field means the
// corresponding default. Values larger than the defaults never loosen them.
type Limits struct {
	MaxMemoryKiB uint64
	MaxTime      uint32
	MaxThreads   uint32
	MaxROMRounds uint16
}

// SealOptions controls new encryption.
type SealOptions struct {
	Params Params  // all zero means balanced
	Limits *Limits // nil means defaults
}

// OpenOptions controls decryption.
type OpenOptions struct {
	Limits *Limits
}

// ExtractLimits bounds tar extraction. A zero field means the default limit.
// Each limit is an inclusive maximum: equality is allowed and only a value
// greater than the limit returns ErrResourceLimit.
type ExtractLimits struct {
	MaxEntries    uint64
	MaxFileBytes  uint64
	MaxTotalBytes uint64
}

// UnpackOptions controls unpacking.
type UnpackOptions struct {
	Limits        *Limits
	ExtractLimits ExtractLimits
}

// Format hard ranges.
const (
	hardMaxMemoryKiB uint32 = 4 << 20
	hardMaxTime      uint32 = 64
	hardMaxThreads   uint32 = 16
	hardMaxROMRounds uint16 = 256
	hardMinROMRounds uint16 = 8
)

// Default profile and limits.
const (
	defaultMemoryKiB uint64 = 2 << 20
	defaultTime      uint32 = 24
	defaultThreads   uint32 = 8
	defaultROMRounds uint16 = 256

	balancedMemoryKiB = 256 << 10
	balancedTime      = 3
	balancedThreads   = 2
	balancedROMRounds = 64

	fastMemoryKiB = 64 << 10
	fastTime      = 2
	fastThreads   = 1
	fastROMRounds = 32

	paranoidMemoryKiB = 1024 << 10
	paranoidTime      = 4
	paranoidThreads   = 4
	paranoidROMRounds = 128

	// Extract defaults (SPEC 6.3). The fields are inclusive maximum values;
	// only values strictly greater than a limit are rejected.
	defaultMaxEntries    uint64 = 100000
	defaultMaxFileBytes  uint64 = (8 << 30) - 1
	defaultMaxTotalBytes uint64 = 64 << 30
)

// ProfileParams returns the named v1 parameter preset.
func ProfileParams(name string) (Params, error) {
	switch name {
	case "fast":
		return Params{MemoryKiB: fastMemoryKiB, Time: fastTime, Threads: fastThreads, ROMRounds: fastROMRounds}, nil
	case "balanced":
		return Params{MemoryKiB: balancedMemoryKiB, Time: balancedTime, Threads: balancedThreads, ROMRounds: balancedROMRounds}, nil
	case "paranoid":
		return Params{MemoryKiB: paranoidMemoryKiB, Time: paranoidTime, Threads: paranoidThreads, ROMRounds: paranoidROMRounds}, nil
	default:
		return Params{}, fmt.Errorf("%w: unknown profile %q (want fast, balanced or paranoid)", ErrInvalidArgument, name)
	}
}

// DefaultParams returns the balanced profile.
func DefaultParams() Params {
	return Params{MemoryKiB: balancedMemoryKiB, Time: balancedTime, Threads: balancedThreads, ROMRounds: balancedROMRounds}
}

// DefaultLimits returns the default local limits.
func DefaultLimits() Limits {
	return Limits{MaxMemoryKiB: defaultMemoryKiB, MaxTime: defaultTime, MaxThreads: defaultThreads, MaxROMRounds: defaultROMRounds}
}

// DefaultExtractLimits returns the default tar extraction limits.
func DefaultExtractLimits() ExtractLimits {
	return ExtractLimits{MaxEntries: defaultMaxEntries, MaxFileBytes: defaultMaxFileBytes, MaxTotalBytes: defaultMaxTotalBytes}
}

func (l ExtractLimits) normalized() (ExtractLimits, error) {
	d := DefaultExtractLimits()
	if l.MaxEntries == 0 {
		l.MaxEntries = d.MaxEntries
	}
	if l.MaxFileBytes == 0 {
		l.MaxFileBytes = d.MaxFileBytes
	}
	if l.MaxTotalBytes == 0 {
		l.MaxTotalBytes = d.MaxTotalBytes
	}
	if l.MaxEntries == 0 || l.MaxFileBytes == 0 || l.MaxTotalBytes == 0 {
		return l, fmt.Errorf("%w: extract limit must be positive", ErrInvalidArgument)
	}
	return l, nil
}

// paramsProblem reports the first hard-range violation of a parameter set.
func paramsProblem(p Params) string {
	if p.Threads < 1 || uint32(p.Threads) > hardMaxThreads {
		return "threads out of range (1..16)"
	}
	if p.Time < 1 || p.Time > hardMaxTime {
		return "time out of range (1..64)"
	}
	lower := uint64(64)
	if v := 8 * uint64(p.Threads); v > lower {
		lower = v
	}
	if uint64(p.MemoryKiB) < lower || p.MemoryKiB > hardMaxMemoryKiB {
		return fmt.Sprintf("memory out of range (%d..%d KiB)", lower, hardMaxMemoryKiB)
	}
	if p.ROMRounds < hardMinROMRounds || p.ROMRounds > hardMaxROMRounds {
		return "rom_rounds out of range (8..256)"
	}
	return ""
}

// validateParams checks the hard format ranges and returns ErrFormat.
func validateParams(p Params) error {
	if msg := paramsProblem(p); msg != "" {
		return fmt.Errorf("%w: %s", ErrFormat, msg)
	}
	return nil
}

func (l Limits) normalized() Limits {
	d := DefaultLimits()
	if l.MaxMemoryKiB == 0 || l.MaxMemoryKiB > d.MaxMemoryKiB {
		l.MaxMemoryKiB = d.MaxMemoryKiB
	}
	if l.MaxTime == 0 || l.MaxTime > d.MaxTime {
		l.MaxTime = d.MaxTime
	}
	if l.MaxThreads == 0 || l.MaxThreads > d.MaxThreads {
		l.MaxThreads = d.MaxThreads
	}
	if l.MaxROMRounds == 0 || l.MaxROMRounds > d.MaxROMRounds {
		l.MaxROMRounds = d.MaxROMRounds
	}
	return l
}

// checkLimits checks the effective local limits. It must be called after the
// strict format checks and before any KDF allocation.
func checkLimits(p Params, lim *Limits) error {
	var l Limits
	if lim != nil {
		l = *lim
	}
	l = l.normalized()
	switch {
	case uint64(p.MemoryKiB) > l.MaxMemoryKiB:
		return fmt.Errorf("%w: memory_kib %d exceeds local limit %d", ErrResourceLimit, p.MemoryKiB, l.MaxMemoryKiB)
	case p.Time > l.MaxTime:
		return fmt.Errorf("%w: time %d exceeds local limit %d", ErrResourceLimit, p.Time, l.MaxTime)
	case uint32(p.Threads) > l.MaxThreads:
		return fmt.Errorf("%w: threads %d exceeds local limit %d", ErrResourceLimit, p.Threads, l.MaxThreads)
	case p.ROMRounds > l.MaxROMRounds:
		return fmt.Errorf("%w: rom_rounds %d exceeds local limit %d", ErrResourceLimit, p.ROMRounds, l.MaxROMRounds)
	}
	return nil
}

// newHeader fills the fixed fields for a fresh header.
func newHeader(p Params, kind uint8) Header {
	return Header{
		Version:     formatVersion,
		Suite:       formatSuite,
		KDF:         formatKDF,
		Flags:       formatFlags,
		PayloadKind: kind,
		ChunkSize:   formatChunkSize,
		Params:      p,
	}
}

// marshalHeader encodes h into exactly HeaderSize bytes. It performs strict
// validation so a malformed Header can never be serialized.
func marshalHeader(h Header) ([HeaderSize]byte, error) {
	var out [HeaderSize]byte
	if h.Version != formatVersion {
		return out, fmt.Errorf("%w: header version %d", ErrUnsupported, h.Version)
	}
	if h.Suite != formatSuite {
		return out, fmt.Errorf("%w: suite %d", ErrUnsupported, h.Suite)
	}
	if h.KDF != formatKDF {
		return out, fmt.Errorf("%w: kdf %d", ErrUnsupported, h.KDF)
	}
	if h.Flags != formatFlags {
		return out, fmt.Errorf("%w: flags must be zero", ErrFormat)
	}
	if h.PayloadKind != KindOpaque && h.PayloadKind != KindTar {
		return out, fmt.Errorf("%w: payload_kind %d", ErrUnsupported, h.PayloadKind)
	}
	if h.ChunkSize != formatChunkSize {
		return out, fmt.Errorf("%w: chunk_size must be %d", ErrFormat, formatChunkSize)
	}
	if err := validateParams(h.Params); err != nil {
		return out, err
	}
	copy(out[0:8], []byte("ARGSEAL1"))
	binary.BigEndian.PutUint16(out[8:10], h.Version)
	binary.BigEndian.PutUint16(out[10:12], h.Suite)
	binary.BigEndian.PutUint16(out[12:14], h.KDF)
	binary.BigEndian.PutUint16(out[14:16], h.Flags)
	out[16] = h.PayloadKind
	out[17] = 0
	binary.BigEndian.PutUint32(out[18:22], formatHeaderLen)
	binary.BigEndian.PutUint32(out[22:26], h.ChunkSize)
	binary.BigEndian.PutUint32(out[26:30], h.Params.MemoryKiB)
	binary.BigEndian.PutUint32(out[30:34], h.Params.Time)
	out[34] = h.Params.Threads
	out[35] = 0
	binary.BigEndian.PutUint16(out[36:38], h.Params.ROMRounds)
	copy(out[38:54], h.Salt[:])
	copy(out[54:70], h.NoncePrefix[:])
	copy(out[70:118], h.WrappedDEK[:])
	copy(out[118:134], h.HeaderTag[:])
	return out, nil
}

// parseHeaderBytes strictly parses one fixed-size header. Resource limits are
// deliberately checked by the caller after this function returns.
func parseHeaderBytes(b []byte) (Header, error) {
	var h Header
	if len(b) < HeaderSize {
		return h, fmt.Errorf("%w: header needs %d bytes, got %d", ErrTruncated, HeaderSize, len(b))
	}
	if len(b) != HeaderSize {
		return h, fmt.Errorf("%w: header must be exactly %d bytes", ErrFormat, HeaderSize)
	}
	if !bytes.Equal(b[0:8], []byte("ARGSEAL1")) {
		return h, fmt.Errorf("%w: bad magic", ErrFormat)
	}
	h.Version = binary.BigEndian.Uint16(b[8:10])
	if h.Version != formatVersion {
		return h, fmt.Errorf("%w: unsupported header version %d", ErrUnsupported, h.Version)
	}
	h.Suite = binary.BigEndian.Uint16(b[10:12])
	if h.Suite != formatSuite {
		return h, fmt.Errorf("%w: unsupported suite %d", ErrUnsupported, h.Suite)
	}
	h.KDF = binary.BigEndian.Uint16(b[12:14])
	if h.KDF != formatKDF {
		return h, fmt.Errorf("%w: unsupported kdf %d", ErrUnsupported, h.KDF)
	}
	h.Flags = binary.BigEndian.Uint16(b[14:16])
	if h.Flags != formatFlags {
		return h, fmt.Errorf("%w: header flags must be zero", ErrFormat)
	}
	h.PayloadKind = b[16]
	if h.PayloadKind != KindOpaque && h.PayloadKind != KindTar {
		return h, fmt.Errorf("%w: unsupported payload_kind %d", ErrUnsupported, h.PayloadKind)
	}
	if b[17] != 0 {
		return h, fmt.Errorf("%w: reserved0 must be zero", ErrFormat)
	}
	if got := binary.BigEndian.Uint32(b[18:22]); got != formatHeaderLen {
		return h, fmt.Errorf("%w: header_len %d is not %d", ErrFormat, got, formatHeaderLen)
	}
	h.ChunkSize = binary.BigEndian.Uint32(b[22:26])
	if h.ChunkSize != formatChunkSize {
		return h, fmt.Errorf("%w: chunk_size %d is not %d", ErrFormat, h.ChunkSize, formatChunkSize)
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
	copy(h.WrappedDEK[:], b[70:118])
	copy(h.HeaderTag[:], b[118:134])
	return h, nil
}

// kctx returns the 54-byte KDF context header[0:54].
func kctx(h Header) ([54]byte, error) {
	var out [54]byte
	b, err := marshalHeader(h)
	if err != nil {
		return out, err
	}
	copy(out[:], b[0:54])
	return out, nil
}

func headerHash(h Header) ([32]byte, error) {
	var out [32]byte
	b, err := marshalHeader(h)
	if err != nil {
		return out, err
	}
	return sha256.Sum256(b[:]), nil
}

func readHeader(r io.Reader) (Header, [HeaderSize]byte, error) {
	var raw [HeaderSize]byte
	n, err := io.ReadFull(r, raw[:])
	if err != nil {
		if err == io.EOF || err == io.ErrUnexpectedEOF {
			return Header{}, raw, fmt.Errorf("%w: incomplete header (%d of %d bytes)", ErrTruncated, n, HeaderSize)
		}
		return Header{}, raw, err
	}
	h, err := parseHeaderBytes(raw[:])
	return h, raw, err
}

// putBE64 writes a big-endian uint64. It exists to keep all counter encodings
// in one obvious place.
func putBE64(dst []byte, v uint64) {
	binary.BigEndian.PutUint64(dst, v)
}

func nonceFor(prefix [16]byte, counter uint64) [nonceSize]byte {
	var n [nonceSize]byte
	copy(n[:16], prefix[:])
	putBE64(n[16:], counter)
	return n
}

func recordHeader(typ byte, bodyLen uint32) [recordHeaderSize]byte {
	var r [recordHeaderSize]byte
	r[0] = typ
	r[1] = 0
	r[2] = 0
	r[3] = 0
	binary.BigEndian.PutUint32(r[4:8], bodyLen)
	return r
}
