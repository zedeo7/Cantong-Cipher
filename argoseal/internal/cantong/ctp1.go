package cantong

import (
	"bytes"
	"fmt"

	"argoseal"
)

// CTP1 is the fixed, self-describing inner payload header of a .ctar archive.
// It sits inside the authenticated A2-S opaque payload, immediately before the
// encoded tar stream. The length is deliberately fixed at 10 bytes:
//
//	offset  size  field
//	0       4     magic   "CTP1"
//	4       1     version 1
//	5       1     codec   0 = raw tar stream, 1 = xz container with LZMA2
//	6       1     flags   0 (must be zero)
//	7       3     reserved 0 (must be zero)
//
// cantong pack currently writes only codec 1. cantong unpack decodes both
// defined codecs explicitly from the header and never sniffs or falls back to
// another codec: an unknown codec, version, magic, flag or reserved byte is an
// error, not a hint to try something else.
const (
	ctp1HeaderSize  = 10
	ctp1Version     = 1
	ctp1CodecRawTar = 0
	ctp1CodecXZ     = 1
)

var ctp1Magic = [4]byte{'C', 'T', 'P', '1'}

// encodeCTP1Header returns the canonical 10-byte header for codec. codec must
// be one of the two defined values; all other fields are fixed.
func encodeCTP1Header(codec byte) ([ctp1HeaderSize]byte, error) {
	var h [ctp1HeaderSize]byte
	if codec != ctp1CodecRawTar && codec != ctp1CodecXZ {
		return h, fmt.Errorf("%w: 未知 CTP1 codec %d", argoseal.ErrUnsupported, codec)
	}
	copy(h[0:4], ctp1Magic[:])
	h[4] = ctp1Version
	h[5] = codec
	// h[6] (flags) and h[7:10] (reserved) stay zero.
	return h, nil
}

// parseCTP1Header validates a complete 10-byte header and returns its explicit
// codec. No lenient parsing, sniffing or fallback is performed.
func parseCTP1Header(h []byte) (codec byte, err error) {
	if len(h) != ctp1HeaderSize {
		return 0, fmt.Errorf("%w: CTP1 头必须恰好 %d 字节，实际 %d 字节", argoseal.ErrFormat, ctp1HeaderSize, len(h))
	}
	if !bytes.Equal(h[0:4], ctp1Magic[:]) {
		return 0, fmt.Errorf("%w: 内层载荷不以 CTP1 魔数开始（不做 xz 嗅探或回退）", argoseal.ErrFormat)
	}
	if h[4] != ctp1Version {
		return 0, fmt.Errorf("%w: 不支持的 CTP1 version %d", argoseal.ErrUnsupported, h[4])
	}
	codec = h[5]
	if codec != ctp1CodecRawTar && codec != ctp1CodecXZ {
		return 0, fmt.Errorf("%w: 不支持的 CTP1 codec %d", argoseal.ErrUnsupported, codec)
	}
	if h[6] != 0 {
		return 0, fmt.Errorf("%w: CTP1 flags 非零 (0x%02x)", argoseal.ErrFormat, h[6])
	}
	if h[7] != 0 || h[8] != 0 || h[9] != 0 {
		return 0, fmt.Errorf("%w: CTP1 reserved 字段非零", argoseal.ErrFormat)
	}
	return codec, nil
}
