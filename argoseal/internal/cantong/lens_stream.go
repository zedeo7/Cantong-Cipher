package cantong

import (
	"archive/tar"
	"errors"
	"fmt"
	"io"

	"argoseal"
)

// This file is the deliberately small read-only surface used by `ctzip lens`.
// It reuses the CTP1 header parser, the xz decoder configuration
// (DictCap=32MiB, SingleStream=true), the decompressed-byte budget, the tar
// type rules and the name tracker of the native extractor. Nothing here writes
// to the filesystem or changes the byte-level archive format.

// LensMaxTarEntries is the same entry-count budget as native extraction.
const LensMaxTarEntries = maxTarEntries

// LensStream is the CTP1 payload decoded to the tar byte stream, bounded by
// maxOutput (headers, payloads and tar padding all count). Read only exposes
// tar bytes; call Finish after tar.Reader has reported its end marker.
type LensStream struct {
	br *budgetReader
}

// OpenLensStream consumes the fixed 10-byte CTP1 header, selects the codec it
// names (no sniffing or fallback) and returns a read-only tar byte stream.
func OpenLensStream(r io.Reader, maxOutput uint64) (*LensStream, error) {
	var hdr [ctp1HeaderSize]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return nil, fmt.Errorf("%w: 内层载荷缺少完整的 %d 字节 CTP1 头", argoseal.ErrFormat, ctp1HeaderSize)
		}
		return nil, classifyStreamError(err)
	}
	codec, err := parseCTP1Header(hdr[:])
	if err != nil {
		return nil, err
	}
	var decoded io.Reader
	switch codec {
	case ctp1CodecRawTar:
		decoded = r
	case ctp1CodecXZ:
		xr, xerr := newXZReader(r)
		if xerr != nil {
			return nil, classifyStreamError(xerr)
		}
		decoded = xr
	default:
		// parseCTP1Header already rejects this; keep the dispatch explicit.
		return nil, fmt.Errorf("%w: 不支持的 CTP1 codec %d", argoseal.ErrUnsupported, codec)
	}
	return &LensStream{br: &budgetReader{r: decoded, remaining: maxOutput, limit: maxOutput}}, nil
}

// Read returns decoded tar bytes.
func (s *LensStream) Read(p []byte) (int, error) { return s.br.Read(p) }

// Finish drains the decoder to EOF after tar.Reader saw the tar end marker.
// It returns nil only if the decoder ended exactly there: for codec 1 this
// verifies the xz footer/CRC64 and, via SingleStream, rejects trailing
// authenticated plaintext; for codec 0 it rejects any trailing byte (including
// zero padding beyond the tar end marker), matching native extraction.
func (s *LensStream) Finish() error {
	n, err := io.Copy(io.Discard, s.br)
	if err != nil {
		return classifyStreamError(err)
	}
	if n != 0 {
		return fmt.Errorf("%w: tar 结束标记之后还有 %d 字节数据", argoseal.ErrTrailingData, n)
	}
	return nil
}

// LensTarEntryKind applies the extractor's tar type/extension rules: only
// regular files and directories, no links, devices, xattrs or PAX extensions
// other than "path". It returns whether the entry is a directory.
func LensTarEntryKind(h *tar.Header) (bool, error) { return tarHeaderKind(h) }

// LensClassifyTarReadError preserves ArgoSeal categories and maps archive/tar
// structural errors to ErrFormat, exactly like native extraction.
func LensClassifyTarReadError(err error) error { return classifyTarReadError(err) }

// LensNameTracker exposes the native NFC/case-fold collision and implicit
// parent-directory rules without any filesystem side effects.
type LensNameTracker struct{ tracker *nameTracker }

// NewLensNameTracker returns an empty tracker.
func NewLensNameTracker() *LensNameTracker {
	return &LensNameTracker{tracker: newNameTracker()}
}

// Add validates one tar name and records it, returning the canonical name.
func (t *LensNameTracker) Add(raw string, isDir bool) (string, error) {
	return t.tracker.add(raw, isDir)
}
