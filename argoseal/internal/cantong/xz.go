package cantong

import (
	"fmt"
	"io"

	"github.com/ulikunitz/xz"
	"github.com/ulikunitz/xz/lzma"
)

// The prototype exposes a small, explicit "level" table instead of pretending
// to reproduce xz(1)'s preset ladder. Every level writes exactly one xz stream
// with one LZMA2 block (BlockSize stays at the library default, MaxInt64) and
// the default CRC64 check.
//
// Only the HashTable4 matcher is used. During development the library's
// BinaryTree matcher (v0.5.18) produced streams that its own decoder rejected
// with "writeMatch: distance out of range" for realistic tar payloads, so it is
// deliberately not offered here. Dictionary capacity is the only compression
// knob. Larger dictionaries need more encoder memory and capture matches over
// a longer distance in the single solid stream.
const (
	defaultLevel = 5
	minLevel     = 1
	maxLevel     = 9
	maxXZDictCap = 32 << 20
	compactBuf   = 4096
)

type levelConfig struct {
	dictCap int
	bufCap  int
}

// levelTable maps --level to a dictionary capacity and lookahead buffer. Level
// 6 uses the standard LZMA2 non-power-of-two dictionary size 24 MiB. Levels 8
// and 9 keep the 32 MiB dictionary but enlarge the lookahead buffer.
var levelTable = map[int]levelConfig{
	1: {dictCap: 1 << 20, bufCap: compactBuf},
	2: {dictCap: 2 << 20, bufCap: compactBuf},
	3: {dictCap: 4 << 20, bufCap: compactBuf},
	4: {dictCap: 8 << 20, bufCap: compactBuf},
	5: {dictCap: 16 << 20, bufCap: compactBuf},
	6: {dictCap: 24 << 20, bufCap: compactBuf},
	7: {dictCap: 32 << 20, bufCap: compactBuf},
	8: {dictCap: 32 << 20, bufCap: 32 << 10},
	9: {dictCap: 32 << 20, bufCap: 1 << 16},
}

func levelFrom(level int) (levelConfig, error) {
	lc, ok := levelTable[level]
	if !ok {
		return levelConfig{}, usageErr("无效 --level %d（可选 1..9）", level)
	}
	return lc, nil
}

// newXZWriter returns a writer for a single solid LZMA2 block inside an xz
// container. Closing the returned writer flushes the block, index and stream
// footer (and therefore the CRC64 check), but never closes the underlying
// writer.
func newXZWriter(w io.Writer, level int) (*xz.Writer, error) {
	lc, err := levelFrom(level)
	if err != nil {
		return nil, err
	}
	cfg := xz.WriterConfig{
		DictCap: lc.dictCap,
		BufSize: lc.bufCap,
		Matcher: lzma.HashTable4,
	}
	xw, err := cfg.NewWriter(w)
	if err != nil {
		return nil, fmt.Errorf("cantong: 初始化 xz 编码器: %w", err)
	}
	return xw, nil
}

// newXZReader decodes exactly one xz stream and insists that the authenticated
// plaintext ends where that stream ends (SingleStream makes the reader perform
// an extra byte read after the stream footer, so trailing plaintext is
// rejected). DictCap caps the dictionary declared in the block header and is
// the main decoder memory limit.
func newXZReader(r io.Reader) (io.Reader, error) {
	cfg := xz.ReaderConfig{DictCap: maxXZDictCap, SingleStream: true}
	xr, err := cfg.NewReader(r)
	if err != nil {
		return nil, err
	}
	return xr, nil
}

// levelSummary is used in tests and documentation output.
func levelSummary(level int) string {
	lc := levelTable[level]
	return fmt.Sprintf("level=%d dict=%dMiB buf=%d matcher=HashTable4", level, lc.dictCap>>20, lc.bufCap)
}
