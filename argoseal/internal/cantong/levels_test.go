package cantong

import (
	"bytes"
	"fmt"
	"io"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/ulikunitz/xz"
)

// TestAllCompressionLevelsRoundTrip covers every --level value end to end. It
// also decodes each payload with an xz.Reader whose DictCap is exactly that
// level's writer dictionary, which fails if the writer declared a larger
// dictionary than the level promises (the xz header dictionary is rounded/
// encoded from the writer's DictCap and must fit within it). Production
// unpacking uses the single explicit maxXZDictCap for every level.
func TestAllCompressionLevelsRoundTrip(t *testing.T) {
	dir := t.TempDir()
	tv := newTestVault(t, dir, "alice", testPass)
	src := filepath.Join(dir, "src")
	snap := makeSmallSourceTree(t, src)

	for level := minLevel; level <= maxLevel; level++ {
		t.Run(fmt.Sprintf("level-%d", level), func(t *testing.T) {
			lc, err := levelFrom(level)
			if err != nil {
				t.Fatalf("levelFrom(%d): %v", level, err)
			}
			if lc.dictCap > maxXZDictCap {
				t.Fatalf("level %d dictionary %d exceeds reader cap %d", level, lc.dictCap, maxXZDictCap)
			}
			arc := filepath.Join(dir, fmt.Sprintf("level-%d.ctar", level))
			mustCLI(t, "pack", "--to", tv.recipientPath, "-o", arc, "--level", strconv.Itoa(level), src)
			payload := openA2Payload(t, arc, tv.vaultPath, testPass)
			if codec, err := parseCTP1Header(payload[:ctp1HeaderSize]); err != nil || codec != ctp1CodecXZ {
				t.Fatalf("pack wrote CTP1 codec=%d err=%v, want codec 1 (xz)", codec, err)
			}

			// A reader capped at exactly this level's writer dictionary must be
			// able to decode the whole stream; this verifies the declared xz
			// dictionary does not exceed the configured DictCap.
			xr, err := (xz.ReaderConfig{DictCap: lc.dictCap, SingleStream: true}).NewReader(bytes.NewReader(payload[ctp1HeaderSize:]))
			if err != nil {
				t.Fatalf("xz.Reader(DictCap=%d): %v", lc.dictCap, err)
			}
			levelTar, err := io.ReadAll(xr)
			if err != nil {
				t.Fatalf("xz decode with level DictCap=%d: %v", lc.dictCap, err)
			}
			if want := decodeCTP1Tar(t, payload); !bytes.Equal(levelTar, want) {
				t.Fatalf("tar bytes decoded with level DictCap differ from production decode")
			}

			out := filepath.Join(dir, fmt.Sprintf("level-%d.out", level))
			mustCLI(t, "unpack", "-i", arc, "-o", out, "--vault", tv.vaultPath, "--passphrase-file", tv.passPath)
			verifyRestoredTree(t, out, snap)
		})
	}
}
