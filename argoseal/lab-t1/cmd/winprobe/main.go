// Command winprobe checks which decoder window cap accepts zstd-19 frames
// produced with the benchmark's encoder options for 1 MiB blocks.
package main

import (
	"bytes"
	"fmt"
	"io"
	"strings"

	"github.com/klauspost/compress/zstd"
)

func main() {
	for _, n := range []int{4096, 1 << 20} {
		src := []byte(strings.Repeat("the quick brown fox jumps over the lazy dog; ", n/45+1)[:n])
		var buf bytes.Buffer
		enc, _ := zstd.NewWriter(&buf, zstd.WithEncoderLevel(zstd.SpeedBestCompression), zstd.WithEncoderConcurrency(1), zstd.WithEncoderCRC(true))
		enc.Write(src)
		enc.Close()
		for _, lim := range []uint64{1 << 20, 2 << 20, 4 << 20, 8 << 20} {
			dec, err := zstd.NewReader(bytes.NewReader(buf.Bytes()), zstd.WithDecoderMaxWindow(lim), zstd.WithDecoderConcurrency(1))
			if err != nil {
				fmt.Printf("n=%d lim=%dMiB NewReader err=%v\n", n, lim>>20, err)
				continue
			}
			out, err := io.ReadAll(dec)
			dec.Close()
			fmt.Printf("n=%d lim=%dMiB out=%d err=%v\n", n, lim>>20, len(out), err)
		}
	}
}
