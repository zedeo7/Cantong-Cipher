// Command probe isolates encoder/decoder edge cases found while benchmarking.
package main

import (
	"bytes"
	"fmt"
	"io"

	"github.com/ulikunitz/xz"
	"github.com/ulikunitz/xz/lzma"
)

func try(label string, raw []byte, dict int, m lzma.MatchAlgorithm) {
	var buf bytes.Buffer
	w, err := (xz.WriterConfig{DictCap: dict, Matcher: m}).NewWriter(&buf)
	if err == nil {
		_, err = w.Write(raw)
	}
	if err == nil {
		err = w.Close()
	}
	if err != nil {
		fmt.Printf("%-34s enc err=%v\n", label, err)
		return
	}
	r, err := (xz.ReaderConfig{DictCap: 64 << 20, SingleStream: true}).NewReader(bytes.NewReader(buf.Bytes()))
	if err != nil {
		fmt.Printf("%-34s reader err=%v\n", label, err)
		return
	}
	out, err := io.ReadAll(r)
	fmt.Printf("%-34s in=%d out=%d enc=%d err=%v equal=%v\n", label, len(raw), len(out), buf.Len(), err, bytes.Equal(raw, out))
}

func main() {
	zeros := make([]byte, 4096)
	for _, m := range []lzma.MatchAlgorithm{lzma.HashTable4, lzma.BinaryTree} {
		try(fmt.Sprintf("zeros4k dict256k %v", m), zeros, 256<<10, m)
		try(fmt.Sprintf("zeros4k dict8m %v", m), zeros, 8<<20, m)
	}
	// 1 MiB of zeros with BinaryTree did not return within 2 minutes in the
	// investigation and was killed; it is intentionally not reproduced here so
	// that this probe terminates.
}
