// Local hardening additions for CTZIP's fork of github.com/bodgit/sevenzip
// v1.6.5. See HARDENING.patch and HARDENING.md next to this file.
package sevenzip

import (
	"errors"
	"fmt"

	"github.com/bodgit/sevenzip/internal/dictcap"
	lzma1 "github.com/bodgit/sevenzip/internal/lzma"
	lzma2 "github.com/bodgit/sevenzip/internal/lzma2"
	"github.com/bodgit/sevenzip/internal/ppmd"
)

// MaxDictionarySize is the fixed maximum LZMA/LZMA2 dictionary (64 MiB) that
// this fork allows from archive coder properties. It applies to the LZMA1
// (classic .lzma) and LZMA2 decoders registered by this package.
const MaxDictionarySize = dictcap.MaxDictionarySize

// ErrDictionaryTooLarge is wrapped by decoder errors when LZMA/LZMA2 coder
// properties declare a dictionary above MaxDictionarySize. Callers can test
// for it with errors.Is, including through a *ReadError returned by
// File.Open or NewReaderWithPassword.
var ErrDictionaryTooLarge = dictcap.ErrDictionaryTooLarge

// LZMA2DictionarySize decodes the dictionary size from one-byte LZMA2 coder
// properties. It returns ErrDictionaryTooLarge when the declared dictionary
// exceeds MaxDictionarySize.
func LZMA2DictionarySize(properties []byte) (uint64, error) {
	return lzma2.DictionarySize(properties)
}

// LZMADictionarySize decodes the dictionary size from the five-byte classic
// LZMA coder properties (one property byte followed by a little-endian
// uint32). It returns ErrDictionaryTooLarge when the declared dictionary
// exceeds MaxDictionarySize.
func LZMADictionarySize(properties []byte) (uint64, error) {
	return lzma1.DictionarySize(properties)
}

// MaxFolderDecoderMemory is the budget for LZMA/LZMA2 dictionaries and PPMd
// models declared by one compressed stream, including an encoded header.
const MaxFolderDecoderMemory = 128 << 20
const MaxPPMdModelMemory = ppmd.MaxModelMemorySize

var ErrFolderDecoderMemory = errors.New("sevenzip: compressed stream exceeds decoder memory budget")
var ErrPPMdModelMemory = ppmd.ErrModelMemoryTooLarge

func (f *folder) checkDecoderMemory() error {
	var total uint64
	for _, coder := range f.coder {
		var size uint64
		var err error
		switch string(coder.id) {
		case "\x03\x01\x01":
			size, err = LZMADictionarySize(coder.properties)
			// The classic decoder rounds small dictionaries up to 4 KiB.
			size = max(size, 4096)
		case "\x21":
			size, err = LZMA2DictionarySize(coder.properties)
		case "\x03\x04\x01":
			size, err = ppmd.ModelMemorySize(coder.properties)
		}
		if err != nil {
			return err
		}
		total += size
		if total > MaxFolderDecoderMemory {
			return fmt.Errorf("%w: declared %d bytes (limit %d)", ErrFolderDecoderMemory, total, MaxFolderDecoderMemory)
		}
	}
	return nil
}
