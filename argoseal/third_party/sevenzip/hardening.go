// Local hardening additions for CTZIP's fork of github.com/bodgit/sevenzip
// v1.6.5. See HARDENING.patch and HARDENING.md next to this file.
package sevenzip

import (
	"github.com/bodgit/sevenzip/internal/dictcap"
	lzma1 "github.com/bodgit/sevenzip/internal/lzma"
	lzma2 "github.com/bodgit/sevenzip/internal/lzma2"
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
