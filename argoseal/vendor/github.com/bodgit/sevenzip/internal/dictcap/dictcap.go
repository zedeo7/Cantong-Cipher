// Package dictcap defines the dictionary-size cap added by CTZIP's local
// hardening fork of github.com/bodgit/sevenzip v1.6.5.
package dictcap

import "errors"

// MaxDictionarySize is the largest LZMA/LZMA2 dictionary, in bytes, that this
// fork will let the ulikunitz/xz decoders allocate from 7z coder properties.
// It bounds the dictionary allocation only; it is not a total memory or CPU
// budget for a 7z archive.
const MaxDictionarySize = 64 << 20

// ErrDictionaryTooLarge reports that archive coder properties declare a
// dictionary above MaxDictionarySize. Such a dictionary is rejected rather
// than silently shrunk: decoding with a smaller dictionary than the encoder
// used would produce incorrect data while appearing to succeed.
var ErrDictionaryTooLarge = errors.New("sevenzip: dictionary exceeds 64 MiB hardening limit")
