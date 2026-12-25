package lzma

import (
	"encoding/binary"
	"errors"
	"io"
	"testing"

	"github.com/bodgit/sevenzip/internal/dictcap"
)

func lzmaProperties(dict uint32) []byte {
	p := []byte{0x5d, 0, 0, 0, 0}
	binary.LittleEndian.PutUint32(p[1:5], dict)
	return p
}

func TestDictionarySizeLimit(t *testing.T) {
	cases := []struct {
		dict uint32
		over bool
	}{
		{64 << 20, false},
		{64<<20 + 1, true},
		{0xffffffff, true},
	}
	for _, tc := range cases {
		got, err := DictionarySize(lzmaProperties(tc.dict))
		if got != uint64(tc.dict) {
			t.Errorf("DictionarySize(%#x) = %d, want %d", tc.dict, got, tc.dict)
		}
		if tc.over {
			if !errors.Is(err, dictcap.ErrDictionaryTooLarge) {
				t.Errorf("DictionarySize(%#x) error = %v, want ErrDictionaryTooLarge", tc.dict, err)
			}
		} else if err != nil {
			t.Errorf("DictionarySize(%#x) unexpected error: %v", tc.dict, err)
		}
	}
	if _, err := DictionarySize([]byte{0x5d, 0, 0, 0}); err == nil || errors.Is(err, dictcap.ErrDictionaryTooLarge) {
		t.Errorf("short properties: error = %v, want a non-limit format error", err)
	}
}

// NewReader must reject an over-limit dictionary from its properties before
// ulikunitz/xz ReaderConfig.NewReader reads the stream header or allocates a
// dictionary.
func TestNewReaderRejectsOversizedDictionary(t *testing.T) {
	rc, err := NewReader(lzmaProperties(64<<20+1), 0, []io.ReadCloser{io.NopCloser(&emptyReader{})})
	if rc != nil {
		_ = rc.Close()
		t.Fatal("NewReader returned a reader for an over-limit dictionary")
	}
	if !errors.Is(err, dictcap.ErrDictionaryTooLarge) {
		t.Errorf("NewReader error = %v, want ErrDictionaryTooLarge", err)
	}
}

type emptyReader struct{}

func (*emptyReader) Read([]byte) (int, error) { return 0, io.EOF }
