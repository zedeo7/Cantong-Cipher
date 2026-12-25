package lzma2

import (
	"errors"
	"io"
	"testing"

	"github.com/bodgit/sevenzip/internal/dictcap"
)

func TestDictionarySizeLimit(t *testing.T) {
	cases := []struct {
		properties byte
		size       uint64
		over       bool
	}{
		{0, 4 << 10, false}, // smallest LZMA2 dictionary
		{28, 64 << 20, false},
		{29, 96 << 20, true},
		{40, 4 << 30, true},
	}
	for _, tc := range cases {
		got, err := DictionarySize([]byte{tc.properties})
		if got != tc.size {
			t.Errorf("DictionarySize(%d) = %d, want %d", tc.properties, got, tc.size)
		}
		if tc.over {
			if !errors.Is(err, dictcap.ErrDictionaryTooLarge) {
				t.Errorf("DictionarySize(%d) error = %v, want ErrDictionaryTooLarge", tc.properties, err)
			}
		} else if err != nil {
			t.Errorf("DictionarySize(%d) unexpected error: %v", tc.properties, err)
		}
	}
	for _, properties := range [][]byte{nil, {}, {0, 0}, {41}} {
		if _, err := DictionarySize(properties); err == nil || errors.Is(err, dictcap.ErrDictionaryTooLarge) {
			t.Errorf("DictionarySize(%v) error = %v, want a non-limit format error", properties, err)
		}
	}
}

// NewReader must reject an over-limit dictionary from its properties before
// calling ulikunitz/xz Reader2Config.NewReader2, which would allocate DictCap.
func TestNewReaderRejectsOversizedDictionary(t *testing.T) {
	for _, properties := range [][]byte{{29}, {40}} {
		rc, err := NewReader(properties, 0, []io.ReadCloser{io.NopCloser(&emptyReader{})})
		if rc != nil {
			_ = rc.Close()
			t.Fatalf("NewReader(%v) returned a reader, want nil", properties)
		}
		if !errors.Is(err, dictcap.ErrDictionaryTooLarge) {
			t.Errorf("NewReader(%v) error = %v, want ErrDictionaryTooLarge", properties, err)
		}
	}
}

type emptyReader struct{}

func (*emptyReader) Read([]byte) (int, error) { return 0, io.EOF }
