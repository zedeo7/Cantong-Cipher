package argoseal

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"
)

func TestA2InspectRejectsResearchFormat(t *testing.T) {
	prefix, err := marshalA2Prefix(A2Header{
		Version: A2Version, Suite: A2SuiteStable, PayloadKind: KindOpaque,
		TransformID: A2TransformNone, HeaderLen: uint32(a2HeaderLenForSlots(1)),
		ChunkSize: A2ChunkSize, SlotCount: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	raw := make([]byte, a2HeaderLenForSlots(1))
	copy(raw, prefix[:])
	if _, err := A2Inspect(bytes.NewReader(raw), nil); err != nil {
		t.Fatalf("existing A2 format rejected: %v", err)
	}

	for _, tc := range []struct {
		name string
		edit func([]byte)
	}{
		{"candidate v4 magic", func(raw []byte) {
			copy(raw[:8], "ARGSEAL4")
			binary.BigEndian.PutUint16(raw[8:10], 4)
			binary.BigEndian.PutUint16(raw[10:12], 6)
			raw[15] = 3
		}},
		{"suite 6 in existing A2 format", func(raw []byte) {
			binary.BigEndian.PutUint16(raw[10:12], 6)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			input := bytes.Clone(raw)
			tc.edit(input)
			if h, err := A2Inspect(bytes.NewReader(input), nil); h != nil || !errors.Is(err, ErrUnsupported) {
				t.Fatalf("inspection returned header=%v, err=%v; want unsupported", h, err)
			}
		})
	}
}
