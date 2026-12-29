package sevenzip

import (
	"encoding/binary"
	"errors"
	"io"
	"testing"
)

func TestFolderDecoderMemoryBudget(t *testing.T) {
	lzma2 := &coder{id: []byte{0x21}, properties: []byte{28}}
	model := []byte{6, 0, 0, 0, 0}
	binary.LittleEndian.PutUint32(model[1:], MaxPPMdModelMemory)
	ppmd := &coder{id: []byte{0x03, 0x04, 0x01}, properties: model}
	allowed := &folder{coder: []*coder{lzma2, ppmd}}
	if err := allowed.checkDecoderMemory(); err != nil {
		t.Fatalf("exact budget: %v", err)
	}

	over := &folder{coder: []*coder{lzma2, ppmd, lzma2}}
	// Leave the rest of the metadata unset. Budget rejection must precede
	// stream initialization or access to packed input.
	stream := streamsInfo{unpackInfo: &unpackInfo{folder: []*folder{over}}}
	if _, _, _, err := stream.folderReader(nil, 0, ""); !errors.Is(err, ErrFolderDecoderMemory) {
		t.Fatalf("over budget: %v", err)
	}

	binary.LittleEndian.PutUint32(model[1:], MaxPPMdModelMemory+1)
	if err := allowed.checkDecoderMemory(); !errors.Is(err, ErrPPMdModelMemory) {
		t.Fatalf("over PPMd limit: %v", err)
	}
	constructor := decompressor(ppmd.id)
	if _, err := constructor(model, 0, []io.ReadCloser{nil}); !errors.Is(err, ErrPPMdModelMemory) {
		t.Fatalf("PPMd constructor did not reject before reading input: %v", err)
	}
}
