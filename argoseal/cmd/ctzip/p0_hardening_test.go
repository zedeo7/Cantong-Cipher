package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bodgit/sevenzip"
)

// The local sevenzip fork must reject an encoded dictionary above its cap
// rather than allocate it or silently decode with a smaller dictionary. These
// checks exercise the same helpers the decoders call; no decoder is created
// for an over-limit size, so the test allocates none of these dictionaries.
func TestSevenZipDictionaryLimitHelpers(t *testing.T) {
	const limit = uint64(sevenzip.MaxDictionarySize)
	if limit != 64<<20 {
		t.Fatalf("sevenzip.MaxDictionarySize = %d, want 64 MiB", limit)
	}

	lzma2Cases := []struct {
		properties byte
		size       uint64
		over       bool
	}{
		{28, 64 << 20, false}, // exact boundary
		{29, 96 << 20, true},
		{40, 4 << 30, true}, // former maximum encodable LZMA2 dictionary
	}
	for _, tc := range lzma2Cases {
		got, err := sevenzip.LZMA2DictionarySize([]byte{tc.properties})
		if got != tc.size {
			t.Errorf("LZMA2DictionarySize(%d) = %d, want %d", tc.properties, got, tc.size)
		}
		if tc.over {
			if !errors.Is(err, sevenzip.ErrDictionaryTooLarge) {
				t.Errorf("LZMA2DictionarySize(%d) error = %v, want ErrDictionaryTooLarge", tc.properties, err)
			}
		} else if err != nil {
			t.Errorf("LZMA2DictionarySize(%d) unexpected error: %v", tc.properties, err)
		}
	}
	if _, err := sevenzip.LZMA2DictionarySize([]byte{41}); err == nil || errors.Is(err, sevenzip.ErrDictionaryTooLarge) {
		t.Errorf("invalid LZMA2 properties: error = %v, want a non-limit format error", err)
	}
	if _, err := sevenzip.LZMA2DictionarySize(nil); err == nil || errors.Is(err, sevenzip.ErrDictionaryTooLarge) {
		t.Errorf("empty LZMA2 properties: error = %v, want a non-limit format error", err)
	}

	lzma1Cases := []struct {
		dict uint32
		over bool
	}{
		{64 << 20, false}, // exact boundary
		{64<<20 + 1, true},
		{0xffffffff, true},
	}
	for _, tc := range lzma1Cases {
		properties := []byte{0x5d, 0, 0, 0, 0}
		binary.LittleEndian.PutUint32(properties[1:5], tc.dict)
		got, err := sevenzip.LZMADictionarySize(properties)
		if got != uint64(tc.dict) {
			t.Errorf("LZMADictionarySize(%#x) = %d, want %d", tc.dict, got, tc.dict)
		}
		if tc.over {
			if !errors.Is(err, sevenzip.ErrDictionaryTooLarge) {
				t.Errorf("LZMADictionarySize(%#x) error = %v, want ErrDictionaryTooLarge", tc.dict, err)
			}
		} else if err != nil {
			t.Errorf("LZMADictionarySize(%#x) unexpected error: %v", tc.dict, err)
		}
	}
	if _, err := sevenzip.LZMADictionarySize([]byte{0x5d, 0, 0, 0}); err == nil || errors.Is(err, sevenzip.ErrDictionaryTooLarge) {
		t.Errorf("short LZMA properties: error = %v, want a non-limit format error", err)
	}
}

// Both fixtures are ordinary 7z archives created with 7-Zip 21.07 whose coder
// properties declare dictionaries above the 64 MiB fork limit. They expand to
// 66 MiB of zeros if decoded, but CTZIP must reject them from the properties
// before allocating a dictionary or writing anything.
func TestExtractRejectsOversizedSevenZipDictionaries(t *testing.T) {
	cases := []struct {
		name     string
		file     string
		declared string
	}{
		{name: "lzma2", file: "lzma2_dict96m.7z", declared: "100663296"},
		{name: "lzma1", file: "lzma1_dict66m.7z", declared: "69206016"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			parent := t.TempDir()
			out := filepath.Join(parent, "out")
			code, _, errText := runCTZIP("extract", filepath.Join("testdata", "hardening", tc.file), "-o", out)
			if code != 7 {
				t.Fatalf("extract %s: exit %d, want 7; stderr=%s", tc.file, code, errText)
			}
			if !strings.Contains(errText, "资源上限") || !strings.Contains(errText, "字典") ||
				!strings.Contains(errText, tc.declared) || !strings.Contains(errText, "limit 67108864") {
				t.Fatalf("extract %s diagnostic is not a clear dictionary-limit error: %s", tc.file, errText)
			}
			if _, err := os.Stat(out); !os.IsNotExist(err) {
				t.Fatalf("extract %s committed output despite the dictionary limit: %v", tc.file, err)
			}
			requireNoStaging(t, parent)
		})
	}
}

// patchFirstEncryptedZIPCentralCompressedSize rewrites only the 32-bit
// compressed-size field of the first encrypted central-directory entry. It
// does not touch local headers, data descriptors or member bytes, so archive
// parsing still succeeds and the declared size can be used to exercise the
// preflight limit without allocating a large member.
func patchFirstEncryptedZIPCentralCompressedSize(t *testing.T, src, dstDir string, compressed uint32) string {
	t.Helper()
	raw, err := os.ReadFile(src)
	if err != nil {
		t.Fatal(err)
	}
	eocd := bytes.LastIndex(raw, []byte{'P', 'K', 0x05, 0x06})
	if eocd < 0 || eocd+zipEOCDLength > len(raw) {
		t.Fatalf("%s: EOCD not found", src)
	}
	entries := int(binary.LittleEndian.Uint16(raw[eocd+10 : eocd+12]))
	pos := binary.LittleEndian.Uint32(raw[eocd+16 : eocd+20])
	if pos == 0xffffffff {
		t.Fatalf("%s uses ZIP64 central-directory offsets; test helper only handles 32-bit fixtures", src)
	}
	for i := 0; i < entries; i++ {
		p := int(pos)
		if p+zipCentralHeaderLength > len(raw) || !bytes.Equal(raw[p:p+4], []byte{'P', 'K', 0x01, 0x02}) {
			t.Fatalf("%s: central entry #%d is missing or truncated", src, i)
		}
		flags := binary.LittleEndian.Uint16(raw[p+8 : p+10])
		method := binary.LittleEndian.Uint16(raw[p+10 : p+12])
		nameLen := int(binary.LittleEndian.Uint16(raw[p+28 : p+30]))
		extraLen := int(binary.LittleEndian.Uint16(raw[p+30 : p+32]))
		commentLen := int(binary.LittleEndian.Uint16(raw[p+32 : p+34]))
		end := p + zipCentralHeaderLength + nameLen + extraLen + commentLen
		if end > len(raw) {
			t.Fatalf("%s: central entry #%d length is out of range", src, i)
		}
		if flags&0x1 != 0 && method == 99 {
			if binary.LittleEndian.Uint32(raw[p+20:p+24]) == 0xffffffff {
				t.Fatalf("%s: encrypted entry #%d uses ZIP64 compressed size", src, i)
			}
			binary.LittleEndian.PutUint32(raw[p+20:p+24], compressed)
			dst := filepath.Join(dstDir, "oversized-central.zip")
			if err := os.WriteFile(dst, raw, 0600); err != nil {
				t.Fatal(err)
			}
			return dst
		}
		pos = uint32(end)
	}
	t.Fatalf("%s has no encrypted entry to patch", src)
	return ""
}

func TestExtractRejectsOversizedDeclaredAESZIPMember(t *testing.T) {
	passFile := filepath.Join(t.TempDir(), "bridge.pass")
	if err := os.WriteFile(passFile, []byte(fixtureBridgeKey+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	parent := t.TempDir()
	oversized := patchFirstEncryptedZIPCentralCompressedSize(t, filepath.Join("testdata", "interop", "aes256_ae2_7zip.zip"), parent, uint32(maxEncryptedZIPMemberCompressedBytes+1))
	out := filepath.Join(parent, "out")
	code, _, errText := runCTZIP("extract", oversized, "-o", out, "--password-file", passFile)
	if code != 7 {
		t.Fatalf("oversized declared AES ZIP member: exit %d, want 7; stderr=%s", code, errText)
	}
	if !strings.Contains(errText, "资源上限") || !strings.Contains(errText, "压缩大小") {
		t.Fatalf("oversized declared AES ZIP member diagnostic is not a resource-limit error: %s", errText)
	}
	if _, err := os.Stat(out); !os.IsNotExist(err) {
		t.Fatalf("oversized declared AES ZIP member committed output: %v", err)
	}
	requireNoStaging(t, parent)

	// A declared compressed size below the real member length must not skip
	// authentication: yeka reads/authenticates only the declared length, the
	// HMAC then fails, and nothing is committed. This is the "header lies
	// smaller" direction; the limit itself checks the declared size.
	lyingParent := t.TempDir()
	lying := patchFirstEncryptedZIPCentralCompressedSize(t, filepath.Join("testdata", "interop", "aes256_ae2_7zip.zip"), lyingParent, 78) // real code/demo_x86.bin compressed size is 79
	lyingOut := filepath.Join(lyingParent, "out")
	code, _, errText = runCTZIP("extract", lying, "-o", lyingOut, "--password-file", passFile)
	if code == 0 {
		t.Fatalf("AES ZIP whose declared compressed size is smaller than the real member unexpectedly succeeded; stderr=%s", errText)
	}
	if _, err := os.Stat(lyingOut); !os.IsNotExist(err) {
		t.Fatalf("AES ZIP with a smaller declared compressed size committed output: %v", err)
	}
	requireNoStaging(t, lyingParent)
}

func TestPortableVerifyRejectsOversizedDeclaredCompressedMember(t *testing.T) {
	env := newTestEnv(t, t.TempDir(), testPassphrase)
	src := filepath.Join(env.dir, "source")
	makeSourceTree(t, src)
	zipPath := filepath.Join(env.dir, "bridge.portable.zip")
	keyPath := filepath.Join(env.dir, "bridge.portable.ctkey")
	mustCTZIP(t, "export-portable", src, "-o", zipPath, "--to", env.recipient)
	keyLine, _ := mustCTZIP(t, "key-unlock", "-i", keyPath, "--vault", env.vault, "--passphrase-file", env.passFile, "--reveal")
	key := strings.TrimSpace(keyLine)

	oversized := patchFirstEncryptedZIPCentralCompressedSize(t, zipPath, env.dir, uint32(maxEncryptedZIPMemberCompressedBytes+1))
	code, out, errText := runCTZIP("key-unlock", "-i", keyPath, "--portable", oversized, "--vault", env.vault, "--passphrase-file", env.passFile, "--reveal")
	if code != 7 {
		t.Fatalf("portable verify with oversized declared compressed size: exit %d, want 7; stdout=%q stderr=%s", code, out, errText)
	}
	if !strings.Contains(errText, "资源上限") || !strings.Contains(errText, "压缩大小") {
		t.Fatalf("portable verify oversized-member diagnostic is not a resource-limit error: %s", errText)
	}
	if strings.Contains(out, key) || strings.Contains(errText, key) {
		t.Fatal("Bridge Key leaked on portable oversized-member rejection")
	}
}
