package main

import (
	"archive/zip"
	"encoding/binary"
	"encoding/hex"
	"hash/crc32"
	"os"
	"path/filepath"
	"testing"
)

// Expected payload of the public interop fixture set. These are public test
// hashes from cantong-cipher/design/ctzip-interop-fixtures/expected/manifest.json.
var fixtureFileHashes = map[string]string{
	"README.txt":                    "3e8fe954e12711a7a064de434d8b1103aa27a703671dc30047b4bead72e5a9c8",
	"code/demo_x86.bin":             "78b1e4628473164133b9b43203722dce1434f74a2f6af39f5ddcc55b674ac37e",
	"data/pattern.bin":              "785b0751fc2c53dc14a4ce3d800e69ef9ce1009eb327ccf458afe09c242c26c9",
	"docs/notes/hello world.txt":    "b7a768d6a64194fd7e80d98fb8f69fed2b6bcd1df92b0d6e2f54c7fc27738f7a",
	"docs/notes/zero-byte.txt":      "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
	"docs/说明.txt":                   "4697602fae594c723832a3cb486ddb4609ed0a887e26f4dc194fc9d243a33e16",
	"nested/level1/level2/leaf.txt": "26d0bac9f0c7a35b2f3322a0f4ad4517265f56b2c0f4b2ed7cb5cbd30c5868e2",
	"tools/not_executable.sh":       "0fa0ced1c8f73bcda38c1ff95570e3250316b937fa9d1c07ca6a9d30d00b737e",
	"tools/run.sh":                  "198b12071c767eed65185a347cf29f09fcff3aa97becabc0138b12b503dc1266",
}

var fixtureDirs = []string{"code", "data", "docs", "docs/notes", "empty-dir", "nested", "nested/level1", "nested/level1/level2", "tools"}

func requireFixtureTree(t *testing.T, root string) {
	t.Helper()
	got := snapshotTree(t, root)
	if len(got) != len(fixtureFileHashes) {
		t.Fatalf("fixture file count = %d, want %d", len(got), len(fixtureFileHashes))
	}
	for name, want := range fixtureFileHashes {
		b, err := hex.DecodeString(want)
		if err != nil {
			t.Fatal(err)
		}
		var h [32]byte
		copy(h[:], b)
		if got[name] != h {
			t.Fatalf("fixture member %q differs or is missing", name)
		}
	}
	for _, d := range fixtureDirs {
		fi, err := os.Stat(filepath.Join(root, filepath.FromSlash(d)))
		if err != nil || !fi.IsDir() {
			t.Fatalf("fixture directory %q missing: %v", d, err)
		}
	}
}

func TestExtractPublicInteropFixtures(t *testing.T) {
	passFile := filepath.Join(t.TempDir(), "bridge.pass")
	if err := os.WriteFile(passFile, []byte(fixtureBridgeKey+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	wrongFile := filepath.Join(t.TempDir(), "wrong.pass")
	if err := os.WriteFile(wrongFile, []byte(fixtureWrongKey+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	encrypted := map[string]bool{
		"aes256_lzma2_data_only.7z":        true,
		"aes256_lzma2_header_encrypted.7z": true,
		"aes256_ae2_7zip.zip":              true,
		"aes256_winrar.zip":                true,
		"aes256_rar5_header_encrypted.rar": true,
	}
	positives := []string{
		"plain_pax.tar",
		"plain_deflate.zip",
		"plain_lzma2.7z",
		"bcj_lzma2.7z",
		"aes256_lzma2_data_only.7z",
		"aes256_lzma2_header_encrypted.7z",
		"aes256_ae2_7zip.zip",
		"aes256_winrar.zip",
		"plain_rar5.rar",
		"aes256_rar5_header_encrypted.rar",
	}
	for _, name := range positives {
		t.Run(name, func(t *testing.T) {
			parent := t.TempDir()
			out := filepath.Join(parent, "out")
			args := []string{"extract", filepath.Join("testdata", "interop", name), "-o", out}
			if encrypted[name] {
				args = append(args, "--password-file", passFile)
			}
			mustCTZIP(t, args...)
			requireFixtureTree(t, out)
			requireNoStaging(t, parent)
			if encrypted[name] {
				// Missing and wrong passwords must fail closed and never commit.
				parent2 := t.TempDir()
				requireCTZIPCode(t, 3, "extract", filepath.Join("testdata", "interop", name), "-o", filepath.Join(parent2, "no-pass"))
				if _, err := os.Stat(filepath.Join(parent2, "no-pass")); !os.IsNotExist(err) {
					t.Fatal("missing-password extraction committed output")
				}
				parent3 := t.TempDir()
				requireCTZIPCode(t, 3, "extract", filepath.Join("testdata", "interop", name), "-o", filepath.Join(parent3, "wrong-pass"), "--password-file", wrongFile)
				if _, err := os.Stat(filepath.Join(parent3, "wrong-pass")); !os.IsNotExist(err) {
					t.Fatal("wrong-password extraction committed output")
				}
				requireNoStaging(t, parent2)
				requireNoStaging(t, parent3)
			}
		})
	}

	// Legacy ZipCrypto is recognized as ZIP but deliberately not supported.
	parent := t.TempDir()
	requireCTZIPCode(t, 4, "extract", filepath.Join("testdata", "interop", "zipcrypto_legacy_7zip.zip"), "-o", filepath.Join(parent, "legacy"), "--password-file", passFile)
	if _, err := os.Stat(filepath.Join(parent, "legacy")); !os.IsNotExist(err) {
		t.Fatal("ZipCrypto extraction committed output")
	}
	requireNoStaging(t, parent)
}

func TestGenericTarPaddingAndZipUnicodePathExtra(t *testing.T) {
	src := filepath.Join(t.TempDir(), "src")
	writeTreeFile(t, src, "a.txt", []byte("hello\n"))
	writeTreeFile(t, src, "dir/b.txt", []byte("world\n"))
	base := filepath.Join(t.TempDir(), "base.tar")
	writeTestTar(t, base, src)
	raw, err := os.ReadFile(base)
	if err != nil {
		t.Fatal(err)
	}
	// Align to the next 10240-byte POSIX record boundary. Zero padding to that
	// boundary is legal and must be accepted.
	pad := (10240 - len(raw)%10240) % 10240
	legal := filepath.Join(t.TempDir(), "legal-padded.tar")
	if err := os.WriteFile(legal, append(append([]byte(nil), raw...), make([]byte, pad)...), 0600); err != nil {
		t.Fatal(err)
	}
	mustCTZIP(t, "extract", legal, "-o", filepath.Join(t.TempDir(), "legal-out"))
	// A whole extra zero record AFTER the first legal boundary is abnormal and
	// must be rejected, as must any non-zero trailing byte.
	tooMuch := filepath.Join(t.TempDir(), "too-much-zero.tar")
	if err := os.WriteFile(tooMuch, append(append([]byte(nil), raw...), make([]byte, pad+10240)...), 0600); err != nil {
		t.Fatal(err)
	}
	requireCTZIPCode(t, 4, "extract", tooMuch, "-o", filepath.Join(t.TempDir(), "too-much-out"))
	garbage := filepath.Join(t.TempDir(), "garbage-tail.tar")
	if err := os.WriteFile(garbage, append(append([]byte(nil), raw...), append(make([]byte, pad), []byte("garbage")...)...), 0600); err != nil {
		t.Fatal(err)
	}
	requireCTZIPCode(t, 4, "extract", garbage, "-o", filepath.Join(t.TempDir(), "garbage-out"))

	// Build a raw ZIP name "raw.txt" with an Info-ZIP Unicode Path extra. Good
	// CRC -> the UTF-8 replacement is used; wrong CRC -> reject, never silently
	// use or garble the replacement.
	writeUnicodeZip := func(t *testing.T, path, display string, corruptCRC bool) {
		t.Helper()
		f, err := os.Create(path)
		if err != nil {
			t.Fatal(err)
		}
		zw := zip.NewWriter(f)
		rawName := "raw.txt"
		extra := make([]byte, 4+5+len(display))
		binary.LittleEndian.PutUint16(extra[0:2], 0x7075)
		binary.LittleEndian.PutUint16(extra[2:4], uint16(5+len(display)))
		extra[4] = 1
		crc := crc32.ChecksumIEEE([]byte(rawName))
		if corruptCRC {
			crc ^= 0x11111111
		}
		binary.LittleEndian.PutUint32(extra[5:9], crc)
		copy(extra[9:], display)
		h := &zip.FileHeader{Name: rawName, Method: zip.Store}
		h.Extra = extra
		w, err := zw.CreateHeader(h)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte("unicode-extra payload\n")); err != nil {
			t.Fatal(err)
		}
		if err := zw.Close(); err != nil {
			t.Fatal(err)
		}
		if err := f.Close(); err != nil {
			t.Fatal(err)
		}
	}
	good := filepath.Join(t.TempDir(), "unicode-extra.zip")
	writeUnicodeZip(t, good, "说明.txt", false)
	goodOut := filepath.Join(t.TempDir(), "unicode-out")
	mustCTZIP(t, "extract", good, "-o", goodOut)
	if b, err := os.ReadFile(filepath.Join(goodOut, "说明.txt")); err != nil || string(b) != "unicode-extra payload\n" {
		t.Fatalf("Unicode Path extra output missing or wrong: %v %q", err, b)
	}
	if _, err := os.Stat(filepath.Join(goodOut, "raw.txt")); !os.IsNotExist(err) {
		t.Fatal("raw name was used despite valid 0x7075 Unicode Path extra")
	}
	bad := filepath.Join(t.TempDir(), "unicode-extra-bad-crc.zip")
	writeUnicodeZip(t, bad, "说明.txt", true)
	badParent := t.TempDir()
	requireCTZIPCode(t, 4, "extract", bad, "-o", filepath.Join(badParent, "bad-out"))
	requireNoStaging(t, badParent)

	// Without 0x7075, a raw non-UTF-8 name is rejected (not decoded with a
	// silent system codepage).
	rawBad := filepath.Join(t.TempDir(), "non-utf8.zip")
	f, err := os.Create(rawBad)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(f)
	h := &zip.FileHeader{Name: string([]byte{'b', 'a', 'd', 0xff, '.', 't', 'x', 't'}), Method: zip.Store}
	w, err := zw.CreateHeader(h)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte("x")); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	_ = f.Close()
	requireCTZIPCode(t, 6, "extract", rawBad, "-o", filepath.Join(t.TempDir(), "raw-bad-out"))
}
