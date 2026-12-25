package cantong

import (
	"archive/tar"
	"bytes"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"argoseal"

	"github.com/ulikunitz/xz"
)

const testPass = "cantong prototype test passphrase 01"

type cliResult struct {
	code   int
	stdout string
	stderr string
}

func runCLI(t *testing.T, args ...string) cliResult {
	t.Helper()
	var out, errb bytes.Buffer
	code := run(args, &out, &errb)
	return cliResult{code: code, stdout: out.String(), stderr: errb.String()}
}

func mustCLI(t *testing.T, args ...string) cliResult {
	t.Helper()
	res := runCLI(t, args...)
	if res.code != 0 {
		t.Fatalf("cantong %s: exit %d\nstdout: %s\nstderr: %s", strings.Join(args, " "), res.code, res.stdout, res.stderr)
	}
	return res
}

func requireExit(t *testing.T, want int, args ...string) cliResult {
	t.Helper()
	res := runCLI(t, args...)
	if res.code != want {
		t.Fatalf("cantong %s: exit %d, want %d\nstdout: %s\nstderr: %s", strings.Join(args, " "), res.code, want, res.stdout, res.stderr)
	}
	return res
}

func writeTestFile(t *testing.T, path string, data []byte, perm os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		t.Fatalf("MkdirAll(%s): %v", path, err)
	}
	if err := os.WriteFile(path, data, perm); err != nil {
		t.Fatalf("WriteFile(%s): %v", path, err)
	}
	if err := os.Chmod(path, perm); err != nil {
		t.Fatalf("Chmod(%s): %v", path, err)
	}
}

// testVault is a fast-profile Vault plus its exported public recipient bundle
// and a passphrase file that deliberately uses a CRLF line ending.
type testVault struct {
	vaultPath     string
	recipientPath string
	passPath      string
	recipient     *argoseal.RecipientPublic
}

func newTestVault(t *testing.T, dir, name, pass string) testVault {
	t.Helper()
	params, err := argoseal.ProfileParams("fast")
	if err != nil {
		t.Fatalf("ProfileParams(fast): %v", err)
	}
	vaultBytes, recipient, err := argoseal.CreateVault([]byte(pass), params, nil)
	if err != nil {
		t.Fatalf("CreateVault: %v", err)
	}
	tv := testVault{recipient: recipient}
	tv.vaultPath = filepath.Join(dir, name+".avlt")
	writeTestFile(t, tv.vaultPath, vaultBytes, 0600)
	bundle, err := recipient.Marshal()
	if err != nil {
		t.Fatalf("recipient.Marshal: %v", err)
	}
	tv.recipientPath = filepath.Join(dir, name+".recipient.json")
	writeTestFile(t, tv.recipientPath, append(bundle, '\n'), 0644)
	tv.passPath = filepath.Join(dir, name+".pass.txt")
	writeTestFile(t, tv.passPath, []byte(pass+"\r\n"), 0600)
	return tv
}

type treeSnapshot struct {
	files map[string][]byte
	dirs  map[string]struct{}
}

func addSnapshotDir(t *testing.T, snap *treeSnapshot, root, rel string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(root, filepath.FromSlash(rel)), 0700); err != nil {
		t.Fatalf("MkdirAll(%s): %v", rel, err)
	}
	snap.dirs[rel] = struct{}{}
}

func addSnapshotFile(t *testing.T, snap *treeSnapshot, root, rel string, data []byte, perm os.FileMode) {
	t.Helper()
	writeTestFile(t, filepath.Join(root, filepath.FromSlash(rel)), data, perm)
	snap.files[rel] = data
}

// makeSourceTree builds a tree that exercises Unicode names, nested and empty
// directories, empty files and a larger text file.
func makeSourceTree(t *testing.T, root string) treeSnapshot {
	t.Helper()
	snap := treeSnapshot{files: map[string][]byte{}, dirs: map[string]struct{}{}}
	if err := os.MkdirAll(root, 0755); err != nil {
		t.Fatalf("MkdirAll(root): %v", err)
	}
	for _, d := range []string{"empty-dir", "nested", "nested/deep", "scripts", "données", "données/αβ", "spaced dir"} {
		addSnapshotDir(t, &snap, root, d)
	}
	execPerm := os.FileMode(0644)
	if runtime.GOOS != "windows" {
		execPerm = 0755
	}
	addSnapshotFile(t, &snap, root, "hello.txt", []byte(strings.Repeat("Cantong Cipher 参同密码 | solid LZMA2 archive\n", 12000)), 0644)
	addSnapshotFile(t, &snap, root, "empty.bin", []byte{}, 0644)
	addSnapshotFile(t, &snap, root, "nested/deep/empty.txt", []byte{}, 0644)
	addSnapshotFile(t, &snap, root, "nested/deep/数据-α.txt", []byte("Unicode 文件名内容 αβγ\n"), 0644)
	addSnapshotFile(t, &snap, root, "scripts/run.sh", []byte("#!/bin/sh\necho cantong\n"), execPerm)
	addSnapshotFile(t, &snap, root, "données/résumé.txt", []byte("résumé — naïve café\n"), 0644)
	addSnapshotFile(t, &snap, root, "données/αβ/notes.txt", []byte("notes in a non-ASCII directory\n"), 0644)
	addSnapshotFile(t, &snap, root, "spaced dir/file name.txt", []byte("a name with spaces\n"), 0644)

	// Deliberately non-zero and identical timestamps must not leak into the
	// deterministic tar stream.
	old := time.Date(2001, 2, 3, 4, 5, 6, 0, time.UTC)
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		return os.Chtimes(path, old, old)
	})
	if err != nil {
		t.Fatalf("Chtimes: %v", err)
	}
	return snap
}

func makeSmallSourceTree(t *testing.T, root string) treeSnapshot {
	t.Helper()
	snap := treeSnapshot{files: map[string][]byte{}, dirs: map[string]struct{}{}}
	addSnapshotDir(t, &snap, root, "sub")
	addSnapshotDir(t, &snap, root, "empty")
	addSnapshotFile(t, &snap, root, "a.txt", []byte(strings.Repeat("small source for rejection tests\n", 100)), 0644)
	addSnapshotFile(t, &snap, root, "sub/b.txt", []byte("b\n"), 0644)
	return snap
}

func verifyRestoredTree(t *testing.T, out string, snap treeSnapshot) {
	t.Helper()
	info, err := os.Lstat(out)
	if err != nil || !info.IsDir() {
		t.Fatalf("restored output %s is not a directory: %v", out, err)
	}
	seenFiles, seenDirs := 0, 0
	err = filepath.WalkDir(out, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if path == out {
			return nil
		}
		rel, err := filepath.Rel(out, path)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if d.IsDir() {
			if _, ok := snap.dirs[rel]; !ok {
				t.Errorf("unexpected restored directory %q", rel)
			}
			seenDirs++
			return nil
		}
		want, ok := snap.files[rel]
		if !ok {
			t.Errorf("unexpected restored file %q", rel)
			return nil
		}
		got, err := os.ReadFile(path)
		if err != nil {
			t.Errorf("ReadFile(%s): %v", rel, err)
			return nil
		}
		if !bytes.Equal(got, want) {
			t.Errorf("content mismatch for %q: got %d bytes, want %d bytes", rel, len(got), len(want))
		}
		seenFiles++
		return nil
	})
	if err != nil {
		t.Fatalf("walk restored tree: %v", err)
	}
	if seenFiles != len(snap.files) {
		t.Errorf("restored %d files, want %d", seenFiles, len(snap.files))
	}
	if seenDirs != len(snap.dirs) {
		t.Errorf("restored %d directories, want %d", seenDirs, len(snap.dirs))
	}
}

func assertPathAbsent(t *testing.T, path string) {
	t.Helper()
	if _, err := os.Lstat(path); err == nil {
		t.Errorf("path %s exists but should not", path)
	} else if !errors.Is(err, os.ErrNotExist) {
		t.Errorf("Lstat(%s): %v", path, err)
	}
}

// assertNoStaging checks that no private *.cantong-partial-* staging object
// was left behind in dir.
func assertNoStaging(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir(%s): %v", dir, err)
	}
	for _, e := range entries {
		if strings.Contains(e.Name(), ".cantong-partial-") {
			t.Errorf("staging leftover in %s: %s", dir, e.Name())
		}
	}
}

// openA2Payload unlocks the Vault, authenticates archivePath and returns the
// opaque payload bytes (for cantong that is the xz stream).
func openA2Payload(t *testing.T, archivePath, vaultPath, pass string) []byte {
	t.Helper()
	vaultBytes, err := os.ReadFile(vaultPath)
	if err != nil {
		t.Fatalf("ReadFile(vault): %v", err)
	}
	v, err := argoseal.ParseVault(vaultBytes, []byte(pass), nil)
	if err != nil {
		t.Fatalf("ParseVault: %v", err)
	}
	defer v.Close()
	f, err := os.Open(archivePath)
	if err != nil {
		t.Fatalf("Open(%s): %v", archivePath, err)
	}
	defer f.Close()
	var out bytes.Buffer
	if _, err := argoseal.A2Open(&out, f, v, nil); err != nil {
		t.Fatalf("A2Open(%s): %v", archivePath, err)
	}
	return out.Bytes()
}

func decodeXZBytes(t *testing.T, data []byte) []byte {
	t.Helper()
	xr, err := xz.NewReader(bytes.NewReader(data))
	if err != nil {
		t.Fatalf("xz.NewReader: %v", err)
	}
	out, err := io.ReadAll(xr)
	if err != nil {
		t.Fatalf("xz decode: %v", err)
	}
	return out
}

// ctp1Payload prepends the canonical CTP1 header for codec to body.
func ctp1Payload(t *testing.T, codec byte, body []byte) []byte {
	t.Helper()
	h, err := encodeCTP1Header(codec)
	if err != nil {
		t.Fatalf("encodeCTP1Header: %v", err)
	}
	out := make([]byte, 0, len(h)+len(body))
	out = append(out, h[:]...)
	return append(out, body...)
}

// decodeCTP1Tar validates the CTP1 header of an A2 payload and returns the tar
// bytes it names, decoding xz for codec 1.
func decodeCTP1Tar(t *testing.T, payload []byte) []byte {
	t.Helper()
	if len(payload) < ctp1HeaderSize {
		t.Fatalf("payload too short for CTP1: %d", len(payload))
	}
	codec, err := parseCTP1Header(payload[:ctp1HeaderSize])
	if err != nil {
		t.Fatalf("parseCTP1Header: %v", err)
	}
	body := payload[ctp1HeaderSize:]
	switch codec {
	case ctp1CodecRawTar:
		return append([]byte(nil), body...)
	case ctp1CodecXZ:
		return decodeXZBytes(t, body)
	default:
		t.Fatalf("unexpected CTP1 codec %d", codec)
		return nil
	}
}

func sealRawPayload(t *testing.T, archivePath string, payload []byte, recipients []*argoseal.RecipientPublic) {
	t.Helper()
	f, err := os.Create(archivePath)
	if err != nil {
		t.Fatalf("Create(%s): %v", archivePath, err)
	}
	_, sealErr := argoseal.A2Seal(f, bytes.NewReader(payload), recipients, &argoseal.A2SealOptions{Codec: argoseal.T1CodecRaw})
	closeErr := f.Close()
	if sealErr != nil {
		t.Fatalf("A2Seal: %v", sealErr)
	}
	if closeErr != nil {
		t.Fatalf("Close(%s): %v", archivePath, closeErr)
	}
}

func sealTarXZ(t *testing.T, archivePath string, tarBytes []byte, recipients []*argoseal.RecipientPublic) {
	t.Helper()
	var xb bytes.Buffer
	xw, err := newXZWriter(&xb, 1)
	if err != nil {
		t.Fatalf("newXZWriter: %v", err)
	}
	if _, err := xw.Write(tarBytes); err != nil {
		t.Fatalf("xz Write: %v", err)
	}
	if err := xw.Close(); err != nil {
		t.Fatalf("xz Close: %v", err)
	}
	sealRawPayload(t, archivePath, ctp1Payload(t, ctp1CodecXZ, xb.Bytes()), recipients)
}

type testTarEntry struct {
	name     string
	typeflag byte
	body     []byte
	mode     int64
	linkname string
}

// buildTestTar writes arbitrary entries with archive/tar. It is used only for
// negative tests; names are written verbatim so hostile spellings survive.
func buildTestTar(t *testing.T, entries []testTarEntry) []byte {
	t.Helper()
	var b bytes.Buffer
	tw := tar.NewWriter(&b)
	for i, e := range entries {
		mode := e.mode
		if mode == 0 {
			mode = 0644
			if e.typeflag == tar.TypeDir {
				mode = 0755
			}
		}
		h := &tar.Header{
			Name: e.name, Typeflag: e.typeflag, Mode: mode, Linkname: e.linkname,
			Uid: 0, Gid: 0, ModTime: time.Time{}, Format: tar.FormatPAX,
		}
		switch e.typeflag {
		case tar.TypeReg:
			h.Size = int64(len(e.body))
		case tar.TypeDir, tar.TypeSymlink, tar.TypeLink, tar.TypeFifo, tar.TypeChar, tar.TypeBlock:
			h.Size = 0
		}
		if err := tw.WriteHeader(h); err != nil {
			t.Fatalf("entry %d (%q) WriteHeader: %v", i, e.name, err)
		}
		if e.typeflag == tar.TypeReg && len(e.body) > 0 {
			if _, err := tw.Write(e.body); err != nil {
				t.Fatalf("entry %d (%q) Write: %v", i, e.name, err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatalf("tar Close: %v", err)
	}
	return b.Bytes()
}

// rawUstarFileTar builds a checksum-valid, zero-length regular-file USTAR
// header with an arbitrary (possibly hostile) name, followed by the two zero
// blocks. archive/tar's Writer refuses some such headers, so the 512-byte
// block is assembled by hand.
func rawUstarFileTar(t *testing.T, name string) []byte {
	t.Helper()
	block := make([]byte, 512)
	if len(name) > 100 {
		t.Fatalf("raw test name too long: %d", len(name))
	}
	copy(block[0:100], name)
	copy(block[100:108], "0000755\x00")
	copy(block[108:116], "0000000\x00")
	copy(block[116:124], "0000000\x00")
	copy(block[124:136], "00000000000\x00")
	copy(block[136:148], "00000000000\x00")
	for i := 148; i < 156; i++ {
		block[i] = ' '
	}
	block[156] = '0'
	copy(block[257:263], "ustar\x00")
	copy(block[263:265], "00")
	var sum int64
	for _, b := range block {
		sum += int64(b)
	}
	copy(block[148:156], []byte(strings.TrimSpace(sprintfOctal(sum))+"\x00 "))
	tarBytes := make([]byte, 0, 1536)
	tarBytes = append(tarBytes, block...)
	tarBytes = append(tarBytes, make([]byte, 1024)...)
	return tarBytes
}

func sprintfOctal(v int64) string {
	// Seven octal digits plus a NUL is the traditional checksum field form.
	const digits = "01234567"
	var buf [7]byte
	for i := 6; i >= 0; i-- {
		buf[i] = digits[v&7]
		v >>= 3
	}
	return string(buf[:])
}

// countTarEntries parses data and returns the headers without payloads.
func parseTarHeaders(t *testing.T, tarBytes []byte) []*tar.Header {
	t.Helper()
	tr := tar.NewReader(bytes.NewReader(tarBytes))
	var out []*tar.Header
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return out
		}
		if err != nil {
			t.Fatalf("tar Next: %v", err)
		}
		out = append(out, h)
	}
}
