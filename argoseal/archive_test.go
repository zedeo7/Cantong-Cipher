package argoseal

import (
	"archive/tar"
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"
	"time"
)

func writeTestTree(t *testing.T, root string) map[string][]byte {
	t.Helper()
	files := map[string][]byte{
		"alpha.txt":              []byte("hello alpha\nhello alpha\n"),
		"empty.txt":              {},
		"nested/level2/deep.dat": patternBytes(300_000, 51),
		"unicode/文件-é-😀.txt":     []byte("Unicode content \u4e2d\u6587\n"),
		"long/" + strings.Repeat("L", 120) + ".bin": []byte("long name content"),
		"exactly_1mib.bin":                          patternBytes(ChunkSize, 52),
	}
	dirs := []string{"emptydir", "long", "nested", "nested/level2", "unicode"}
	for rel, content := range files {
		p := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, content, 0600); err != nil {
			t.Fatal(err)
		}
	}
	for _, rel := range dirs {
		if err := os.MkdirAll(filepath.Join(root, filepath.FromSlash(rel)), 0700); err != nil {
			t.Fatal(err)
		}
	}
	return files
}

func sealTarBytes(t *testing.T, tarData, pass, key []byte) []byte {
	t.Helper()
	var out bytes.Buffer
	w, err := newEncryptWriter(&out, pass, key, testSealOpts(), KindTar)
	if err != nil {
		t.Fatalf("newEncryptWriter(kind=tar): %v", err)
	}
	if _, err := w.Write(tarData); err != nil {
		t.Fatalf("write tar plaintext: %v", err)
	}
	if err := w.Close(); err != nil {
		t.Fatalf("close tar archive: %v", err)
	}
	return out.Bytes()
}

func buildTestTar(t *testing.T, headers []tar.Header, contents [][]byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for i := range headers {
		h := headers[i]
		if err := tw.WriteHeader(&h); err != nil {
			t.Fatalf("tar.WriteHeader(%q, type %q, format %v): %v", h.Name, h.Typeflag, h.Format, err)
		}
		if len(contents) > i && len(contents[i]) > 0 {
			if _, err := tw.Write(contents[i]); err != nil {
				t.Fatalf("tar.Write(%q): %v", h.Name, err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatalf("tar.Writer.Close: %v", err)
	}
	return buf.Bytes()
}

// buildRawV7Tar constructs an original Unix V7 header by hand. Go 1.20 has no
// exported tar.FormatV7 constant, so this is the only way to exercise the
// decoder's "only USTAR and PAX" rule against a real pre-POSIX header.
func buildRawV7Tar(t *testing.T, name string, content []byte) []byte {
	t.Helper()
	if len(name) == 0 || len(name) > 100 {
		t.Fatalf("V7 test name length %d", len(name))
	}
	var hdr [512]byte
	copy(hdr[0:100], name)
	copy(hdr[100:108], "0000600\x00")
	copy(hdr[108:116], "0000000\x00")
	copy(hdr[116:124], "0000000\x00")
	copy(hdr[124:136], fmt.Sprintf("%011o\x00", len(content)))
	copy(hdr[136:148], "00000000000\x00")
	for i := 148; i < 156; i++ {
		hdr[i] = ' '
	}
	hdr[156] = '0'
	var sum int
	for _, b := range hdr {
		sum += int(b)
	}
	copy(hdr[148:156], fmt.Sprintf("%06o\x00 ", sum))
	out := append([]byte{}, hdr[:]...)
	out = append(out, content...)
	for len(out)%512 != 0 {
		out = append(out, 0)
	}
	// Two zero blocks terminate the archive.
	out = append(out, make([]byte, 1024)...)
	return out
}

func fileTarHeader(name string, content []byte) tar.Header {
	return tar.Header{Typeflag: tar.TypeReg, Name: name, Mode: 0600, Size: int64(len(content)), Format: tar.FormatPAX}
}

func dirTarHeader(name string) tar.Header {
	return tar.Header{Typeflag: tar.TypeDir, Name: name, Mode: 0700, Size: 0, Format: tar.FormatPAX}
}

func stagingLeftovers(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range entries {
		if strings.Contains(e.Name(), ".argoseal-partial-") {
			out = append(out, e.Name())
		}
	}
	return out
}

func TestPackDeterministicHeadersAndUnpackRoundTrip(t *testing.T) {
	pass := []byte(unitPass)
	root := t.TempDir()
	src := filepath.Join(root, "source")
	if err := os.Mkdir(src, 0700); err != nil {
		t.Fatal(err)
	}
	files := writeTestTree(t, src)

	var arc1, arc2 bytes.Buffer
	h1, err := Pack(&arc1, src, pass, unitKey, testSealOpts())
	if err != nil {
		t.Fatalf("Pack first: %v", err)
	}
	h2, err := Pack(&arc2, src, pass, unitKey, testSealOpts())
	if err != nil {
		t.Fatalf("Pack second: %v", err)
	}
	if h1.PayloadKind != KindTar || h2.PayloadKind != KindTar {
		t.Fatalf("pack payload kinds = %d/%d, want 2", h1.PayloadKind, h2.PayloadKind)
	}
	if bytes.Equal(arc1.Bytes(), arc2.Bytes()) {
		t.Fatalf("two packs of the same tree produced identical randomized ciphertext")
	}
	tar1, err := tryOpen(arc1.Bytes(), pass, unitKey, nil)
	if err != nil {
		t.Fatalf("Open(kind=2): %v", err)
	}
	tar2, err := tryOpen(arc2.Bytes(), pass, unitKey, nil)
	if err != nil {
		t.Fatalf("Open(second kind=2): %v", err)
	}
	if !bytes.Equal(tar1, tar2) {
		t.Fatalf("two packs did not decrypt to byte-identical tar plaintext")
	}

	// Inspect the decrypted tar headers: deterministic, minimal and only
	// USTAR/PAX. Reconstruct the expected relative name set.
	tr := tar.NewReader(bytes.NewReader(tar1))
	gotNames := map[string]bool{}
	expectedDirs := map[string]bool{"emptydir": true, "long": true, "nested": true, "nested/level2": true, "unicode": true}
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("read canonical tar: %v", err)
		}
		name := hdr.Name
		if hdr.Typeflag == tar.TypeDir {
			name = strings.TrimSuffix(name, "/")
		}
		if strings.HasPrefix(name, "./") || strings.HasPrefix(name, "/") || name == "." {
			t.Errorf("non-relative or dot-prefixed name in pack output: %q", name)
		}
		if strings.Contains(name, "\\") {
			t.Errorf("backslash in tar name: %q", name)
		}
		if gotNames[name] {
			t.Errorf("duplicate tar name %q", name)
		}
		gotNames[name] = true
		// USTAR has no year-one timestamp: tar.Writer encodes the zero time as
		// numeric 0 and tar.Reader exposes that as the Unix epoch. Both spell
		// "zero on disk"; AccessTime/ChangeTime stay at Go's zero time.
		if hdr.Uid != 0 || hdr.Gid != 0 || hdr.Uname != "" || hdr.Gname != "" || !(hdr.ModTime.IsZero() || hdr.ModTime.Equal(time.Unix(0, 0))) || !hdr.AccessTime.IsZero() || !hdr.ChangeTime.IsZero() {
			t.Errorf("non-minimal metadata for %q: uid=%d gid=%d uname=%q gname=%q mtime=%v atime=%v ctime=%v", name, hdr.Uid, hdr.Gid, hdr.Uname, hdr.Gname, hdr.ModTime, hdr.AccessTime, hdr.ChangeTime)
		}
		if hdr.Format != tar.FormatUSTAR && hdr.Format != tar.FormatPAX {
			t.Errorf("pack emitted tar format %v for %q", hdr.Format, name)
		}
		for k := range hdr.PAXRecords {
			if k != "path" {
				t.Errorf("pack emitted PAX key %q for %q", k, name)
			}
		}
		switch hdr.Typeflag {
		case tar.TypeReg, tar.TypeRegA:
			if hdr.Mode != 0600 {
				t.Errorf("file %q mode = %o, want 600", name, hdr.Mode)
			}
			content, err := io.ReadAll(tr)
			if err != nil {
				t.Fatalf("read tar file %q: %v", name, err)
			}
			if !bytes.Equal(content, files[name]) {
				t.Errorf("tar content differs for %q", name)
			}
		case tar.TypeDir:
			if hdr.Mode != 0700 || hdr.Size != 0 {
				t.Errorf("dir %q mode=%o size=%d, want 700/0", name, hdr.Mode, hdr.Size)
			}
			if !expectedDirs[name] {
				t.Errorf("unexpected directory entry %q", name)
			}
		default:
			t.Errorf("unexpected tar type %q for %q", hdr.Typeflag, name)
		}
	}
	for name := range files {
		if !gotNames[name] {
			t.Errorf("missing archive member %q", name)
		}
	}
	for name := range expectedDirs {
		if !gotNames[name] {
			t.Errorf("missing directory member %q", name)
		}
	}
	if len(gotNames) != len(files)+len(expectedDirs) {
		t.Errorf("got %d tar names, want %d", len(gotNames), len(files)+len(expectedDirs))
	}

	// Unpack into a brand-new directory and verify exact content/modes.
	dst := filepath.Join(root, "unpacked")
	uh, err := Unpack(dst, bytes.NewReader(arc1.Bytes()), pass, unitKey, nil)
	if err != nil {
		t.Fatalf("Unpack: %v", err)
	}
	if uh.PayloadKind != KindTar {
		t.Errorf("Unpack returned kind %d, want 2", uh.PayloadKind)
	}
	for rel, want := range files {
		got, err := os.ReadFile(filepath.Join(dst, filepath.FromSlash(rel)))
		if err != nil {
			t.Errorf("read unpacked %q: %v", rel, err)
			continue
		}
		if !bytes.Equal(got, want) {
			t.Errorf("unpacked content differs for %q", rel)
		}
		if runtime.GOOS != "windows" {
			info, err := os.Lstat(filepath.Join(dst, filepath.FromSlash(rel)))
			if err != nil || info.Mode().Perm() != 0600 {
				t.Errorf("unpacked file %q mode = %v (err=%v), want 0600", rel, info.Mode().Perm(), err)
			}
		}
	}
	for rel := range expectedDirs {
		info, err := os.Lstat(filepath.Join(dst, filepath.FromSlash(rel)))
		if err != nil || !info.IsDir() {
			t.Errorf("unpacked directory %q missing: %v", rel, err)
			continue
		}
		if runtime.GOOS != "windows" && info.Mode().Perm() != 0700 {
			t.Errorf("unpacked directory %q mode = %o, want 0700", rel, info.Mode().Perm())
		}
	}
	if leftovers := stagingLeftovers(t, root); len(leftovers) != 0 {
		t.Errorf("staging leftovers after successful unpack: %v", leftovers)
	}
}

func TestTarReaderPAXShapeAndUnpackExtensions(t *testing.T) {
	pass := []byte(unitPass)
	longName := strings.Repeat("p", 130) + ".txt"
	content := []byte("PAX path content")
	tarData := buildTestTar(t, []tar.Header{fileTarHeader(longName, content)}, [][]byte{content})
	// Confirm the exact Reader shape our decoder relies on: automatic PAX path
	// overrides Name, PAXRecords contains only "path", and Xattrs is empty.
	tr := tar.NewReader(bytes.NewReader(tarData))
	hdr, err := tr.Next()
	if err != nil {
		t.Fatalf("read PAX tar: %v", err)
	}
	if hdr.Format != tar.FormatPAX {
		t.Fatalf("long-name tar format = %v, want FormatPAX", hdr.Format)
	}
	if hdr.Name != longName {
		t.Fatalf("PAX path did not become hdr.Name: got %q", hdr.Name)
	}
	if len(hdr.PAXRecords) != 1 || hdr.PAXRecords["path"] != longName {
		t.Fatalf("PAXRecords shape = %#v, want only path", hdr.PAXRecords)
	}
	if len(hdr.Xattrs) != 0 {
		t.Fatalf("Xattrs unexpectedly non-empty: %#v", hdr.Xattrs)
	}
	if hdr.Typeflag != tar.TypeReg {
		t.Fatalf("PAX header type = %q", hdr.Typeflag)
	}
	arc := sealTarBytes(t, tarData, pass, unitKey)
	dst := filepath.Join(t.TempDir(), "pax-dst")
	if _, err := Unpack(dst, bytes.NewReader(arc), pass, unitKey, nil); err != nil {
		t.Fatalf("Unpack of valid PAX path: %v", err)
	}
	got, err := os.ReadFile(filepath.Join(dst, longName))
	if err != nil || !bytes.Equal(got, content) {
		t.Fatalf("PAX-path file not extracted correctly: err=%v content=%q", err, got)
	}

	// PAX records other than path are rejected. First confirm the writer/reader
	// actually surfaces such records in PAXRecords.
	for _, key := range []string{"comment", "SCHILY.xattr.user.foo"} {
		h := fileTarHeader("meta.txt", []byte("meta"))
		h.PAXRecords = map[string]string{key: "value"}
		var buf bytes.Buffer
		tw := tar.NewWriter(&buf)
		werr := tw.WriteHeader(&h)
		if werr == nil {
			_, _ = tw.Write([]byte("meta"))
			werr = tw.Close()
		}
		if werr != nil {
			t.Logf("tar.Writer cannot encode PAX key %q on this Go version: %v", key, werr)
			continue
		}
		rd := tar.NewReader(bytes.NewReader(buf.Bytes()))
		rh, rerr := rd.Next()
		if rerr != nil {
			t.Fatalf("read PAX key %q: %v", key, rerr)
		}
		if _, ok := rh.PAXRecords[key]; !ok {
			t.Logf("tar.Reader moved PAX key %q into another field (Xattrs=%v, PAXRecords=%v)", key, rh.Xattrs, rh.PAXRecords)
		}
		arc := sealTarBytes(t, buf.Bytes(), pass, unitKey)
		target := filepath.Join(t.TempDir(), "pax-ext")
		_, uerr := Unpack(target, bytes.NewReader(arc), pass, unitKey, nil)
		if !errors.Is(uerr, ErrUnsafeArchive) {
			t.Errorf("PAX extension %q: unpack error = %v, want ErrUnsafeArchive", key, uerr)
		}
		if _, statErr := os.Lstat(target); !errors.Is(statErr, os.ErrNotExist) {
			t.Errorf("PAX extension %q: target exists after rejection", key)
		}
	}

	// GNU format (including GNU long-name headers) is unsupported.
	gnuName := strings.Repeat("g", 130) + ".txt"
	gnuTar := buildTestTar(t, []tar.Header{{Typeflag: tar.TypeReg, Name: gnuName, Mode: 0600, Size: int64(len(content)), Format: tar.FormatGNU}}, [][]byte{content})
	grd := tar.NewReader(bytes.NewReader(gnuTar))
	ghdr, gerr := grd.Next()
	if gerr != nil {
		t.Fatalf("read GNU tar: %v", gerr)
	}
	if ghdr.Format != tar.FormatGNU {
		t.Fatalf("GNU long-name tar read as format %v, want FormatGNU", ghdr.Format)
	}
	_, err = Unpack(filepath.Join(t.TempDir(), "gnu"), bytes.NewReader(sealTarBytes(t, gnuTar, pass, unitKey)), pass, unitKey, nil)
	if !errors.Is(err, ErrUnsupported) {
		t.Errorf("Unpack of GNU long-name tar error = %v, want ErrUnsupported", err)
	}

	// V7 headers are also unsupported (even for a plain name). Go 1.20 exposes
	// this reader format through an unexported constant, so just assert it is
	// neither USTAR nor PAX and that Unpack rejects it.
	v7Tar := buildRawV7Tar(t, "v7.txt", []byte("v7"))
	vrd := tar.NewReader(bytes.NewReader(v7Tar))
	vhdr, verr := vrd.Next()
	if verr != nil {
		t.Fatalf("read V7 tar: %v", verr)
	}
	if vhdr.Format == tar.FormatUSTAR || vhdr.Format == tar.FormatPAX {
		t.Fatalf("hand-built V7 tar read as exported format %v, expected V7", vhdr.Format)
	}
	if vhdr.Name != "v7.txt" || vhdr.Typeflag != tar.TypeReg || vhdr.Size != 2 {
		t.Fatalf("unexpected V7 hdr: %+v", vhdr)
	}
	_, err = Unpack(filepath.Join(t.TempDir(), "v7"), bytes.NewReader(sealTarBytes(t, v7Tar, pass, unitKey)), pass, unitKey, nil)
	if !errors.Is(err, ErrUnsupported) {
		t.Errorf("Unpack of V7 tar error = %v, want ErrUnsupported", err)
	}
}

func TestArchiveNameValidationTable(t *testing.T) {
	valid := []string{"a", "a/b.txt", "dir/file", "文件-é-😀.txt", "a b/c.txt", "a..b.txt", "CONSOLE", "COM10.txt", "lpt0", "a#b", "x~y", "a+b", "a=b", "a,b", "a;b", "a@b", "a[b]"}
	for _, name := range valid {
		if _, err := validateArchiveName(name, false); err != nil {
			t.Errorf("valid name %q rejected: %v", name, err)
		}
	}
	if got, err := validateArchiveName("dir/", true); err != nil || got != "dir" {
		t.Errorf("directory with one trailing slash: got %q err=%v, want dir", got, err)
	}
	if _, err := validateArchiveName("dir//", true); !errors.Is(err, ErrUnsafeArchive) {
		t.Errorf("directory with two trailing slashes error = %v, want ErrUnsafeArchive", err)
	}
	if _, err := validateArchiveName("file/", false); !errors.Is(err, ErrUnsafeArchive) {
		t.Errorf("file with trailing slash error = %v, want ErrUnsafeArchive", err)
	}
	invalid := []string{
		"", "/abs", "//server/share", "../x", "..", ".", "a/./b", "a/../b",
		"a//b", "a\\b", "C:/x", "C:foo", "a:b", "ads:stream", "a\x00b", "a\x01b",
		"a\x7fb", "a\u0085b", "a<b", "a>b", "a\"b", "a|b", "a?b", "a*b",
		"trailing.", "trailing ", "dir/trailing.", "dir /x",
		"NUL", "nul.txt", "CON", "con.txt", "PRN.log", "AUX", "COM1", "COM9.txt",
		"LPT1", "LPT9.log", "CONIN$", "CONOUT$.txt", "CLOCK$", "COM1 .log",
		"COM¹", "COM².log", "COM³", "LPT¹", "LPT².txt", "LPT³.log",
		"cafe\u0301.txt", // NFD, not NFC
		"bad\xffname",    // invalid UTF-8
	}
	for _, name := range invalid {
		if _, err := validateArchiveName(name, false); !errors.Is(err, ErrUnsafeArchive) {
			t.Errorf("unsafe name %q: error = %v, want ErrUnsafeArchive", name, err)
		}
	}
	resource := []string{
		strings.Repeat("a", 1025),
		strings.Repeat("a/", 65) + "f",
		"dir/" + strings.Repeat("s", 256),
	}
	for _, name := range resource {
		if _, err := validateArchiveName(name, false); !errors.Is(err, ErrResourceLimit) {
			t.Errorf("over-limit name (len %d): error = %v, want ErrResourceLimit", len(name), err)
		}
	}
	// The longest allowed forms sit exactly at the limits.
	valid1024 := strings.Repeat("a", 255) + "/" + strings.Repeat("b", 255) + "/" + strings.Repeat("c", 255) + "/" + strings.Repeat("d", 251) + "/eeee"
	if len(valid1024) != 1024 {
		t.Fatalf("test construction error: valid1024 length %d", len(valid1024))
	}
	if _, err := validateArchiveName(valid1024, false); err != nil {
		t.Errorf("1024-byte name rejected: %v", err)
	}
	if _, err := validateArchiveName(strings.Repeat("s", 255), false); err != nil {
		t.Errorf("255-byte segment rejected: %v", err)
	}
	if _, err := validateArchiveName(strings.Repeat("a/", 63)+"f", false); err != nil {
		t.Errorf("64-segment name rejected: %v", err)
	}
	// quoteName escapes control characters and bounds the amount printed.
	q := quoteName("../evil\x01" + strings.Repeat("x", 500))
	if strings.ContainsAny(q, "\x01\n") || !strings.HasPrefix(q, "\"") || len(q) > 500 {
		n := 80
		if len(q) < n {
			n = len(q)
		}
		t.Errorf("quoteName is not safely escaped/bounded: %q", q[:n])
	}
}

func TestUnpackMaliciousNamesCleansStaging(t *testing.T) {
	pass := []byte(unitPass)
	root := t.TempDir()
	names := []string{
		"../x", "/abs", "a//b", ".", "..", "a/./b", "a/../b", "a\\b",
		"C:/x", "C:foo", "a:b", "NUL", "nul.txt", "CONIN$", "COM1 .log",
		"COM¹.log", "LPT9.log", "trailing.", "trailing ", "a/c\x01d", "a\x7fb",
		"a\u0085b", "a<b", "a>b", "a\"b", "a|b", "a?b", "a*b", "cafe\u0301.txt",
		strings.Repeat("a", 1025),
		strings.Repeat("a/", 65) + "f",
		"dir/" + strings.Repeat("s", 256),
		"../" + strings.Repeat("p", 130),
	}
	for i, name := range names {
		content := []byte("payload")
		tarData := buildTestTar(t, []tar.Header{fileTarHeader(name, content)}, [][]byte{content})
		arc := sealTarBytes(t, tarData, pass, unitKey)
		target := filepath.Join(root, fmt.Sprintf("target-%02d", i))
		_, err := Unpack(target, bytes.NewReader(arc), pass, unitKey, nil)
		wantUnsafe := name != strings.Repeat("a", 1025) && !strings.HasPrefix(name, strings.Repeat("a/", 65)) && !strings.HasPrefix(name, "dir/"+strings.Repeat("s", 256))
		if wantUnsafe {
			if !errors.Is(err, ErrUnsafeArchive) && !errors.Is(err, ErrArchiveCollision) {
				t.Errorf("name %q: error = %v, want ErrUnsafeArchive", name, err)
			}
		} else if !errors.Is(err, ErrResourceLimit) {
			t.Errorf("over-limit name %q: error = %v, want ErrResourceLimit", name, err)
		}
		if _, statErr := os.Lstat(target); !errors.Is(statErr, os.ErrNotExist) {
			t.Errorf("name %q: final target exists after rejection", name)
		}
		if leftovers := stagingLeftovers(t, root); len(leftovers) != 0 {
			t.Fatalf("name %q left staging dirs: %v", name, leftovers)
		}
	}
}

func TestUnpackRejectsUnsafeTypes(t *testing.T) {
	pass := []byte(unitPass)
	root := t.TempDir()
	type tc struct {
		name string
		hdr  tar.Header
	}
	cases := []tc{
		{"symlink", tar.Header{Typeflag: tar.TypeSymlink, Name: "link", Linkname: "../outside", Mode: 0777, Format: tar.FormatPAX}},
		{"hardlink", tar.Header{Typeflag: tar.TypeLink, Name: "hard", Linkname: "inside/file", Mode: 0600, Format: tar.FormatPAX}},
		{"fifo", tar.Header{Typeflag: tar.TypeFifo, Name: "fifo", Mode: 0600, Format: tar.FormatPAX}},
		{"char device", tar.Header{Typeflag: tar.TypeChar, Name: "char", Mode: 0600, Devmajor: 1, Devminor: 3, Format: tar.FormatPAX}},
		{"block device", tar.Header{Typeflag: tar.TypeBlock, Name: "block", Mode: 0600, Devmajor: 8, Devminor: 0, Format: tar.FormatPAX}},
		{"regular with linkname", tar.Header{Typeflag: tar.TypeReg, Name: "reg-link", Linkname: "somewhere", Mode: 0600, Size: 0, Format: tar.FormatPAX}},
	}
	for i, c := range cases {
		tarData := buildTestTar(t, []tar.Header{c.hdr}, nil)
		arc := sealTarBytes(t, tarData, pass, unitKey)
		target := filepath.Join(root, fmt.Sprintf("type-target-%d", i))
		_, err := Unpack(target, bytes.NewReader(arc), pass, unitKey, nil)
		if !errors.Is(err, ErrUnsafeArchive) {
			t.Errorf("%s: error = %v, want ErrUnsafeArchive", c.name, err)
		}
		if _, statErr := os.Lstat(target); !errors.Is(statErr, os.ErrNotExist) {
			t.Errorf("%s: target exists after rejection", c.name)
		}
		if leftovers := stagingLeftovers(t, root); len(leftovers) != 0 {
			t.Fatalf("%s left staging dirs: %v", c.name, leftovers)
		}
	}
}

func TestUnpackCollisionsAndAncestors(t *testing.T) {
	pass := []byte(unitPass)
	root := t.TempDir()
	content := []byte("x")
	contentsFor := func(headers []tar.Header) [][]byte {
		out := make([][]byte, len(headers))
		for i, h := range headers {
			if h.Typeflag == tar.TypeReg && h.Size > 0 {
				out[i] = content
			}
		}
		return out
	}
	cases := []struct {
		name    string
		headers []tar.Header
		success bool
	}{
		{"duplicate file", []tar.Header{fileTarHeader("a.txt", content), fileTarHeader("a.txt", content)}, false},
		{"case-only collision", []tar.Header{fileTarHeader("Case.txt", content), fileTarHeader("case.txt", content)}, false},
		{"NFC/NFD collision", []tar.Header{fileTarHeader("caf\u00e9.txt", content), fileTarHeader("cafe\u0301.txt", content)}, false},
		{"full casefold collision", []tar.Header{fileTarHeader("Stra\u00dfe.txt", content), fileTarHeader("STRASSE.txt", content)}, false},
		{"file then child", []tar.Header{fileTarHeader("a", content), fileTarHeader("a/b", content)}, false},
		{"child then file parent", []tar.Header{fileTarHeader("a/b", content), fileTarHeader("a", content)}, false},
		{"dir then file same name", []tar.Header{dirTarHeader("a/"), fileTarHeader("a", content)}, false},
		{"file then dir same name", []tar.Header{fileTarHeader("a", content), dirTarHeader("a/")}, false},
		{"child then explicit implicit parent", []tar.Header{fileTarHeader("a/b", content), dirTarHeader("a/")}, false},
		{"duplicate directory", []tar.Header{dirTarHeader("a/"), dirTarHeader("a")}, false},
		{"explicit dir then child", []tar.Header{dirTarHeader("a/"), fileTarHeader("a/b", content)}, true},
		{"implicit parents only", []tar.Header{fileTarHeader("x/y/z.txt", content)}, true},
	}
	for i, c := range cases {
		tarData := buildTestTar(t, c.headers, contentsFor(c.headers))
		arc := sealTarBytes(t, tarData, pass, unitKey)
		target := filepath.Join(root, fmt.Sprintf("collision-%02d", i))
		_, err := Unpack(target, bytes.NewReader(arc), pass, unitKey, nil)
		if c.success {
			if err != nil {
				t.Errorf("%s: unexpected error %v", c.name, err)
			} else if _, statErr := os.Lstat(target); statErr != nil {
				t.Errorf("%s: successful unpack did not create target: %v", c.name, statErr)
			}
		} else {
			if !errors.Is(err, ErrArchiveCollision) {
				t.Errorf("%s: error = %v, want ErrArchiveCollision", c.name, err)
			}
			if _, statErr := os.Lstat(target); !errors.Is(statErr, os.ErrNotExist) {
				t.Errorf("%s: target exists after collision rejection", c.name)
			}
		}
		if leftovers := stagingLeftovers(t, root); len(leftovers) != 0 {
			t.Fatalf("%s left staging dirs: %v", c.name, leftovers)
		}
	}
}

func TestNameTrackerKeyAndByteBudgets(t *testing.T) {
	// "a/b" inserts two keys: implicit "a" and explicit "a/b".
	tr := newNameTrackerWithLimits(2, 1<<20)
	if err := tr.addName("a/b", entryFile); err != nil {
		t.Fatalf("first name within key budget: %v", err)
	}
	if len(tr.entries) != 2 {
		t.Fatalf("entries after a/b = %d, want 2", len(tr.entries))
	}
	if err := tr.addName("c", entryFile); !errors.Is(err, ErrResourceLimit) {
		t.Fatalf("third key error = %v, want ErrResourceLimit", err)
	}
	if _, exists := tr.entries["c"]; exists {
		t.Errorf("failed budget insertion left the explicit key in the map")
	}
	if len(tr.entries) != 2 {
		t.Errorf("failed budget insertion changed existing entry count to %d", len(tr.entries))
	}
	// Collision detection still takes precedence over the exhausted budget.
	if err := tr.addName("A/B", entryFile); !errors.Is(err, ErrArchiveCollision) {
		t.Errorf("case-folded duplicate after budget exhaustion error = %v, want ErrArchiveCollision", err)
	}

	// Explicit-key budget of one allows the first key and rejects the second.
	one := newNameTrackerWithLimits(1, 1<<20)
	if err := one.addName("a", entryFile); err != nil {
		t.Fatal(err)
	}
	if err := one.addName("b", entryFile); !errors.Is(err, ErrResourceLimit) {
		t.Errorf("second explicit key error = %v, want ErrResourceLimit", err)
	}

	// An entry needing an implicit parent cannot partially consume the budget:
	// one key is not enough for a/b (needs two), so nothing is inserted.
	implicit := newNameTrackerWithLimits(1, 1<<20)
	if err := implicit.addName("a/b", entryFile); !errors.Is(err, ErrResourceLimit) {
		t.Errorf("implicit parent over budget error = %v, want ErrResourceLimit", err)
	}
	if len(implicit.entries) != 0 {
		t.Errorf("failed implicit-parent insertion left %d keys", len(implicit.entries))
	}

	// Key-byte budget counts every retained key's (folded) bytes. For a/b that
	// is len("a")+len("a/b") = 4. Three bytes must fail; exactly four succeeds.
	bytesSmall := newNameTrackerWithLimits(100, 3)
	if err := bytesSmall.addName("a/b", entryFile); !errors.Is(err, ErrResourceLimit) {
		t.Errorf("byte budget below requirement error = %v, want ErrResourceLimit", err)
	}
	if len(bytesSmall.entries) != 0 {
		t.Errorf("failed byte-budget insertion left %d keys", len(bytesSmall.entries))
	}
	bytesExact := newNameTrackerWithLimits(100, 4)
	if err := bytesExact.addName("a/b", entryFile); err != nil {
		t.Fatalf("byte budget exactly at requirement: %v", err)
	}
	if bytesExact.keyBytes != 4 {
		t.Errorf("keyBytes = %d, want 4", bytesExact.keyBytes)
	}
	if err := bytesExact.addName("d", entryFile); !errors.Is(err, ErrResourceLimit) {
		t.Errorf("one byte over byte budget error = %v, want ErrResourceLimit", err)
	}

	// The production defaults are finite and independent of ExtractLimits.
	def := newNameTracker()
	if def.maxKeys != defaultNameTrackerMaxKeys || def.maxKeyBytes != defaultNameTrackerMaxKeyBytes {
		t.Errorf("default tracker budgets = (%d,%d), want (%d,%d)", def.maxKeys, def.maxKeyBytes, defaultNameTrackerMaxKeys, defaultNameTrackerMaxKeyBytes)
	}
	if def.maxKeys <= 0 || def.maxKeyBytes <= 0 {
		t.Errorf("default tracker budgets must be positive")
	}
}

func TestUnpackLimitsAndFailureCleanup(t *testing.T) {
	pass := []byte(unitPass)
	root := t.TempDir()
	three := []tar.Header{fileTarHeader("d/a.txt", []byte("abc")), fileTarHeader("b.txt", []byte("defgh")), dirTarHeader("empty/")}
	tarData := buildTestTar(t, three, [][]byte{[]byte("abc"), []byte("defgh"), nil})
	validArc := sealTarBytes(t, tarData, pass, unitKey)
	opts := func(limits ExtractLimits) *UnpackOptions { return &UnpackOptions{ExtractLimits: limits} }
	cases := []struct {
		name string
		opts *UnpackOptions
		want error
		ok   bool
	}{
		{"entry count above limit (3 > 2)", opts(ExtractLimits{MaxEntries: 2}), ErrResourceLimit, false},
		{"entry count at limit (3 == 3)", opts(ExtractLimits{MaxEntries: 3}), nil, true},
		{"single file above limit (5 > 4)", opts(ExtractLimits{MaxFileBytes: 4}), ErrResourceLimit, false},
		{"single file at limit (5 == 5)", opts(ExtractLimits{MaxFileBytes: 5}), nil, true},
		{"total bytes above limit (8 > 7)", opts(ExtractLimits{MaxTotalBytes: 7}), ErrResourceLimit, false},
		{"total bytes at limit (8 == 8)", opts(ExtractLimits{MaxTotalBytes: 8}), nil, true},
		{"all limits at exact maxima", opts(ExtractLimits{MaxEntries: 3, MaxFileBytes: 5, MaxTotalBytes: 8}), nil, true},
		{"limits strictly above required values suffice", opts(ExtractLimits{MaxEntries: 4, MaxFileBytes: 6, MaxTotalBytes: 9}), nil, true},
		{"all defaults explicitly", opts(ExtractLimits{}), nil, true},
	}
	for i, c := range cases {
		target := filepath.Join(root, fmt.Sprintf("limit-%d", i))
		_, err := Unpack(target, bytes.NewReader(validArc), pass, unitKey, c.opts)
		if c.ok {
			if err != nil {
				t.Errorf("%s: unexpected error %v", c.name, err)
			}
		} else {
			if !errors.Is(err, c.want) {
				t.Errorf("%s: error = %v, want %v", c.name, err, c.want)
			}
			if _, statErr := os.Lstat(target); !errors.Is(statErr, os.ErrNotExist) {
				t.Errorf("%s: target exists after limit failure", c.name)
			}
		}
		if leftovers := stagingLeftovers(t, root); len(leftovers) != 0 {
			t.Fatalf("%s left staging dirs: %v", c.name, leftovers)
		}
	}

	// Over-by-one cases on a larger tar: 4 entries, a 6-byte file and 9 total
	// content bytes. Each limit equal to a value is accepted in the table above;
	// here exceeding the limit by exactly one is rejected.
	overTar := buildTestTar(t, []tar.Header{
		fileTarHeader("d/a.txt", []byte("abc")),
		fileTarHeader("b.txt", []byte("defghi")),
		dirTarHeader("empty/"),
		fileTarHeader("c.txt", nil),
	}, [][]byte{[]byte("abc"), []byte("defghi"), nil, nil})
	overArc := sealTarBytes(t, overTar, pass, unitKey)
	overCases := []struct {
		name  string
		limit ExtractLimits
	}{
		{"4 entries over MaxEntries=3", ExtractLimits{MaxEntries: 3}},
		{"6-byte file over MaxFileBytes=5", ExtractLimits{MaxFileBytes: 5}},
		{"9 total bytes over MaxTotalBytes=8", ExtractLimits{MaxTotalBytes: 8}},
	}
	for i, c := range overCases {
		target := filepath.Join(root, fmt.Sprintf("over-limit-%d", i))
		_, err := Unpack(target, bytes.NewReader(overArc), pass, unitKey, opts(c.limit))
		if !errors.Is(err, ErrResourceLimit) {
			t.Errorf("%s: error = %v, want ErrResourceLimit", c.name, err)
		}
		if _, statErr := os.Lstat(target); !errors.Is(statErr, os.ErrNotExist) {
			t.Errorf("%s: target exists after limit failure", c.name)
		}
		if leftovers := stagingLeftovers(t, root); len(leftovers) != 0 {
			t.Fatalf("%s left staging dirs: %v", c.name, leftovers)
		}
	}

	// Outer authentication failure after tar bytes were written must remove the
	// private staging directory and leave no final target.
	badFooter := cloneBytes(validArc)
	badFooter[len(badFooter)-1] ^= 0x01
	target := filepath.Join(root, "auth-fail")
	if _, err := Unpack(target, bytes.NewReader(badFooter), pass, unitKey, nil); !errors.Is(err, ErrAuthentication) {
		t.Errorf("tampered-footer unpack error = %v, want ErrAuthentication", err)
	}
	if _, statErr := os.Lstat(target); !errors.Is(statErr, os.ErrNotExist) {
		t.Errorf("target exists after authentication failure")
	}
	if leftovers := stagingLeftovers(t, root); len(leftovers) != 0 {
		t.Fatalf("authentication failure left staging dirs: %v", leftovers)
	}

	// Truncated outer archive (tar may or may not have reached EOF) also fails
	// and cleans up.
	target = filepath.Join(root, "trunc-fail")
	if _, err := Unpack(target, bytes.NewReader(validArc[:len(validArc)-20]), pass, unitKey, nil); !errors.Is(err, ErrTruncated) {
		t.Errorf("truncated unpack error = %v, want ErrTruncated", err)
	}
	if _, statErr := os.Lstat(target); !errors.Is(statErr, os.ErrNotExist) {
		t.Errorf("target exists after truncation failure")
	}
	if leftovers := stagingLeftovers(t, root); len(leftovers) != 0 {
		t.Fatalf("truncation failure left staging dirs: %v", leftovers)
	}

	// Extra authenticated plaintext after the tar logical end is drained and
	// discarded while the outer Footer is still verified (SPEC 6.3).
	var withExtra bytes.Buffer
	w, err := newEncryptWriter(&withExtra, pass, unitKey, testSealOpts(), KindTar)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(tarData); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte("extra authenticated plaintext after tar EOF")); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	target = filepath.Join(root, "tar-extra")
	if _, err := Unpack(target, bytes.NewReader(withExtra.Bytes()), pass, unitKey, nil); err != nil {
		t.Errorf("unpack with extra authenticated plaintext after tar end: %v", err)
	}
	if got, err := os.ReadFile(filepath.Join(target, "d", "a.txt")); err != nil || string(got) != "abc" {
		t.Errorf("tar-extra unpack content wrong: %q err=%v", got, err)
	}
}

func TestUnpackDestinationSafetyAndKind(t *testing.T) {
	pass := []byte(unitPass)
	root := t.TempDir()
	content := []byte("destination test")
	tarArc := sealTarBytes(t, buildTestTar(t, []tar.Header{fileTarHeader("file.txt", content)}, [][]byte{content}), pass, unitKey)

	// Existing directory: untouched and no staging created.
	existingDir := filepath.Join(root, "existing-dir")
	if err := os.MkdirAll(filepath.Join(existingDir, "sub"), 0700); err != nil {
		t.Fatal(err)
	}
	sentinel := filepath.Join(existingDir, "sub", "keep.txt")
	if err := os.WriteFile(sentinel, []byte("KEEP"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := Unpack(existingDir, bytes.NewReader(tarArc), pass, unitKey, nil); !errors.Is(err, ErrDestinationExists) {
		t.Errorf("existing directory: error = %v, want ErrDestinationExists", err)
	}
	if got, err := os.ReadFile(sentinel); err != nil || string(got) != "KEEP" {
		t.Errorf("existing directory was modified: %q err=%v", got, err)
	}
	if leftovers := stagingLeftovers(t, root); len(leftovers) != 0 {
		t.Fatalf("existing target check left staging: %v", leftovers)
	}

	// Existing regular file is not replaced.
	existingFile := filepath.Join(root, "existing-file")
	if err := os.WriteFile(existingFile, []byte("ORIGINAL"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := Unpack(existingFile, bytes.NewReader(tarArc), pass, unitKey, nil); !errors.Is(err, ErrDestinationExists) {
		t.Errorf("existing file: error = %v, want ErrDestinationExists", err)
	}
	if got, _ := os.ReadFile(existingFile); string(got) != "ORIGINAL" {
		t.Errorf("existing file was modified: %q", got)
	}

	// Missing parent and non-directory parent.
	if _, err := Unpack(filepath.Join(root, "missing-parent", "target"), bytes.NewReader(tarArc), pass, unitKey, nil); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("missing parent: error = %v, want os.ErrNotExist", err)
	}
	if _, err := Unpack(filepath.Join(existingFile, "child"), bytes.NewReader(tarArc), pass, unitKey, nil); err == nil {
		t.Errorf("non-directory parent was accepted")
	}

	// A dangling symlink at the target counts as an existing destination and is
	// not followed. Symlink creation may be unavailable on unprivileged Windows.
	linkTarget := filepath.Join(root, "dangling-link")
	if err := os.Symlink(filepath.Join(root, "nowhere"), linkTarget); err == nil {
		if _, err := Unpack(linkTarget, bytes.NewReader(tarArc), pass, unitKey, nil); !errors.Is(err, ErrDestinationExists) {
			t.Errorf("dangling symlink target: error = %v, want ErrDestinationExists", err)
		}
		info, lerr := os.Lstat(linkTarget)
		if lerr != nil || info.Mode()&os.ModeSymlink == 0 {
			t.Errorf("dangling symlink target was replaced/modified")
		}
	} else {
		t.Logf("symlink target test skipped (symlink creation unavailable: %v)", err)
	}

	// kind=1 archives are rejected before any staging directory exists, even
	// with a correctly sized destination parent.
	opaqueArc := mustSeal(t, []byte("opaque payload"), pass, unitKey, testSealOpts())
	opaqueTarget := filepath.Join(root, "opaque-target")
	if _, err := Unpack(opaqueTarget, bytes.NewReader(opaqueArc), pass, unitKey, nil); !errors.Is(err, ErrUnsupported) {
		t.Errorf("opaque archive unpack error = %v, want ErrUnsupported", err)
	}
	if _, err := os.Lstat(opaqueTarget); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("opaque archive unpack created target")
	}
	if leftovers := stagingLeftovers(t, root); len(leftovers) != 0 {
		t.Fatalf("opaque archive rejection left staging: %v", leftovers)
	}
}

func TestPackRejectsSymlinksAndUnsafeSourceNames(t *testing.T) {
	pass := []byte(unitPass)
	root := t.TempDir()
	src := filepath.Join(root, "src")
	if err := os.Mkdir(src, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "ok.txt"), []byte("ok"), 0600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(src, "link")
	linkErr := os.Symlink(filepath.Join(src, "ok.txt"), link)
	if linkErr == nil {
		var out bytes.Buffer
		_, err := Pack(&out, src, pass, unitKey, testSealOpts())
		if !errors.Is(err, ErrUnsafeArchive) {
			t.Errorf("Pack source containing symlink error = %v, want ErrUnsafeArchive", err)
		}
		// The output started with a Header but must not be a valid archive.
		if out.Len() > 0 {
			if _, oerr := tryOpen(out.Bytes(), pass, unitKey, nil); oerr == nil {
				t.Errorf("failed Pack produced an archive that opens successfully")
			}
		}
	} else {
		t.Logf("symlink-in-source test skipped (symlink creation unavailable: %v)", linkErr)
	}

	// A symlink as the source root is rejected without following it.
	rootLink := filepath.Join(root, "root-link")
	if err := os.Symlink(src, rootLink); err == nil {
		var out bytes.Buffer
		if _, err := Pack(&out, rootLink, pass, unitKey, testSealOpts()); !errors.Is(err, ErrUnsafeArchive) {
			t.Errorf("Pack of symlink root error = %v, want ErrUnsafeArchive", err)
		}
		if out.Len() != 0 {
			t.Errorf("Pack of symlink root wrote %d bytes", out.Len())
		}
	}

	// Pack source must be a real directory.
	var out bytes.Buffer
	if _, err := Pack(&out, filepath.Join(src, "ok.txt"), pass, unitKey, testSealOpts()); !errors.Is(err, ErrInvalidArgument) {
		t.Errorf("Pack of regular file error = %v, want ErrInvalidArgument", err)
	}
	if out.Len() != 0 {
		t.Errorf("Pack of regular file wrote %d bytes", out.Len())
	}
	if _, err := Pack(&out, filepath.Join(root, "missing"), pass, unitKey, testSealOpts()); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("Pack of missing root error = %v, want os.ErrNotExist", err)
	}
}

func TestPackOutputIsNotAffectedByCallerBufferAliasing(t *testing.T) {
	// Regression guard: pack data and archive bytes must not share mutable
	// buffers with the caller's input or with subsequent writes.
	pass := []byte(unitPass)
	root := t.TempDir()
	src := filepath.Join(root, "src")
	if err := os.Mkdir(src, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "a.txt"), []byte("alias safety"), 0600); err != nil {
		t.Fatal(err)
	}
	var arc bytes.Buffer
	if _, err := Pack(&arc, src, pass, unitKey, testSealOpts()); err != nil {
		t.Fatal(err)
	}
	original := cloneBytes(arc.Bytes())
	// Appending to the buffer after Pack must not corrupt archive bytes.
	_ = append(arc.Bytes(), []byte("junk")...)
	if !bytes.Equal(original, arc.Bytes()) {
		t.Fatalf("archive bytes changed unexpectedly")
	}
	if out, err := tryOpen(original, pass, unitKey, nil); err != nil {
		t.Fatalf("Open after buffer append: %v", err)
	} else {
		rd := tar.NewReader(bytes.NewReader(out))
		hdr, err := rd.Next()
		if err != nil || strings.TrimSuffix(hdr.Name, "/") != "a.txt" {
			t.Fatalf("unexpected tar after buffer append: hdr=%+v err=%v", hdr, err)
		}
	}
}

func sortedNames(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

var _ = time.Time{}
