package main

import (
	"archive/tar"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"

	"argoseal"

	"golang.org/x/text/encoding/simplifiedchinese"
	"golang.org/x/text/unicode/norm"
)

type lensTestFixture struct {
	env     testEnv
	archive string
	source  string
	files   map[string][]byte
}

func lensTestGBK(t *testing.T, s string) []byte {
	t.Helper()
	out, err := simplifiedchinese.GBK.NewEncoder().Bytes([]byte(s))
	if err != nil {
		t.Fatalf("GBK encode %q: %v", s, err)
	}
	return out
}

func lensTestDefaultFiles(t *testing.T) map[string][]byte {
	t.Helper()
	return map[string][]byte{
		"case.TXT":            []byte("Uppercase extension\n"),
		"data/blank.txt":      []byte("\n\n"),
		"data/empty.txt":      {},
		"deep/a/b/c/note.rst": []byte("line one\nrepeat repeat\n"),
		"docs/guide.txt":      []byte("Alpha Beta\nsecond alpha line\nnone\n"),
		"docs/中文.md":          []byte("文献检索是研究的基础\r\n第二行 Alpha\r\n\r\n结束行\n"),
		"fake.txt":            {0x00, 0x01, 0x02, 'A', '\n'},
		"gbk.txt":             append(lensTestGBK(t, "中文文献检索\n"), lensTestGBK(t, "GBK第二行\n")...),
		"logs/app.log":        []byte("Test Log\n"),
		"mixed.txt":           append([]byte("UTF-8 第一行\n"), lensTestGBK(t, "GBK 第二行\n")...),
		"notes.xyz":           []byte("unlisted by default\n"),
		"binary.dat":          {0x00, 0x01, 0x02, 0xff, 0xfe, 'x'},
		"utfbom.txt":          append([]byte{0xEF, 0xBB, 0xBF}, []byte("BOM 开头\n第二条\n")...),
	}
}

func lensTestNewFixture(t *testing.T, files map[string][]byte) lensTestFixture {
	t.Helper()
	env := newTestEnv(t, t.TempDir(), testPassphrase)
	src := filepath.Join(env.dir, "source")
	for name, data := range files {
		writeTreeFile(t, src, name, data)
	}
	archive := filepath.Join(env.dir, "lens.ctar")
	mustCTZIP(t, "pack", "--to", env.recipient, "-o", archive, "--profile", "fast", src)
	return lensTestFixture{env: env, archive: archive, source: src, files: files}
}

func lensTestDefaultFixture(t *testing.T) lensTestFixture {
	t.Helper()
	return lensTestNewFixture(t, lensTestDefaultFiles(t))
}

func (f lensTestFixture) argv(extra ...string) []string {
	a := []string{"lens", f.archive, "--vault", f.env.vault, "--passphrase-file", f.env.passFile}
	return append(a, extra...)
}

func (f lensTestFixture) run(t *testing.T, extra ...string) (int, string, string) {
	t.Helper()
	return runCTZIP(f.argv(extra...)...)
}

func (f lensTestFixture) must(t *testing.T, extra ...string) (string, string) {
	t.Helper()
	code, out, errb := f.run(t, extra...)
	if code != 0 {
		t.Fatalf("lens %v: exit %d want 0\nstdout=%q\nstderr=%q", extra, code, out, errb)
	}
	return out, errb
}

func lensTestJSON(t *testing.T, out string, v interface{}) {
	t.Helper()
	dec := json.NewDecoder(strings.NewReader(out))
	if err := dec.Decode(v); err != nil {
		t.Fatalf("invalid JSON output: %v\n%s", err, out)
	}
	if dec.More() {
		t.Fatalf("JSON output contains more than one value: %q", out)
	}
}

func lensTestExpectedList(files map[string][]byte, names []string) string {
	var b strings.Builder
	for _, n := range names {
		fmt.Fprintf(&b, "%s\t%d\n", n, len(files[n]))
	}
	return b.String()
}

func lensTestTreePaths(t *testing.T, root string) []string {
	t.Helper()
	var paths []string
	err := filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, rerr := filepath.Rel(root, p)
		if rerr != nil {
			return rerr
		}
		paths = append(paths, filepath.ToSlash(rel))
		return nil
	})
	if err != nil {
		t.Fatalf("walk %s: %v", root, err)
	}
	sort.Strings(paths)
	return paths
}

func lensTestRequireSameStrings(t *testing.T, what string, want, got []string) {
	t.Helper()
	if strings.Join(want, "\n") != strings.Join(got, "\n") {
		t.Fatalf("%s differs:\nwant: %q\ngot:  %q", what, want, got)
	}
}

func TestLensListEncodingsExtensionsAndJSON(t *testing.T) {
	f := lensTestDefaultFixture(t)
	defaultNames := []string{
		"case.TXT", "data/blank.txt", "data/empty.txt", "deep/a/b/c/note.rst",
		"docs/guide.txt", "docs/中文.md", "gbk.txt", "logs/app.log", "mixed.txt", "utfbom.txt",
	}

	out, errb := f.must(t, "--list")
	if errb != "" {
		t.Fatalf("successful --list wrote stderr: %q", errb)
	}
	lensTestRequireSameStrings(t, "default --list", strings.Split(lensTestExpectedList(f.files, defaultNames), "\n"), strings.Split(out, "\n"))

	out, errb = f.must(t, "--list", "--json")
	if errb != "" {
		t.Fatalf("successful JSON --list wrote stderr: %q", errb)
	}
	var lj lensListJSON
	lensTestJSON(t, out, &lj)
	if lj.Archive != f.archive || lj.Mode != "list" || lj.Encoding != "auto" {
		t.Fatalf("unexpected list JSON header: %+v", lj)
	}
	if lj.FilesScanned != 11 || lj.TextFiles != 10 || len(lj.Files) != len(defaultNames) {
		t.Fatalf("unexpected list counts: scanned=%d text=%d files=%d", lj.FilesScanned, lj.TextFiles, len(lj.Files))
	}
	for i, n := range defaultNames {
		if lj.Files[i].Path != n || lj.Files[i].Size != int64(len(f.files[n])) {
			t.Fatalf("list JSON entry %d = %+v, want %s/%d", i, lj.Files[i], n, len(f.files[n]))
		}
	}
	if strings.Contains(out, "Alpha Beta") || strings.Contains(out, "unlisted by default") {
		t.Fatalf("--list leaked file content: %q", out)
	}

	// Strict UTF-8 skips gbk.txt and mixed.txt; the binary-valued fake.txt is
	// skipped in every encoding because its decoded/raw text contains NUL.
	out, _ = f.must(t, "--list", "--encoding", "utf-8", "--json")
	var uj lensListJSON
	lensTestJSON(t, out, &uj)
	if uj.Encoding != "utf-8" || uj.FilesScanned != 11 || uj.TextFiles != 8 {
		t.Fatalf("utf-8 list counts: %+v", uj)
	}
	for _, e := range uj.Files {
		if e.Path == "gbk.txt" || e.Path == "mixed.txt" || e.Path == "fake.txt" {
			t.Fatalf("utf-8 list included non-UTF-8/binary member %q", e.Path)
		}
	}

	// GB18030 mode decodes the GBK fixtures and is explicitly selected.
	out, _ = f.must(t, "--list", "--encoding", "gb18030", "--json")
	var gj lensListJSON
	lensTestJSON(t, out, &gj)
	if gj.Encoding != "gb18030" {
		t.Fatalf("gb18030 JSON encoding field = %q", gj.Encoding)
	}
	foundGBK := false
	for _, e := range gj.Files {
		if e.Path == "fake.txt" {
			t.Fatalf("gb18030 list included NUL-containing fake.txt")
		}
		if e.Path == "gbk.txt" {
			foundGBK = true
		}
	}
	if !foundGBK {
		t.Fatalf("gb18030 list did not include gbk.txt: %+v", gj.Files)
	}

	// --all-text ignores extensions but still rejects binary content.
	out, _ = f.must(t, "--list", "--all-text", "--json")
	var aj lensListJSON
	lensTestJSON(t, out, &aj)
	if aj.FilesScanned != 13 || aj.TextFiles != 11 || len(aj.Files) != 11 {
		t.Fatalf("--all-text list counts: scanned=%d text=%d files=%d", aj.FilesScanned, aj.TextFiles, len(aj.Files))
	}
	seen := map[string]bool{}
	for _, e := range aj.Files {
		seen[e.Path] = true
	}
	if !seen["notes.xyz"] || seen["fake.txt"] || seen["binary.dat"] {
		t.Fatalf("--all-text list membership wrong: %+v", aj.Files)
	}

	// --extensions overrides the default set; matching is case-insensitive.
	out, _ = f.must(t, "--list", "--extensions", ".md,RST", "--json")
	var ej lensListJSON
	lensTestJSON(t, out, &ej)
	if ej.FilesScanned != 2 || ej.TextFiles != 2 || len(ej.Files) != 2 ||
		ej.Files[0].Path != "deep/a/b/c/note.rst" || ej.Files[1].Path != "docs/中文.md" {
		t.Fatalf("--extensions .md,RST list: %+v", ej)
	}
	out, _ = f.must(t, "--list", "--ext", "xyz")
	if out != "notes.xyz\t20\n" {
		t.Fatalf("--ext xyz list = %q", out)
	}
	out, _ = f.must(t, "--list", "--ext", "LOG")
	if out != "logs/app.log\t9\n" {
		t.Fatalf("--ext LOG list = %q", out)
	}

	// -- after all flags is handled by parseFlags as the positional marker.
	args := []string{"lens", "--vault", f.env.vault, "--passphrase-file", f.env.passFile, "--list", "--", f.archive}
	code, out, errb := runCTZIP(args...)
	if code != 0 || out != lensTestExpectedList(f.files, defaultNames) || errb != "" {
		t.Fatalf("--list with '-- ARCHIVE': exit=%d stdout=%q stderr=%q", code, out, errb)
	}
}

func TestLensQueryModesFiltersAndEncodings(t *testing.T) {
	f := lensTestDefaultFixture(t)

	wantAlpha := "docs/guide.txt:1: Alpha Beta\n" +
		"docs/guide.txt:2: second alpha line\n" +
		"docs/中文.md:2: 第二行 Alpha\n"
	out, errb := f.must(t, "--query", "alpha")
	if out != wantAlpha || errb != "" {
		t.Fatalf("default --query alpha:\nstdout=%q want=%q\nstderr=%q", out, wantAlpha, errb)
	}
	out, _ = f.must(t, "--query", "alpha", "--json")
	var qj lensQueryJSON
	lensTestJSON(t, out, &qj)
	if qj.Archive != f.archive || qj.Mode != "query" || qj.Query != "alpha" || qj.Regex || qj.CaseSensitive {
		t.Fatalf("unexpected query JSON header: %+v", qj)
	}
	if qj.FilesScanned != 11 || qj.TextFiles != 10 || qj.FilesMatched != 2 || len(qj.Hits) != 3 || qj.HitsTruncated || qj.Truncated {
		t.Fatalf("unexpected query JSON counts: %+v", qj)
	}
	if qj.Hits[1].Path != "docs/guide.txt" || qj.Hits[1].Line != 2 || qj.Hits[1].Text != "second alpha line" || qj.Hits[1].LineTruncated {
		t.Fatalf("unexpected second hit: %+v", qj.Hits[1])
	}
	if qj.Hits[2].Path != "docs/中文.md" || qj.Hits[2].Line != 2 || qj.Hits[2].Text != "第二行 Alpha" {
		t.Fatalf("unexpected Chinese hit: %+v", qj.Hits[2])
	}

	out, _ = f.must(t, "--query", "alpha", "--case-sensitive")
	if out != "docs/guide.txt:2: second alpha line\n" {
		t.Fatalf("case-sensitive --query alpha = %q", out)
	}
	out, _ = f.must(t, "--query", "ALPHA", "--regex")
	if out != wantAlpha {
		t.Fatalf("case-insensitive --regex ALPHA = %q, want default three hits", out)
	}
	out, _ = f.must(t, "--query", "alpha", "--regex", "--case-sensitive")
	if out != "docs/guide.txt:2: second alpha line\n" {
		t.Fatalf("case-sensitive --regex alpha = %q", out)
	}
	out, _ = f.must(t, "--query", "^第.行", "--regex")
	if out != "docs/中文.md:2: 第二行 Alpha\n" {
		t.Fatalf("--regex ^第.行 = %q", out)
	}
	// A line is emitted once even when the pattern matches several times.
	out, _ = f.must(t, "--query", "repeat", "--regex")
	if out != "deep/a/b/c/note.rst:2: repeat repeat\n" {
		t.Fatalf("repeated matches on one line = %q", out)
	}
	out, _ = f.must(t, "--query", "repeat")
	if out != "deep/a/b/c/note.rst:2: repeat repeat\n" {
		t.Fatalf("--query repeat = %q", out)
	}
	// ^$ matches empty lines (LF-delimited; blank.txt has two, the Markdown
	// file has one CRLF empty line).
	out, _ = f.must(t, "--query", "^$", "--regex")
	wantEmpty := "data/blank.txt:1: \n" + "data/blank.txt:2: \n" + "docs/中文.md:3: \n"
	if out != wantEmpty {
		t.Fatalf("--regex ^$ = %q, want %q", out, wantEmpty)
	}
	// JSON must encode an empty hit list as [] rather than null.
	out, _ = f.must(t, "--query", "zzz-no-such-text", "--json")
	if !strings.Contains(out, `"hits":[]`) {
		t.Fatalf("no-hit JSON did not contain hits:[]: %s", out)
	}
	var none lensQueryJSON
	lensTestJSON(t, out, &none)
	if none.Hits == nil || len(none.Hits) != 0 || none.FilesMatched != 0 || none.HitsTruncated || none.Truncated {
		t.Fatalf("unexpected no-hit JSON: %+v", none)
	}
	out, errb = f.must(t, "--query", "zzz-no-such-text")
	if out != "" || errb != "" {
		t.Fatalf("no-hit human output: stdout=%q stderr=%q", out, errb)
	}

	// Default auto: UTF-8 lines stay UTF-8; invalid UTF-8 lines are decoded
	// as GB18030. mixed.txt deliberately mixes both on consecutive lines.
	out, _ = f.must(t, "--query", "第二行")
	wantSecond := "docs/中文.md:2: 第二行 Alpha\n" +
		"gbk.txt:2: GBK第二行\n" +
		"mixed.txt:2: GBK 第二行\n"
	if out != wantSecond {
		t.Fatalf("auto GBK query:\nstdout=%q\nwant=%q", out, wantSecond)
	}
	out, _ = f.must(t, "--query", "第二行", "--encoding", "utf-8")
	if out != "docs/中文.md:2: 第二行 Alpha\n" {
		t.Fatalf("utf-8 --query 第二行 = %q", out)
	}
	out, _ = f.must(t, "--query", "第二行", "--encoding", "gb18030")
	// mixed.txt contains UTF-8 lines; forcing gb18030 decodes them to
	// non-text control characters and skips that whole file by design.
	if out != "gbk.txt:2: GBK第二行\n" {
		t.Fatalf("gb18030 --query 第二行 = %q", out)
	}
	out, _ = f.must(t, "--query", "文献检索")
	if out != "docs/中文.md:1: 文献检索是研究的基础\ngbk.txt:1: 中文文献检索\n" {
		t.Fatalf("auto --query 文献检索 = %q", out)
	}
	out, _ = f.must(t, "--query", "文献检索", "--encoding", "utf-8")
	if out != "docs/中文.md:1: 文献检索是研究的基础\n" {
		t.Fatalf("utf-8 --query 文献检索 = %q", out)
	}
	out, _ = f.must(t, "--query", "文献检索", "--encoding", "gb18030")
	if out != "gbk.txt:1: 中文文献检索\n" {
		t.Fatalf("gb18030 --query 文献检索 = %q", out)
	}

	// CRLF hit lines carry no CR; --show later verifies original CRLF is kept.
	out, _ = f.must(t, "--query", "研究")
	if out != "docs/中文.md:1: 文献检索是研究的基础\n" || strings.Contains(out, "\r") {
		t.Fatalf("CRLF hit output = %q", out)
	}
	// UTF-8 BOM is stripped from the first line only.
	out, _ = f.must(t, "--query", "BOM")
	if out != "utfbom.txt:1: BOM 开头\n" || strings.Contains(out, "\ufeff") {
		t.Fatalf("BOM query output = %q", out)
	}
}

func TestLensMaxHitsStillValidatesWholeArchive(t *testing.T) {
	f := lensTestDefaultFixture(t)
	full := 3
	for _, tc := range []struct {
		n         string
		wantHits  int
		truncated bool
	}{
		{"1", 1, true},
		{"2", 2, true},
		{"3", 3, false},
		{"0", full, false}, // 0 means unlimited
	} {
		out, _ := f.must(t, "--query", "alpha", "--max-hits", tc.n, "--json")
		var qj lensQueryJSON
		lensTestJSON(t, out, &qj)
		if len(qj.Hits) != tc.wantHits || qj.HitsTruncated != tc.truncated || qj.Truncated != tc.truncated {
			t.Fatalf("--max-hits %s: hits=%d hits_truncated=%v truncated=%v, want %d/%v", tc.n, len(qj.Hits), qj.HitsTruncated, qj.Truncated, tc.wantHits, tc.truncated)
		}
		// Even after the hit cap, the scan reaches the end: all candidate and
		// accepted files were examined and every matching file was counted.
		if qj.FilesScanned != 11 || qj.TextFiles != 10 || qj.FilesMatched != 2 {
			t.Fatalf("--max-hits %s did not scan whole archive: %+v", tc.n, qj)
		}
	}
	out, errb := f.must(t, "--query", "alpha", "--max-hits", "1")
	if out != "docs/guide.txt:1: Alpha Beta\n" {
		t.Fatalf("capped human output = %q", out)
	}
	if !strings.Contains(errb, "已完整扫描并验证整个归档") {
		t.Fatalf("capped human run did not note truncation on stderr: %q", errb)
	}
	out, errb = f.must(t, "--query", "alpha", "--max-hits", "3")
	if out != "docs/guide.txt:1: Alpha Beta\ndocs/guide.txt:2: second alpha line\ndocs/中文.md:2: 第二行 Alpha\n" || errb != "" {
		t.Fatalf("untruncated max-hits=3: stdout=%q stderr=%q", out, errb)
	}
}

func TestLensGB18030FourByteAndInvalidSequences(t *testing.T) {
	encoded, err := simplifiedchinese.GB18030.NewEncoder().Bytes([]byte("𠀀 文献检索\n"))
	if err != nil {
		t.Fatalf("GB18030 encode: %v", err)
	}
	f := lensTestNewFixture(t, map[string][]byte{
		"生僻字.txt":     encoded,
		"invalid.txt": {0xFF, 0xFE, 'x', '\n'},
	})
	out, errb := f.must(t, "--query", "𠀀")
	if out != "生僻字.txt:1: 𠀀 文献检索\n" || errb != "" {
		t.Fatalf("4-byte GB18030 query: stdout=%q stderr=%q", out, errb)
	}
	out, _ = f.must(t, "--show", "生僻字.txt")
	if out != "𠀀 文献检索\n" {
		t.Fatalf("4-byte GB18030 show = %q", out)
	}
	// The invalid-sequence file must be skipped, not decoded into a hit.
	out, _ = f.must(t, "--query", "x")
	if out != "" {
		t.Fatalf("invalid GB18030 bytes produced a hit: %q", out)
	}
	// Explicit UTF-8 does not fall back to GB18030.
	out, _ = f.must(t, "--query", "𠀀", "--encoding", "utf-8")
	if out != "" {
		t.Fatalf("utf-8 mode fell back to GB18030: %q", out)
	}
}

func TestLensLongLineLimitAndOutputBudget(t *testing.T) {
	files := map[string][]byte{
		"a_first.txt": []byte("alpha first\n"),
		"big.txt":     bytes.Repeat([]byte("padding-0123456789\n"), 8192),
		"long.txt":    []byte("0123456789 alpha TAIL\nshort alpha\n"),
		"other.txt":   []byte("alpha after long\n"),
		"tail.txt":    []byte("0123456789ABCDEFTAIL alpha\n"),
	}
	f := lensTestNewFixture(t, files)

	want := "a_first.txt:1: alpha first\n" +
		"long.txt:1: 0123456789 alpha …[line truncated]\n" +
		"long.txt:2: short alpha\n" +
		"other.txt:1: alpha after long\n"
	out, errb := f.must(t, "--query", "alpha", "--max-line-bytes", "16")
	if out != want || errb != "" {
		t.Fatalf("--max-line-bytes 16:\nstdout=%q\nwant=%q\nstderr=%q", out, want, errb)
	}
	out, _ = f.must(t, "--query", "alpha", "--max-line-bytes", "16", "--json")
	var qj lensQueryJSON
	lensTestJSON(t, out, &qj)
	if len(qj.Hits) != 4 || !qj.Truncated || qj.HitsTruncated {
		t.Fatalf("long-line JSON summary: %+v", qj)
	}
	if !qj.Hits[1].LineTruncated || len(qj.Hits[1].Text) != 16 || qj.Hits[1].Text != "0123456789 alpha" {
		t.Fatalf("long-line JSON hit = %+v", qj.Hits[1])
	}
	if qj.Hits[2].LineTruncated || qj.Hits[3].LineTruncated {
		t.Fatalf("short lines marked truncated: %+v", qj.Hits)
	}
	// Matching only looks at the retained prefix: TAIL in long.txt/tail.txt is
	// beyond 16 bytes and must not produce a hit.
	out, errb = f.must(t, "--query", "TAIL", "--max-line-bytes", "16")
	if out != "" || errb != "" {
		t.Fatalf("match beyond line limit: stdout=%q stderr=%q", out, errb)
	}
	out, _ = f.must(t, "--query", "alpha", "--max-line-bytes", "16", "--max-hits", "2", "--json")
	var hj lensQueryJSON
	lensTestJSON(t, out, &hj)
	if len(hj.Hits) != 2 || !hj.HitsTruncated || !hj.Truncated || !hj.Hits[1].LineTruncated {
		t.Fatalf("combined line/hit truncation JSON: %+v", hj)
	}

	// a_first.txt already produced a hit before the decompressed-tar budget is
	// exceeded in big.txt. Nothing may reach stdout in any mode.
	before := snapshotTree(t, f.env.dir)
	for _, args := range [][]string{
		{"--query", "alpha", "--max-output", "4K"},
		{"--query", "alpha", "--max-output", "4K", "--json"},
		{"--list", "--max-output", "4K"},
		{"--show", "a_first.txt", "--max-output", "4K"},
	} {
		code, out, errb := f.run(t, args...)
		if code != 7 {
			t.Fatalf("lens %v: exit %d want 7 (stdout=%q stderr=%q)", args, code, out, errb)
		}
		if out != "" {
			t.Fatalf("lens %v wrote stdout on budget failure: %q", args, out)
		}
	}
	after := snapshotTree(t, f.env.dir)
	if len(before) != len(after) {
		t.Fatalf("max-output failure changed directory file count: %d -> %d", len(before), len(after))
	}
	for p, h := range before {
		if after[p] != h {
			t.Fatalf("max-output failure changed %q", p)
		}
	}
	// A budget equal to the full decompressed tar stream is sufficient for a
	// successful query; this also shows the previous failures were the limit.
	code, out, errb := f.run(t, "--query", "alpha", "--max-output", "1M")
	wantFull := "a_first.txt:1: alpha first\n" +
		"long.txt:1: 0123456789 alpha TAIL\n" +
		"long.txt:2: short alpha\n" +
		"other.txt:1: alpha after long\n" +
		"tail.txt:1: 0123456789ABCDEFTAIL alpha\n"
	if code != 0 || out != wantFull || errb != "" {
		t.Fatalf("--max-output 1M should succeed: exit=%d stdout=%q want=%q stderr=%q", code, out, wantFull, errb)
	}
}

func TestLensUTF8TruncationKeepsRuneBoundary(t *testing.T) {
	f := lensTestNewFixture(t, map[string][]byte{
		"after.txt":    []byte("alpha\n"),
		"utf8long.txt": []byte("alpha " + strings.Repeat("汉", 10) + "\n"),
	})
	// The first 10 bytes are "alpha 汉" plus the first byte of the next rune.
	// The incomplete trailing rune is dropped, so auto stays UTF-8 and matches.
	want := "after.txt:1: alpha\nutf8long.txt:1: alpha 汉 …[line truncated]\n"
	for _, enc := range []string{"auto", "utf-8"} {
		out, errb := f.must(t, "--query", "alpha", "--max-line-bytes", "10", "--encoding", enc)
		if out != want || errb != "" {
			t.Fatalf("--encoding %s truncated UTF-8 line: stdout=%q want=%q stderr=%q", enc, out, want, errb)
		}
	}
	out, _ := f.must(t, "--query", "alpha", "--max-line-bytes", "10", "--json")
	var qj lensQueryJSON
	lensTestJSON(t, out, &qj)
	if len(qj.Hits) != 2 || !qj.Hits[1].LineTruncated || qj.Hits[1].Text != "alpha 汉" || !qj.Truncated {
		t.Fatalf("truncated UTF-8 JSON: %+v", qj)
	}
}

func TestLensShowTargetsEncodingsAndJSON(t *testing.T) {
	f := lensTestDefaultFixture(t)
	beforePaths := lensTestTreePaths(t, f.env.dir)
	beforeFiles := snapshotTree(t, f.env.dir)

	for _, tc := range []struct{ name, want string }{
		{"docs/guide.txt", string(f.files["docs/guide.txt"])},
		{"docs/中文.md", string(f.files["docs/中文.md"])},
		{"gbk.txt", "中文文献检索\nGBK第二行\n"},
		{"mixed.txt", "UTF-8 第一行\nGBK 第二行\n"},
		{"utfbom.txt", "BOM 开头\n第二条\n"},
		{"data/empty.txt", ""},
	} {
		out, errb := f.must(t, "--show", tc.name)
		if out != tc.want || errb != "" {
			t.Fatalf("--show %s: stdout=%q want=%q stderr=%q", tc.name, out, tc.want, errb)
		}
	}
	// CRLF and lone-CR bytes inside text are preserved in --show output.
	if v := f.files["docs/中文.md"]; !strings.Contains(string(v), "\r\n") {
		t.Fatalf("fixture lost its CRLF bytes")
	}
	out, _ := f.must(t, "--show", "docs/guide.txt", "--json")
	var sj lensShowJSON
	lensTestJSON(t, out, &sj)
	if sj.Archive != f.archive || sj.Mode != "show" || sj.Path != "docs/guide.txt" ||
		sj.Encoding != "auto" || sj.Size != len(f.files["docs/guide.txt"]) || sj.Content != string(f.files["docs/guide.txt"]) {
		t.Fatalf("unexpected show JSON: %+v", sj)
	}
	out, _ = f.must(t, "--show", "data/empty.txt", "--json")
	var ej lensShowJSON
	lensTestJSON(t, out, &ej)
	if ej.Content != "" || ej.Size != 0 || ej.Path != "data/empty.txt" {
		t.Fatalf("empty show JSON: %+v", ej)
	}

	// Selector normalization is archive-namespace only: slashes, /./, //,
	// backslashes and Unicode NFC all normalize before the exact match.
	wantGuide := string(f.files["docs/guide.txt"])
	for _, sel := range []string{"./docs//guide.txt", `docs\guide.txt`, "docs/guide.txt/", norm.NFD.String("docs/中文.md")} {
		want := wantGuide
		if strings.HasSuffix(sel, ".md") {
			want = string(f.files["docs/中文.md"])
		}
		out, errb := f.must(t, "--show", sel)
		if out != want || errb != "" {
			t.Fatalf("normalized --show %q: stdout=%q want=%q stderr=%q", sel, out, want, errb)
		}
	}

	for _, sel := range []string{
		"docs/missing.txt", "binary.dat", "fake.txt", "notes.xyz", "docs",
		"../docs/guide.txt", "/docs/guide.txt",
	} {
		code, out, _ := f.run(t, "--show", sel)
		if code != 4 || out != "" {
			t.Fatalf("--show %q: exit=%d stdout=%q, want 4 and empty stdout", sel, code, out)
		}
	}
	// --all-text explicitly selects notes.xyz; binary.dat and fake.txt remain
	// non-text because of their bytes.
	out, _ = f.must(t, "--show", "notes.xyz", "--all-text")
	if out != "unlisted by default\n" {
		t.Fatalf("--show notes.xyz --all-text = %q", out)
	}
	code, out, _ := f.run(t, "--show", "binary.dat", "--all-text")
	if code != 4 || out != "" {
		t.Fatalf("--show binary.dat --all-text: exit=%d stdout=%q", code, out)
	}

	// --max-show-bytes bounds both the raw tar member and decoded UTF-8.
	raw := len(f.files["docs/中文.md"])
	if out, _ = f.must(t, "--show", "docs/中文.md", "--max-show-bytes", strconv.Itoa(raw)); out != string(f.files["docs/中文.md"]) {
		t.Fatalf("--show at exact max-show-bytes failed: %q", out)
	}
	code, out, _ = f.run(t, "--show", "docs/中文.md", "--max-show-bytes", strconv.Itoa(raw-1))
	if code != 7 || out != "" {
		t.Fatalf("--show over raw limit: exit=%d stdout=%q, want 7/empty", code, out)
	}
	decodedGBK := len("中文文献检索\nGBK第二行\n")
	rawGBK := len(f.files["gbk.txt"])
	if rawGBK <= decodedGBK-1 {
		// The limit admits the raw GBK bytes but not their UTF-8 expansion.
		code, out, _ = f.run(t, "--show", "gbk.txt", "--max-show-bytes", strconv.Itoa(decodedGBK-1))
		if code != 7 || out != "" {
			t.Fatalf("--show over decoded limit (raw=%d limit=%d): exit=%d stdout=%q", rawGBK, decodedGBK-1, code, out)
		}
	} else {
		t.Fatalf("fixture changed: raw GBK (%d) is not below decoded UTF-8-1 (%d)", rawGBK, decodedGBK-1)
	}

	// No lens invocation may create files, extraction directories or alter the
	// archive/source inputs.
	lensTestRequireSameStrings(t, "tree paths after lens", beforePaths, lensTestTreePaths(t, f.env.dir))
	afterFiles := snapshotTree(t, f.env.dir)
	if len(beforeFiles) != len(afterFiles) {
		t.Fatalf("lens changed file count in work directory")
	}
	for p, h := range beforeFiles {
		if afterFiles[p] != h {
			t.Fatalf("lens changed input/work file %q", p)
		}
	}
}

func TestLensAuthenticationFailuresProduceNoStdout(t *testing.T) {
	f := lensTestDefaultFixture(t)
	orig, err := os.ReadFile(f.archive)
	if err != nil {
		t.Fatal(err)
	}
	origHash := snapshotTree(t, f.env.dir)[filepath.Base(f.archive)]

	flip := func(pos int) []byte {
		b := append([]byte(nil), orig...)
		b[pos] ^= 0x01
		return b
	}
	middle := len(orig) / 2
	beforeFooter := len(orig) - 100
	if middle <= 0 || beforeFooter <= 0 || beforeFooter >= len(orig)-56 || middle >= len(orig)-56 {
		t.Fatalf("archive too small for tamper positions: len=%d", len(orig))
	}
	tampers := []struct {
		name string
		data []byte
	}{
		{"footer-last-byte", flip(len(orig) - 1)},
		{"footer-tag-region", flip(len(orig) - 12)},
		{"middle-record", flip(middle)},
		{"pre-footer-record", flip(beforeFooter)},
	}
	modes := [][]string{
		{"--query", "alpha"},
		{"--query", "alpha", "--max-hits", "1"},
		{"--query", "alpha", "--json"},
		{"--list"},
		{"--show", "docs/guide.txt"},
		{"--show", "docs/guide.txt", "--json"},
	}
	for _, tp := range tampers {
		badPath := filepath.Join(f.env.dir, "tampered-"+tp.name+".ctar")
		if err := os.WriteFile(badPath, tp.data, 0600); err != nil {
			t.Fatal(err)
		}
		for _, extra := range modes {
			args := append([]string{"lens", badPath, "--vault", f.env.vault, "--passphrase-file", f.env.passFile}, extra...)
			code, out, errb := runCTZIP(args...)
			if code != 3 {
				t.Fatalf("tamper %s %v: exit %d want 3 (stdout=%q stderr=%q)", tp.name, extra, code, out, errb)
			}
			if out != "" {
				t.Fatalf("tamper %s %v leaked stdout: %q", tp.name, extra, out)
			}
			for _, secret := range []string{"Alpha Beta", "second alpha line", "第二行 Alpha", "文献检索是研究的基础"} {
				if strings.Contains(errb, secret) {
					t.Fatalf("tamper %s %v leaked plaintext in stderr: %q", tp.name, extra, errb)
				}
			}
		}
		// The authentic footer is after all plaintext; a truncation must also
		// fail before any buffered result is written.
		truncPath := filepath.Join(f.env.dir, "truncated-"+tp.name+".ctar")
		if err := os.WriteFile(truncPath, tp.data[:len(tp.data)-1], 0600); err != nil {
			t.Fatal(err)
		}
		code, out, _ := runCTZIP("lens", truncPath, "--vault", f.env.vault, "--passphrase-file", f.env.passFile, "--query", "alpha")
		if code == 0 || out != "" {
			t.Fatalf("truncated tamper %s: exit=%d stdout=%q", tp.name, code, out)
		}
	}

	// A trailing byte after the authentic archive is rejected and emits nothing.
	trailPath := filepath.Join(f.env.dir, "trailing.ctar")
	if err := os.WriteFile(trailPath, append(append([]byte(nil), orig...), 0), 0600); err != nil {
		t.Fatal(err)
	}
	code, out, _ := runCTZIP("lens", trailPath, "--vault", f.env.vault, "--passphrase-file", f.env.passFile, "--query", "alpha")
	if code == 0 || out != "" {
		t.Fatalf("trailing byte after archive: exit=%d stdout=%q", code, out)
	}

	// The original archive and work tree are untouched by all tamper attempts.
	after, err := os.ReadFile(f.archive)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(orig, after) || snapshotTree(t, f.env.dir)[filepath.Base(f.archive)] != origHash {
		t.Fatalf("original archive changed during tamper tests")
	}
}

func TestLensErrorsUsageCredentialsAndFormats(t *testing.T) {
	f := lensTestDefaultFixture(t)
	valid := f.argv("--query", "alpha")

	// Usage errors: exit 2, always with empty stdout.
	usageArgs := [][]string{
		{"lens", f.archive, "--vault", f.env.vault, "--passphrase-file", f.env.passFile}, // missing mode
		append(append([]string(nil), valid...), "--list"),                                // two modes
		append(append([]string(nil), valid...), "--show", "docs/guide.txt"),
		{"lens", f.archive, "--vault", f.env.vault, "--passphrase-file", f.env.passFile, "--query", ""},
		{"lens", f.archive, "--vault", f.env.vault, "--passphrase-file", f.env.passFile, "--list", "--regex"},
		{"lens", f.archive, "--vault", f.env.vault, "--passphrase-file", f.env.passFile, "--list", "--case-sensitive"},
		{"lens", f.archive, "--vault", f.env.vault, "--passphrase-file", f.env.passFile, "--list", "--max-hits", "1"},
		{"lens", f.archive, "--vault", f.env.vault, "--passphrase-file", f.env.passFile, "--query", "x", "--max-show-bytes", "10"},
		{"lens", f.archive, "--vault", f.env.vault, "--passphrase-file", f.env.passFile, "--list", "--all-text", "--extensions", ".txt"},
		{"lens", f.archive, "--vault", f.env.vault, "--passphrase-file", f.env.passFile, "--list", "--extensions", ".txt", "--ext", ".md"},
		{"lens", f.archive, "--vault", f.env.vault, "--passphrase-file", f.env.passFile, "--list", "--encoding", "latin-1"},
		{"lens", f.archive, "--vault", f.env.vault, "--passphrase-file", f.env.passFile, "--query", "x", "--max-hits", "-1"},
		{"lens", f.archive, "--vault", f.env.vault, "--passphrase-file", f.env.passFile, "--query", "x", "--max-hits", "abc"},
		{"lens", f.archive, "--vault", f.env.vault, "--passphrase-file", f.env.passFile, "--query", "x", "--max-hits", "1000001"},
		{"lens", f.archive, "--vault", f.env.vault, "--passphrase-file", f.env.passFile, "--query", "x", "--max-line-bytes", "0"},
		{"lens", f.archive, "--vault", f.env.vault, "--passphrase-file", f.env.passFile, "--query", "x", "--max-line-bytes", "65MiB"},
		{"lens", f.archive, "--vault", f.env.vault, "--passphrase-file", f.env.passFile, "--show", "docs/guide.txt", "--max-show-bytes", "2GiB"},
		{"lens", f.archive, "--vault", f.env.vault, "--passphrase-file", f.env.passFile, "--query", "x", "--max-output", "0"},
		{"lens", f.archive, "--vault", f.env.vault, "--passphrase-file", f.env.passFile, "--list", "--extensions", "bad*ext"},
		{"lens", f.archive, "--vault", f.env.vault, "--passphrase-file", f.env.passFile, "--list", "--extensions", ".txt,"},
		{"lens", f.archive, "--vault", f.env.vault, "--passphrase-file", f.env.passFile, "--query", "x", "--unknown"},
		{"lens", "--vault", f.env.vault, "--passphrase-file", f.env.passFile, "--list"}, // missing archive
		{"lens", "-i", f.archive, f.archive, "--vault", f.env.vault, "--passphrase-file", f.env.passFile, "--list"},
	}
	for _, args := range usageArgs {
		code, out, errb := runCTZIP(args...)
		if code != 2 || out != "" || errb == "" {
			t.Fatalf("usage case %v: exit=%d stdout=%q stderr=%q", args, code, out, errb)
		}
	}
	// Bad RE2 pattern is a usage error (exit 2) and emits no hits.
	code, out, errb := f.run(t, "--query", "(", "--regex")
	if code != 2 || out != "" || !strings.Contains(errb, "正则") {
		t.Fatalf("bad regex: exit=%d stdout=%q stderr=%q", code, out, errb)
	}
	// Missing --vault.
	code, out, _ = runCTZIP("lens", f.archive, "--passphrase-file", f.env.passFile, "--list")
	if code != 2 || out != "" {
		t.Fatalf("missing --vault: exit=%d stdout=%q", code, out)
	}
	// --help/version/help lens do not need credentials.
	code, out, _ = runCTZIP("lens", "--help")
	if code != 0 || !strings.Contains(out, "用法: ctzip lens") {
		t.Fatalf("lens --help: exit=%d out=%q", code, out)
	}
	code, out, _ = runCTZIP("help", "lens")
	if code != 0 || !strings.Contains(out, "--max-line-bytes") {
		t.Fatalf("help lens: exit=%d out=%q", code, out)
	}
	code, out, _ = runCTZIP("--version")
	if code != 0 || strings.TrimSpace(out) != "ctzip 0.5.0-lens" {
		t.Fatalf("--version = %q", out)
	}
	code, out, _ = runCTZIP("--help")
	if code != 0 || !strings.Contains(out, "ctzip lens") {
		t.Fatalf("main help does not mention lens")
	}

	// I/O: missing archive and missing vault use the existing I/O class (5).
	code, out, _ = runCTZIP("lens", filepath.Join(f.env.dir, "no-such.ctar"), "--vault", f.env.vault, "--passphrase-file", f.env.passFile, "--list")
	if code != 5 || out != "" {
		t.Fatalf("missing archive: exit=%d stdout=%q", code, out)
	}
	code, out, _ = runCTZIP("lens", f.archive, "--vault", filepath.Join(f.env.dir, "no-such.avlt"), "--passphrase-file", f.env.passFile, "--list")
	if code != 5 || out != "" {
		t.Fatalf("missing vault: exit=%d stdout=%q", code, out)
	}

	// Wrong Vault passphrase and a different (valid) Vault are authentication
	// failures (3), not format errors, and never leak content.
	wrongPass := filepath.Join(f.env.dir, "wrong-pass.txt")
	if err := os.WriteFile(wrongPass, []byte("definitely the wrong vault passphrase\n"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, extra := range [][]string{{"--query", "alpha"}, {"--list"}, {"--show", "docs/guide.txt"}, {"--query", "alpha", "--json"}} {
		args := append([]string{"lens", f.archive, "--vault", f.env.vault, "--passphrase-file", wrongPass}, extra...)
		code, out, errb = runCTZIP(args...)
		if code != 3 || out != "" {
			t.Fatalf("wrong passphrase %v: exit=%d stdout=%q stderr=%q", extra, code, out, errb)
		}
		if strings.Contains(errb, "Alpha Beta") || strings.Contains(errb, "第二行") {
			t.Fatalf("wrong passphrase leaked content: %q", errb)
		}
	}
	other := newTestEnv(t, t.TempDir(), "another vault passphrase entirely")
	code, out, _ = runCTZIP("lens", f.archive, "--vault", other.vault, "--passphrase-file", other.passFile, "--query", "alpha")
	if code != 3 || out != "" {
		t.Fatalf("wrong vault: exit=%d stdout=%q", code, out)
	}

	// Non-ctar structures: plain bytes and a valid tar are both rejections (4).
	junk := filepath.Join(f.env.dir, "junk.ctar")
	if err := os.WriteFile(junk, []byte("this is not an ARGSEAL3 archive, just text\n"), 0600); err != nil {
		t.Fatal(err)
	}
	code, out, _ = runCTZIP("lens", junk, "--vault", f.env.vault, "--passphrase-file", f.env.passFile, "--query", "text")
	if code != 4 || out != "" {
		t.Fatalf("non-ctar junk: exit=%d stdout=%q", code, out)
	}
	tarPath := filepath.Join(f.env.dir, "plain.tar")
	writeTestTar(t, tarPath, f.source)
	code, out, _ = runCTZIP("lens", tarPath, "--vault", f.env.vault, "--passphrase-file", f.env.passFile, "--list")
	if code != 4 || out != "" {
		t.Fatalf("plain tar passed to lens: exit=%d stdout=%q", code, out)
	}

	// A real archive renamed to an unrelated suffix is still recognized by its
	// structure; lens never uses the suffix to select a parser.
	renamed := filepath.Join(f.env.dir, "renamed.zip")
	b, err := os.ReadFile(f.archive)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(renamed, b, 0600); err != nil {
		t.Fatal(err)
	}
	out, _ = runCTZIPMust(t, "lens", renamed, "--vault", f.env.vault, "--passphrase-file", f.env.passFile, "--query", "Alpha")
	if !strings.HasPrefix(out, "docs/guide.txt:1: Alpha Beta\n") {
		t.Fatalf("structurally valid renamed ctar did not work: %q", out)
	}
}

func runCTZIPMust(t *testing.T, args ...string) (string, string) {
	t.Helper()
	code, out, errb := runCTZIP(args...)
	if code != 0 {
		t.Fatalf("ctzip %v: exit=%d stdout=%q stderr=%q", args, code, out, errb)
	}
	return out, errb
}

type lensTestTarEntry struct {
	Name     string
	Body     []byte
	Typeflag byte
	Linkname string
	PAX      map[string]string
}

func lensTestMakeTar(t *testing.T, entries ...lensTestTarEntry) []byte {
	t.Helper()
	var b bytes.Buffer
	tw := tar.NewWriter(&b)
	for _, e := range entries {
		tf := e.Typeflag
		if tf == 0 {
			tf = tar.TypeReg
		}
		h := &tar.Header{Name: e.Name, Mode: 0600, Size: int64(len(e.Body)), Typeflag: tf, Linkname: e.Linkname, PAXRecords: e.PAX}
		if tf == tar.TypeDir {
			h.Mode = 0700
			h.Size = 0
		}
		if err := tw.WriteHeader(h); err != nil {
			t.Fatalf("tar header %q: %v", e.Name, err)
		}
		if len(e.Body) > 0 {
			if _, err := tw.Write(e.Body); err != nil {
				t.Fatalf("tar body %q: %v", e.Name, err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatalf("close tar: %v", err)
	}
	return b.Bytes()
}

func lensTestRawCTP1(rawTar []byte) []byte {
	out := make([]byte, 0, 10+len(rawTar))
	out = append(out, 'C', 'T', 'P', '1', 1, 0, 0, 0, 0, 0) // v1, raw tar codec=0, flags/reserved zero
	return append(out, rawTar...)
}

func lensTestRawOptions(query string) *lensOptions {
	return &lensOptions{
		mode: "query", query: query, encoding: "auto", maxHits: 1000,
		maxLineBytes: 1 << 20, maxShowBytes: 1 << 20, maxOutput: 8 << 30,
		exts: map[string]bool{".txt": true},
	}
}

func TestLensTarRulesRejectUnsafeNamesAndTrailingData(t *testing.T) {
	good := lensTestMakeTar(t,
		lensTestTarEntry{Name: "sub/", Typeflag: tar.TypeDir},
		lensTestTarEntry{Name: "sub/a.txt", Body: []byte("needle here\n")},
		lensTestTarEntry{Name: "other.bin", Body: []byte{0, 1, 2, 3}},
	)
	res, err := lensScanTar(bytes.NewReader(lensTestRawCTP1(good)), lensTestRawOptions("needle"), nil, "needle")
	if err != nil {
		t.Fatalf("valid raw-tar CTP1 stream: %v", err)
	}
	if len(res.hits) != 1 || res.hits[0].Path != "sub/a.txt" || res.hits[0].Line != 1 || res.hits[0].Text != "needle here" {
		t.Fatalf("raw-tar lens result: %+v", res.hits)
	}
	if res.filesScanned != 1 || res.textFiles != 1 || res.filesMatched != 1 {
		t.Fatalf("raw-tar counts: %+v", res)
	}

	unsafe := []struct {
		name string
		tar  []byte
		want error
	}{
		{"dot-dot traversal", lensTestMakeTar(t, lensTestTarEntry{Name: "../evil.txt", Body: []byte("needle\n")}), argoseal.ErrUnsafeArchive},
		{"nested traversal", lensTestMakeTar(t, lensTestTarEntry{Name: "a/../../evil.txt", Body: []byte("needle\n")}), argoseal.ErrUnsafeArchive},
		{"absolute", lensTestMakeTar(t, lensTestTarEntry{Name: "/abs.txt", Body: []byte("needle\n")}), argoseal.ErrUnsafeArchive},
		{"backslash", lensTestMakeTar(t, lensTestTarEntry{Name: `dir\evil.txt`, Body: []byte("needle\n")}), argoseal.ErrUnsafeArchive},
		{"colon", lensTestMakeTar(t, lensTestTarEntry{Name: "C:evil.txt", Body: []byte("needle\n")}), argoseal.ErrUnsafeArchive},
		{"symlink", lensTestMakeTar(t, lensTestTarEntry{Name: "link.txt", Typeflag: tar.TypeSymlink, Linkname: "target.txt"}), argoseal.ErrUnsafeArchive},
		{"hardlink", lensTestMakeTar(t, lensTestTarEntry{Name: "hard.txt", Typeflag: tar.TypeLink, Linkname: "a.txt"}), argoseal.ErrUnsafeArchive},
		{"duplicate name", lensTestMakeTar(t,
			lensTestTarEntry{Name: "dup.txt", Body: []byte("needle\n")},
			lensTestTarEntry{Name: "dup.txt", Body: []byte("needle again\n")}), argoseal.ErrArchiveCollision},
		{"case-fold collision", lensTestMakeTar(t,
			lensTestTarEntry{Name: "Readme.txt", Body: []byte("needle\n")},
			lensTestTarEntry{Name: "readme.txt", Body: []byte("needle\n")}), argoseal.ErrArchiveCollision},
		{"file used as directory", lensTestMakeTar(t,
			lensTestTarEntry{Name: "a.txt", Body: []byte("needle\n")},
			lensTestTarEntry{Name: "a.txt/b.txt", Body: []byte("needle\n")}), argoseal.ErrArchiveCollision},
		{"pax xattr", lensTestMakeTar(t, lensTestTarEntry{Name: "x.txt", Body: []byte("needle\n"), PAX: map[string]string{"SCHILY.xattr.user.test": "v"}}), argoseal.ErrUnsafeArchive},
		{"tar trailing zeros", append(append([]byte(nil), good...), make([]byte, 512)...), argoseal.ErrTrailingData},
	}
	for _, tc := range unsafe {
		_, err := lensScanTar(bytes.NewReader(lensTestRawCTP1(tc.tar)), lensTestRawOptions("needle"), nil, "needle")
		if err == nil || !errors.Is(err, tc.want) {
			t.Fatalf("%s: err=%v, want errors.Is(%v)", tc.name, err, tc.want)
		}
	}
	// Decompressed tar budget is enforced even for a raw (codec 0) payload.
	opt := lensTestRawOptions("needle")
	opt.maxOutput = 10
	if _, err := lensScanTar(bytes.NewReader(lensTestRawCTP1(good)), opt, nil, "needle"); !errors.Is(err, argoseal.ErrResourceLimit) {
		t.Fatalf("raw tar budget: err=%v, want ErrResourceLimit", err)
	}
	// Malformed / truncated CTP1 and tar structures are format errors.
	if _, err := lensScanTar(bytes.NewReader([]byte("CTP1")), lensTestRawOptions("needle"), nil, "needle"); !errors.Is(err, argoseal.ErrFormat) {
		t.Fatalf("short CTP1 header: err=%v", err)
	}
	if _, err := lensScanTar(bytes.NewReader(lensTestRawCTP1(good[:len(good)-700])), lensTestRawOptions("needle"), nil, "needle"); err == nil || !errors.Is(err, argoseal.ErrFormat) {
		t.Fatalf("truncated raw tar: err=%v, want ErrFormat", err)
	}
}
