package cantong

import (
	"archive/tar"
	"path/filepath"
	"testing"

	"argoseal"
)

// TestMaliciousAndNonConformingTarEntries feeds authenticated A2-S opaque
// archives whose payloads are xz-compressed, deliberately hostile tar streams.
// Each case must be rejected; unsafe types/names/collisions leave exit code 6
// (policy), while a header Go's tar reader refuses outright (empty name) is a
// format error (exit 4). No case may create the destination or staging debris.
func TestMaliciousAndNonConformingTarEntries(t *testing.T) {
	dir := t.TempDir()
	tv := newTestVault(t, dir, "alice", testPass)

	cases := []struct {
		name  string
		entry []testTarEntry
		want  int
	}{
		{"dotdot-path", []testTarEntry{{name: "../escape.txt", typeflag: tar.TypeReg, body: []byte("escape")}}, 6},
		{"deep-dotdot-path", []testTarEntry{{name: "a/../../b.txt", typeflag: tar.TypeReg, body: []byte("escape")}}, 6},
		{"absolute-path", []testTarEntry{{name: "/abs.txt", typeflag: tar.TypeReg, body: []byte("absolute")}}, 6},
		{"dot-segment", []testTarEntry{{name: "a/./b.txt", typeflag: tar.TypeReg, body: []byte("dot")}}, 6},
		{"double-slash", []testTarEntry{{name: "a//b.txt", typeflag: tar.TypeReg, body: []byte("empty segment")}}, 6},
		{"backslash-separator", []testTarEntry{{name: `back\slash.txt`, typeflag: tar.TypeReg, body: []byte("x")}}, 6},
		{"colon-drive-like", []testTarEntry{{name: "C:evil.txt", typeflag: tar.TypeReg, body: []byte("x")}}, 6},
		{"windows-reserved-name", []testTarEntry{{name: "CON.txt", typeflag: tar.TypeReg, body: []byte("x")}}, 6},
		{"windows-reserved-nested", []testTarEntry{{name: "sub/nul", typeflag: tar.TypeReg, body: []byte("x")}}, 6},
		{"segment-trailing-space", []testTarEntry{{name: "dir /file.txt", typeflag: tar.TypeReg, body: []byte("x")}}, 6},
		{"segment-trailing-dot", []testTarEntry{{name: "dir./file.txt", typeflag: tar.TypeReg, body: []byte("x")}}, 6},
		{"symlink", []testTarEntry{{name: "link", typeflag: tar.TypeSymlink, linkname: "../outside"}}, 6},
		{"hardlink", []testTarEntry{{name: "hard", typeflag: tar.TypeLink, linkname: "a.txt"}}, 6},
		{"fifo", []testTarEntry{{name: "pipe", typeflag: tar.TypeFifo}}, 6},
		{"character-device", []testTarEntry{{name: "chardev", typeflag: tar.TypeChar}}, 6},
		{"block-device", []testTarEntry{{name: "blockdev", typeflag: tar.TypeBlock}}, 6},
		{"duplicate-file", []testTarEntry{
			{name: "dup.txt", typeflag: tar.TypeReg, body: []byte("one")},
			{name: "dup.txt", typeflag: tar.TypeReg, body: []byte("two")},
		}, 6},
		{"case-fold-collision", []testTarEntry{
			{name: "Case.txt", typeflag: tar.TypeReg, body: []byte("one")},
			{name: "case.txt", typeflag: tar.TypeReg, body: []byte("two")},
		}, 6},
		{"file-dir-collision-dir-last", []testTarEntry{
			{name: "x", typeflag: tar.TypeReg, body: []byte("file")},
			{name: "x/", typeflag: tar.TypeDir},
		}, 6},
		{"file-dir-collision-file-last", []testTarEntry{
			{name: "y", typeflag: tar.TypeDir},
			{name: "y", typeflag: tar.TypeReg, body: []byte("file")},
		}, 6},
		{"implicit-parent-is-a-file", []testTarEntry{
			{name: "z", typeflag: tar.TypeReg, body: []byte("file")},
			{name: "z/child.txt", typeflag: tar.TypeReg, body: []byte("child")},
		}, 6},
		{"duplicate-directory", []testTarEntry{
			{name: "d", typeflag: tar.TypeDir},
			{name: "d", typeflag: tar.TypeDir},
		}, 6},
		{"parent-after-child", []testTarEntry{
			{name: "p/child.txt", typeflag: tar.TypeReg, body: []byte("child")},
			{name: "p", typeflag: tar.TypeDir},
		}, 6},
		{"non-nfc-name", []testTarEntry{
			{name: "e\u0301.txt", typeflag: tar.TypeReg, body: []byte("decomposed")},
		}, 6},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tarBytes := buildTestTar(t, tc.entry)
			arc := filepath.Join(dir, tc.name+".ctar")
			sealTarXZ(t, arc, tarBytes, []*argoseal.RecipientPublic{tv.recipient})
			out := filepath.Join(dir, tc.name+".out")
			res := requireExit(t, tc.want, "unpack", "-i", arc, "-o", out, "--vault", tv.vaultPath, "--passphrase-file", tv.passPath)
			if res.stderr == "" {
				t.Errorf("rejection printed no diagnostic")
			}
			assertPathAbsent(t, out)
			assertNoStaging(t, dir)
		})
	}

	t.Run("empty-name-raw-ustar-header", func(t *testing.T) {
		arc := filepath.Join(dir, "empty-name.ctar")
		sealTarXZ(t, arc, rawUstarFileTar(t, ""), []*argoseal.RecipientPublic{tv.recipient})
		out := filepath.Join(dir, "empty-name.out")
		res := runCLI(t, "unpack", "-i", arc, "-o", out, "--vault", tv.vaultPath, "--passphrase-file", tv.passPath)
		if res.code != 4 && res.code != 6 {
			t.Fatalf("empty-name tar: exit %d, want rejection (4 or 6)\nstderr: %s", res.code, res.stderr)
		}
		assertPathAbsent(t, out)
		assertNoStaging(t, dir)
	})

	t.Run("regular-file-with-trailing-slash-raw-ustar-header", func(t *testing.T) {
		// archive/tar's Writer refuses this combination; craft it by hand. A
		// non-directory entry name ending in '/' must be rejected.
		arc := filepath.Join(dir, "reg-trailing-slash.ctar")
		sealTarXZ(t, arc, rawUstarFileTar(t, "a/b/"), []*argoseal.RecipientPublic{tv.recipient})
		out := filepath.Join(dir, "reg-trailing-slash.out")
		requireExit(t, 6, "unpack", "-i", arc, "-o", out, "--vault", tv.vaultPath, "--passphrase-file", tv.passPath)
		assertPathAbsent(t, out)
		assertNoStaging(t, dir)
	})
}
