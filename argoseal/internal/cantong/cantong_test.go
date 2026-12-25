package cantong

import (
	"archive/tar"
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"argoseal"
)

func TestVersionHelpAndUsage(t *testing.T) {
	t.Parallel()
	if res := requireExit(t, 0, "version"); res.stdout != "cantong "+cantongVersion+"\n" {
		t.Fatalf("version output = %q", res.stdout)
	}
	if res := requireExit(t, 0, "--version"); res.stdout != "cantong "+cantongVersion+"\n" {
		t.Fatalf("--version output = %q", res.stdout)
	}
	if res := requireExit(t, 0, "--help"); !strings.Contains(res.stdout, "cantong pack") || !strings.Contains(res.stdout, "cantong unpack") {
		t.Fatalf("main help missing commands:\n%s", res.stdout)
	}
	if res := requireExit(t, 0, "help", "pack"); !strings.Contains(res.stdout, "--level") {
		t.Fatalf("pack help missing --level:\n%s", res.stdout)
	}
	if res := requireExit(t, 0, "unpack", "--help"); !strings.Contains(res.stdout, "--max-output") {
		t.Fatalf("unpack help missing --max-output:\n%s", res.stdout)
	}
	cases := []struct {
		name string
		args []string
		want int
	}{
		{"no-args", nil, 2},
		{"unknown-command", []string{"bogus"}, 2},
		{"pack-unknown-flag", []string{"pack", "--bogus", "x"}, 2},
		{"pack-missing-output", []string{"pack", "--to", "r", "src"}, 2},
		{"pack-missing-to", []string{"pack", "-o", "out", "src"}, 2},
		{"pack-extra-positional", []string{"pack", "--to", "r", "-o", "out", "a", "b"}, 2},
		{"pack-output-flag-repeated", []string{"pack", "--to", "r", "-o", "one", "-o", "two", "src"}, 2},
		{"pack-level-not-a-number", []string{"pack", "--to", "r", "-o", "out", "--level", "high", "src"}, 2},
		{"pack-level-zero", []string{"pack", "--to", "r", "-o", "out", "--level", "0", "src"}, 2},
		{"pack-level-ten", []string{"pack", "--to", "r", "-o", "out", "--level", "10", "src"}, 2},
		{"pack-empty-level", []string{"pack", "--to", "r", "-o", "out", "--level=", "src"}, 2},
		{"pack-dashdir", []string{"pack", "--to", "r", "-o", "out", "-"}, 2},
		{"unpack-missing-input", []string{"unpack", "-o", "out", "--vault", "v"}, 2},
		{"unpack-missing-output", []string{"unpack", "-i", "a", "--vault", "v"}, 2},
		{"unpack-missing-vault", []string{"unpack", "-i", "a", "-o", "out"}, 2},
		{"unpack-positional", []string{"unpack", "-i", "a", "-o", "out", "--vault", "v", "extra"}, 2},
		{"unpack-bad-max-output-zero", []string{"unpack", "-i", "a", "-o", "out", "--vault", "v", "--max-output", "0"}, 2},
		{"unpack-bad-max-output-fraction", []string{"unpack", "-i", "a", "-o", "out", "--vault", "v", "--max-output", "1.5G"}, 2},
		{"unpack-bad-max-output-negative", []string{"unpack", "-i", "a", "-o", "out", "--vault", "v", "--max-output", "-5"}, 2},
		{"unpack-unknown-flag", []string{"unpack", "-i", "a", "-o", "out", "--vault", "v", "--force"}, 2},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			requireExit(t, tc.want, tc.args...)
		})
	}
}

func TestPackUnpackRoundTripAndDeterminism(t *testing.T) {
	dir := t.TempDir()
	tv := newTestVault(t, dir, "alice", testPass)
	src := filepath.Join(dir, "input tree")
	snap := makeSourceTree(t, src)
	archive := filepath.Join(dir, "roundtrip.ctar")

	res := mustCLI(t, "pack", "--to", tv.recipientPath, "-o", archive, src)
	if res.stdout != "" || res.stderr != "" {
		t.Fatalf("successful pack printed output: stdout=%q stderr=%q", res.stdout, res.stderr)
	}
	assertNoStaging(t, dir)

	// The outer container must be exactly an A2-S opaque payload.
	f, err := os.Open(archive)
	if err != nil {
		t.Fatalf("open archive: %v", err)
	}
	hdr, err := argoseal.A2Inspect(f, nil)
	_ = f.Close()
	if err != nil {
		t.Fatalf("A2Inspect: %v", err)
	}
	if hdr.Version != 3 || hdr.Suite != argoseal.A2SuiteStable || hdr.PayloadKind != 1 || hdr.TransformID != 0 || hdr.SlotCount != 1 {
		t.Fatalf("unexpected A2 header: %+v", *hdr)
	}

	payload := openA2Payload(t, archive, tv.vaultPath, testPass)
	wantCTP1 := []byte{'C', 'T', 'P', '1', 1, ctp1CodecXZ, 0, 0, 0, 0}
	if len(payload) <= ctp1HeaderSize || !bytes.Equal(payload[:ctp1HeaderSize], wantCTP1) {
		t.Fatalf("A2 payload does not start with the canonical 10-byte CTP1/xz header: % x", payload[:min(len(payload), 12)])
	}
	xzMagic := []byte{0xFD, 0x37, 0x7A, 0x58, 0x5A, 0x00}
	if !bytes.HasPrefix(payload[ctp1HeaderSize:], xzMagic) {
		t.Fatalf("bytes after the CTP1 header do not start with the xz magic: % x", payload[ctp1HeaderSize:min(len(payload), ctp1HeaderSize+8)])
	}
	tarBytes := decodeCTP1Tar(t, payload)
	headers := parseTarHeaders(t, tarBytes)

	wantNames := []string{
		"données", "données/résumé.txt", "données/αβ", "données/αβ/notes.txt",
		"empty-dir", "empty.bin", "hello.txt",
		"nested", "nested/deep", "nested/deep/empty.txt", "nested/deep/数据-α.txt",
		"scripts", "scripts/run.sh", "spaced dir", "spaced dir/file name.txt",
	}
	if len(headers) != len(wantNames) {
		names := make([]string, len(headers))
		for i, h := range headers {
			names[i] = h.Name
		}
		t.Fatalf("tar has %d entries, want %d: %q", len(headers), len(wantNames), names)
	}
	execAny := runtime.GOOS != "windows"
	for i, h := range headers {
		if h.Name != wantNames[i] {
			t.Errorf("tar entry %d name = %q, want %q", i, h.Name, wantNames[i])
		}
		isDir := h.Typeflag == tar.TypeDir
		if h.Typeflag != tar.TypeReg && !isDir {
			t.Errorf("entry %q has unexpected type %q", h.Name, h.Typeflag)
		}
		if h.Uid != 0 || h.Gid != 0 || h.Uname != "" || h.Gname != "" {
			t.Errorf("entry %q has non-normalized ownership: uid=%d gid=%d uname=%q gname=%q", h.Name, h.Uid, h.Gid, h.Uname, h.Gname)
		}
		if !h.ModTime.IsZero() && !h.ModTime.Equal(time.Unix(0, 0)) {
			t.Errorf("entry %q has non-zero ModTime %v", h.Name, h.ModTime)
		}
		if !h.AccessTime.IsZero() || !h.ChangeTime.IsZero() {
			t.Errorf("entry %q has non-zero AccessTime/ChangeTime", h.Name)
		}
		if len(h.Xattrs) != 0 {
			t.Errorf("entry %q carries xattrs", h.Name)
		}
		for k := range h.PAXRecords {
			if k != "path" {
				t.Errorf("entry %q has unexpected PAX record %q", h.Name, k)
			}
		}
		if h.Format != tar.FormatUSTAR && h.Format != tar.FormatPAX {
			t.Errorf("entry %q format = %v", h.Name, h.Format)
		}
		if h.Linkname != "" {
			t.Errorf("entry %q unexpectedly has link target %q", h.Name, h.Linkname)
		}
		switch {
		case isDir:
			if h.Mode != 0755 || h.Size != 0 {
				t.Errorf("directory %q mode=%o size=%d, want mode 0755 size 0", h.Name, h.Mode, h.Size)
			}
		case h.Name == "scripts/run.sh" && execAny:
			if h.Mode != 0755 {
				t.Errorf("executable %q mode=%o, want 0755", h.Name, h.Mode)
			}
		default:
			if h.Mode != 0644 {
				t.Errorf("file %q mode=%o, want 0644", h.Name, h.Mode)
			}
		}
	}

	// Tar paths must be in strict lexical (pre-order WalkDir) order. This also
	// makes the whole tar stream, not just the xz stream, reproducible.
	for i := 1; i < len(wantNames); i++ {
		if !(wantNames[i-1] < wantNames[i]) {
			t.Fatalf("test expectation is not sorted: %q then %q", wantNames[i-1], wantNames[i])
		}
	}

	// A second pack must yield the identical xz/tar payload although the A2
	// header nonces and wrapped keys are freshly randomized each time.
	archive2 := filepath.Join(dir, "roundtrip-again.ctar")
	mustCLI(t, "pack", "--to="+tv.recipientPath, "--level=5", "-o="+archive2, src)
	payload2 := openA2Payload(t, archive2, tv.vaultPath, testPass)
	if !bytes.Equal(payload, payload2) {
		t.Fatalf("two packs of the same tree produced different xz payloads (%d vs %d bytes)", len(payload), len(payload2))
	}
	archive1Bytes, _ := os.ReadFile(archive)
	archive2Bytes, _ := os.ReadFile(archive2)
	if bytes.Equal(archive1Bytes, archive2Bytes) {
		t.Fatalf("two sealed archives unexpectedly identical (A2 should randomize its header)")
	}

	out := filepath.Join(dir, "restored")
	res = mustCLI(t, "unpack", "-i", archive, "-o", out, "--vault", tv.vaultPath, "--passphrase-file", tv.passPath)
	if res.stdout != "" || res.stderr != "" {
		t.Fatalf("successful unpack printed output: stdout=%q stderr=%q", res.stdout, res.stderr)
	}
	verifyRestoredTree(t, out, snap)
	assertNoStaging(t, dir)

	if runtime.GOOS != "windows" {
		checkMode := func(rel string, want os.FileMode) {
			t.Helper()
			info, err := os.Stat(filepath.Join(out, filepath.FromSlash(rel)))
			if err != nil {
				t.Fatalf("Stat(%s): %v", rel, err)
			}
			if info.Mode().Perm() != want {
				t.Errorf("restored %s mode = %04o, want %04o", rel, info.Mode().Perm(), want)
			}
		}
		checkMode(".", 0700)
		checkMode("scripts/run.sh", 0700)
		checkMode("hello.txt", 0600)
		checkMode("nested/deep", 0700)
		checkMode("empty-dir", 0700)
	}

	// An entirely empty source directory must round-trip to an empty existing
	// output directory.
	emptySrc := filepath.Join(dir, "empty-src")
	if err := os.Mkdir(emptySrc, 0755); err != nil {
		t.Fatalf("Mkdir(emptySrc): %v", err)
	}
	emptyArchive := filepath.Join(dir, "empty.ctar")
	mustCLI(t, "pack", "--to", tv.recipientPath, "-o", emptyArchive, emptySrc)
	emptyHeaders := parseTarHeaders(t, decodeCTP1Tar(t, openA2Payload(t, emptyArchive, tv.vaultPath, testPass)))
	if len(emptyHeaders) != 0 {
		t.Fatalf("empty source produced %d tar entries", len(emptyHeaders))
	}
	emptyOut := filepath.Join(dir, "empty-out")
	mustCLI(t, "unpack", "-i", emptyArchive, "-o", emptyOut, "--vault", tv.vaultPath, "--passphrase-file", tv.passPath)
	entries, err := os.ReadDir(emptyOut)
	if err != nil {
		t.Fatalf("ReadDir(emptyOut): %v", err)
	}
	if len(entries) != 0 {
		t.Fatalf("restored empty tree has %d entries", len(entries))
	}
	assertNoStaging(t, dir)
}

func TestMultiRecipient(t *testing.T) {
	dir := t.TempDir()
	alice := newTestVault(t, dir, "alice", testPass)
	bob := newTestVault(t, dir, "bob", "bob's second correct passphrase 02")
	charlie := newTestVault(t, dir, "charlie", "charlie's third correct passphrase 03")
	src := filepath.Join(dir, "src")
	snap := makeSmallSourceTree(t, src)
	archive := filepath.Join(dir, "two-recipients.ctar")
	mustCLI(t, "pack", "--to", alice.recipientPath, "--to="+bob.recipientPath, "-o", archive, src)

	f, err := os.Open(archive)
	if err != nil {
		t.Fatalf("open archive: %v", err)
	}
	hdr, err := argoseal.A2Inspect(f, nil)
	_ = f.Close()
	if err != nil || hdr.SlotCount != 2 {
		t.Fatalf("A2Inspect slot_count: hdr=%+v err=%v", hdr, err)
	}

	for name, tv := range map[string]testVault{"alice": alice, "bob": bob} {
		out := filepath.Join(dir, "out-"+name)
		mustCLI(t, "unpack", "-i="+archive, "-o="+out, "--vault="+tv.vaultPath, "--passphrase-file="+tv.passPath)
		verifyRestoredTree(t, out, snap)
	}
	badOut := filepath.Join(dir, "out-charlie")
	requireExit(t, 3, "unpack", "-i", archive, "-o", badOut, "--vault", charlie.vaultPath, "--passphrase-file", charlie.passPath)
	assertPathAbsent(t, badOut)
	assertNoStaging(t, dir)
}

func TestPackRejections(t *testing.T) {
	dir := t.TempDir()
	tv := newTestVault(t, dir, "alice", testPass)
	src := filepath.Join(dir, "src")
	makeSmallSourceTree(t, src)

	// Existing destination: refused, untouched, no staging file.
	existing := filepath.Join(dir, "exists.ctar")
	writeTestFile(t, existing, []byte("sentinel"), 0644)
	res := requireExit(t, 6, "pack", "--to", tv.recipientPath, "-o", existing, src)
	if res.stderr == "" {
		t.Errorf("policy error should print a diagnostic")
	}
	if data, _ := os.ReadFile(existing); string(data) != "sentinel" {
		t.Errorf("existing destination was modified")
	}

	// Output (and therefore staging) inside the source tree.
	for _, p := range []string{filepath.Join(src, "inside.ctar"), filepath.Join(src, "sub", "deeper.ctar")} {
		requireExit(t, 6, "pack", "--to", tv.recipientPath, "-o", p, src)
		assertPathAbsent(t, p)
	}

	// Invalid / missing recipients and invalid levels.
	badRecipient := filepath.Join(dir, "bad.recipient.json")
	writeTestFile(t, badRecipient, []byte("{}"), 0644)
	bigRecipient := filepath.Join(dir, "big.recipient.json")
	writeTestFile(t, bigRecipient, bytes.Repeat([]byte("x"), maxRecipientJSONSize+1), 0644)
	notJSON := filepath.Join(dir, "not-json.txt")
	writeTestFile(t, notJSON, []byte("hello"), 0644)

	for _, lvl := range []string{"0", "10", "11", "x", "-1"} {
		out := filepath.Join(dir, "bad-level-"+strings.ReplaceAll(lvl, "-", "m")+".ctar")
		requireExit(t, 2, "pack", "--to", tv.recipientPath, "-o", out, "--level", lvl, src)
		assertPathAbsent(t, out)
	}
	requireExit(t, 2, "pack", "-o", filepath.Join(dir, "x1.ctar"), src)
	requireExit(t, 2, "pack", "--to", badRecipient, "-o", filepath.Join(dir, "x2.ctar"), src)
	requireExit(t, 2, "pack", "--to", notJSON, "-o", filepath.Join(dir, "x3.ctar"), src)
	requireExit(t, 7, "pack", "--to", bigRecipient, "-o", filepath.Join(dir, "x4.ctar"), src)
	requireExit(t, 5, "pack", "--to", filepath.Join(dir, "missing.recipient.json"), "-o", filepath.Join(dir, "x5.ctar"), src)
	requireExit(t, 2, "pack", "--to", tv.recipientPath, "-o", filepath.Join(dir, "x6.ctar"), filepath.Join(src, "a.txt"))
	requireExit(t, 5, "pack", "--to", tv.recipientPath, "-o", filepath.Join(dir, "x7.ctar"), filepath.Join(dir, "no-such-src"))
	for _, p := range []string{"x1.ctar", "x2.ctar", "x3.ctar", "x4.ctar", "x5.ctar", "x6.ctar", "x7.ctar"} {
		assertPathAbsent(t, filepath.Join(dir, p))
	}
	assertNoStaging(t, dir)
	assertNoStaging(t, src)

	// Symlinks/reparse points inside the source abort the pack. Creating a
	// symlink may be forbidden on unprivileged Windows; skip only that case.
	t.Run("symlink-entry", func(t *testing.T) {
		symSrc := filepath.Join(dir, "symsrc")
		writeTestFile(t, filepath.Join(symSrc, "target.txt"), []byte("target"), 0644)
		if err := os.Symlink("target.txt", filepath.Join(symSrc, "link.txt")); err != nil {
			t.Skipf("cannot create symlink on this host: %v", err)
		}
		out := filepath.Join(dir, "symlink.ctar")
		requireExit(t, 6, "pack", "--to", tv.recipientPath, "-o", out, symSrc)
		assertPathAbsent(t, out)
		assertNoStaging(t, dir)
		assertNoStaging(t, symSrc)
	})

	// Hard-linked regular files are stored as independent ordinary files, never
	// as tar link entries (tar contains only regular files and directories).
	t.Run("hardlink-files-are-plain-files", func(t *testing.T) {
		hardSrc := filepath.Join(dir, "hardsrc")
		writeTestFile(t, filepath.Join(hardSrc, "a.txt"), []byte("same content via hardlink\n"), 0644)
		if err := os.Link(filepath.Join(hardSrc, "a.txt"), filepath.Join(hardSrc, "b.txt")); err != nil {
			t.Skipf("cannot create hard link on this host: %v", err)
		}
		archive := filepath.Join(dir, "hard.ctar")
		mustCLI(t, "pack", "--to", tv.recipientPath, "-o", archive, "--level", "1", hardSrc)
		headers := parseTarHeaders(t, decodeCTP1Tar(t, openA2Payload(t, archive, tv.vaultPath, testPass)))
		if len(headers) != 2 {
			t.Fatalf("hardlink source produced %d entries, want 2", len(headers))
		}
		for _, h := range headers {
			if h.Typeflag != tar.TypeReg {
				t.Errorf("hard-linked file %q was stored as tar type %q, want regular file", h.Name, h.Typeflag)
			}
			if h.Linkname != "" {
				t.Errorf("hard-linked file %q carries link target %q", h.Name, h.Linkname)
			}
		}
		out := filepath.Join(dir, "hard-out")
		mustCLI(t, "unpack", "-i", archive, "-o", out, "--vault", tv.vaultPath, "--passphrase-file", tv.passPath)
		for _, n := range []string{"a.txt", "b.txt"} {
			got, err := os.ReadFile(filepath.Join(out, n))
			if err != nil || string(got) != "same content via hardlink\n" {
				t.Errorf("restored %s = %q, err=%v", n, got, err)
			}
		}
	})
}

func TestUnpackRejections(t *testing.T) {
	dir := t.TempDir()
	alice := newTestVault(t, dir, "alice", testPass)
	bob := newTestVault(t, dir, "bob", "bob's second correct passphrase 02")
	src := filepath.Join(dir, "src")
	makeSmallSourceTree(t, src)
	archive := filepath.Join(dir, "good.ctar")
	mustCLI(t, "pack", "--to", alice.recipientPath, "-o", archive, src)
	good, err := os.ReadFile(archive)
	if err != nil {
		t.Fatalf("read good archive: %v", err)
	}
	headerLen := argoseal.A2HeaderSize(1)

	// Baseline: the untampered archive unpacks. This matters for the footer
	// tamper case below, which changes only the final AEAD tag.
	baselineOut := filepath.Join(dir, "baseline.out")
	mustCLI(t, "unpack", "-i", archive, "-o", baselineOut, "--vault", alice.vaultPath, "--passphrase-file", alice.passPath)
	if _, err := os.Stat(filepath.Join(baselineOut, "a.txt")); err != nil {
		t.Fatalf("baseline unpack did not restore a.txt: %v", err)
	}

	runBad := func(t *testing.T, name string, bad []byte, want int) cliResult {
		t.Helper()
		arc := filepath.Join(dir, name+".ctar")
		writeTestFile(t, arc, bad, 0644)
		out := filepath.Join(dir, name+".out")
		res := requireExit(t, want, "unpack", "-i", arc, "-o", out, "--vault", alice.vaultPath, "--passphrase-file", alice.passPath)
		assertPathAbsent(t, out)
		assertNoStaging(t, dir)
		return res
	}
	clone := func() []byte { return append([]byte(nil), good...) }

	t.Run("footer-tag-tamper-does-not-commit", func(t *testing.T) {
		// Only bytes inside the final 16-byte A2 Footer AEAD tag are changed.
		// The whole xz stream and tar payload therefore remain decodable and
		// extraction reaches the tar end marker. A2Open still fails when it
		// validates the Footer, so unpackStream must report authentication
		// failure and cmdUnpack must remove staging instead of renaming it to
		// the final OUT_DIR. (The baseline unpack above used the same archive
		// with an intact tag and succeeded.)
		bad := clone()
		if !bytes.Equal(bad[:len(bad)-16], good[:len(good)-16]) {
			t.Fatal("test setup error: bytes outside the final tag differ")
		}
		bad[len(bad)-5] ^= 0x01
		res := runBad(t, "tamper-footer", bad, 3)
		if !strings.Contains(res.stderr, "认证失败") {
			t.Errorf("footer tamper should be reported as authentication failure: %q", res.stderr)
		}
	})
	t.Run("tampered-data-record", func(t *testing.T) {
		bad := clone()
		if headerLen+8+20 >= len(bad) {
			t.Fatal("archive too short for positioned tamper")
		}
		bad[headerLen+8+20] ^= 0x01
		runBad(t, "tamper-data", bad, 3)
	})
	t.Run("tampered-wrapped-ak", func(t *testing.T) {
		bad := clone()
		slotWrappedAK := argoseal.A2HeaderPrefixSize + 1160
		bad[slotWrappedAK+3] ^= 0x01
		runBad(t, "tamper-ak", bad, 3)
	})
	t.Run("tampered-flags-header", func(t *testing.T) {
		bad := clone()
		bad[12] ^= 0x01
		runBad(t, "tamper-flags", bad, 4)
	})
	t.Run("truncated-footer", func(t *testing.T) {
		bad := clone()[:len(good)-10]
		runBad(t, "truncated", bad, 4)
	})
	t.Run("truncated-header", func(t *testing.T) {
		runBad(t, "tiny", good[:100], 4)
	})
	t.Run("trailing-garbage", func(t *testing.T) {
		bad := append(clone(), 0x00)
		runBad(t, "trailing", bad, 4)
	})
	t.Run("garbage-file", func(t *testing.T) {
		runBad(t, "garbage", bytes.Repeat([]byte("not an archive\x00"), 300), 4)
	})

	// Wrong identity and wrong passphrase both fail authentication without
	// creating the destination.
	for _, tc := range []struct {
		name, vault, passFile string
	}{
		{"wrong-vault", bob.vaultPath, bob.passPath},
		{"wrong-passphrase", alice.vaultPath, func() string {
			p := filepath.Join(dir, "wrong.pass")
			writeTestFile(t, p, []byte("this is not the vault passphrase 99\n"), 0600)
			return p
		}()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out := filepath.Join(dir, tc.name+".out")
			requireExit(t, 3, "unpack", "-i", archive, "-o", out, "--vault", tc.vault, "--passphrase-file", tc.passFile)
			assertPathAbsent(t, out)
			assertNoStaging(t, dir)
		})
	}

	t.Run("existing-destination", func(t *testing.T) {
		out := filepath.Join(dir, "existing-out")
		writeTestFile(t, filepath.Join(out, "keep.txt"), []byte("keep me"), 0644)
		requireExit(t, 6, "unpack", "-i", archive, "-o", out, "--vault", alice.vaultPath, "--passphrase-file", alice.passPath)
		entries, _ := os.ReadDir(out)
		if len(entries) != 1 || entries[0].Name() != "keep.txt" {
			t.Fatalf("existing destination was modified: %v", entries)
		}
		if data, _ := os.ReadFile(filepath.Join(out, "keep.txt")); string(data) != "keep me" {
			t.Fatalf("existing destination file was modified")
		}
		assertNoStaging(t, dir)
	})

	t.Run("payload-kind-2-rejected", func(t *testing.T) {
		kind2 := filepath.Join(dir, "kind2.ctar")
		f, err := os.Create(kind2)
		if err != nil {
			t.Fatalf("create kind2: %v", err)
		}
		_, packErr := argoseal.A2Pack(f, src, []*argoseal.RecipientPublic{alice.recipient}, &argoseal.A2SealOptions{Codec: argoseal.T1CodecRaw})
		cerr := f.Close()
		if packErr != nil || cerr != nil {
			t.Fatalf("A2Pack: %v / %v", packErr, cerr)
		}
		out := filepath.Join(dir, "kind2.out")
		res := requireExit(t, 4, "unpack", "-i", kind2, "-o", out, "--vault", alice.vaultPath, "--passphrase-file", alice.passPath)
		if !strings.Contains(res.stderr, "payload_kind") {
			t.Errorf("rejection message should mention payload_kind: %q", res.stderr)
		}
		assertPathAbsent(t, out)
		assertNoStaging(t, dir)
	})

	t.Run("a2x-suite-5-rejected", func(t *testing.T) {
		a2x := filepath.Join(dir, "experimental.ctar")
		f, err := os.Create(a2x)
		if err != nil {
			t.Fatalf("create a2x: %v", err)
		}
		_, sealErr := argoseal.A2XSeal(f, bytes.NewReader([]byte("not a cantong archive")), []*argoseal.RecipientPublic{alice.recipient}, &argoseal.A2SealOptions{Codec: argoseal.T1CodecRaw})
		cerr := f.Close()
		if sealErr != nil || cerr != nil {
			t.Fatalf("A2XSeal: %v / %v", sealErr, cerr)
		}
		out := filepath.Join(dir, "a2x.out")
		res := requireExit(t, 4, "unpack", "-i", a2x, "-o", out, "--vault", alice.vaultPath, "--passphrase-file", alice.passPath)
		if !strings.Contains(res.stderr, "suite=5") {
			t.Errorf("rejection message should mention suite=5: %q", res.stderr)
		}
		assertPathAbsent(t, out)
		assertNoStaging(t, dir)
	})

	t.Run("passphrase-file-empty", func(t *testing.T) {
		emptyPass := filepath.Join(dir, "empty.pass")
		writeTestFile(t, emptyPass, []byte("\r\n"), 0600)
		out := filepath.Join(dir, "emptypass.out")
		requireExit(t, 2, "unpack", "-i", archive, "-o", out, "--vault", alice.vaultPath, "--passphrase-file", emptyPass)
		assertPathAbsent(t, out)
		assertNoStaging(t, dir)
	})

	t.Run("missing-passphrase-file", func(t *testing.T) {
		out := filepath.Join(dir, "missingpass.out")
		requireExit(t, 5, "unpack", "-i", archive, "-o", out, "--vault", alice.vaultPath, "--passphrase-file", filepath.Join(dir, "no-such.pass"))
		assertPathAbsent(t, out)
		assertNoStaging(t, dir)
	})

	t.Run("directory-as-input", func(t *testing.T) {
		out := filepath.Join(dir, "dirinput.out")
		requireExit(t, 2, "unpack", "-i", src, "-o", out, "--vault", alice.vaultPath, "--passphrase-file", alice.passPath)
		assertPathAbsent(t, out)
	})

	t.Run("vault-over-1mib", func(t *testing.T) {
		big := filepath.Join(dir, "big.avlt")
		writeTestFile(t, big, bytes.Repeat([]byte("v"), maxVaultFileBytes+1), 0600)
		out := filepath.Join(dir, "bigvault.out")
		requireExit(t, 7, "unpack", "-i", archive, "-o", out, "--vault", big, "--passphrase-file", alice.passPath)
		assertPathAbsent(t, out)
		assertNoStaging(t, dir)
	})

	t.Run("max-output-invalid-values", func(t *testing.T) {
		for _, v := range []string{"0", "abc", "-1", "1.5G", "18446744073709551616", "99999999999999999999T"} {
			out := filepath.Join(dir, "badlimit.out")
			requireExit(t, 2, "unpack", "-i", archive, "-o", out, "--vault", alice.vaultPath, "--passphrase-file", alice.passPath, "--max-output", v)
			assertPathAbsent(t, out)
		}
	})
}

func TestMaxOutputBudget(t *testing.T) {
	dir := t.TempDir()
	tv := newTestVault(t, dir, "alice", testPass)
	src := filepath.Join(dir, "src")
	snap := treeSnapshot{files: map[string][]byte{}, dirs: map[string]struct{}{}}
	addSnapshotDir(t, &snap, src, "sub")
	addSnapshotFile(t, &snap, src, "a.txt", bytes.Repeat([]byte("0123456789abcdef"), 400), 0644)
	addSnapshotFile(t, &snap, src, "sub/b.txt", []byte("small\n"), 0644)
	archive := filepath.Join(dir, "bounded.ctar")
	mustCLI(t, "pack", "--to", tv.recipientPath, "-o", archive, "--level", "1", src)

	payload := openA2Payload(t, archive, tv.vaultPath, testPass)
	tarBytes := decodeCTP1Tar(t, payload)
	tarLen := uint64(len(tarBytes))
	if tarLen <= 1024 || uint64(len(payload)) >= tarLen {
		t.Fatalf("test archive sizes not useful: tar=%d xz=%d", tarLen, len(payload))
	}

	// Exactly at the limit must succeed (limit is inclusive).
	exactOut := filepath.Join(dir, "exact.out")
	mustCLI(t, "unpack", "-i", archive, "-o", exactOut, "--vault", tv.vaultPath, "--passphrase-file", tv.passPath,
		"--max-output", strconv.FormatUint(tarLen, 10))
	verifyRestoredTree(t, exactOut, snap)

	cases := []struct {
		name  string
		limit string
	}{
		{"tar-len-minus-one", strconv.FormatUint(tarLen-1, 10)},
		{"compressed-stream-limit", strconv.Itoa(len(payload) / 2)},
		{"binary-suffix-1k", "1K"},
		{"binary-suffix-1kib", "1KiB"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out := filepath.Join(dir, tc.name+".out")
			res := requireExit(t, 7, "unpack", "-i", archive, "-o", out, "--vault", tv.vaultPath, "--passphrase-file", tv.passPath, "--max-output", tc.limit)
			if !strings.Contains(res.stderr, "上限") && !strings.Contains(res.stderr, "limit") {
				t.Errorf("resource-limit message lacks a limit hint: %q", res.stderr)
			}
			assertPathAbsent(t, out)
			assertNoStaging(t, dir)
		})
	}

	// A generous but explicit suffix limit succeeds.
	outSuffix := filepath.Join(dir, "suffix.out")
	mustCLI(t, "unpack", "-i", archive, "-o", outSuffix, "--vault", tv.vaultPath, "--passphrase-file", tv.passPath, "--max-output=1MiB")
	verifyRestoredTree(t, outSuffix, snap)
}

func TestXZAndTarTrailingDataRejected(t *testing.T) {
	dir := t.TempDir()
	tv := newTestVault(t, dir, "alice", testPass)
	validTar := buildTestTar(t, []testTarEntry{{name: "a.txt", typeflag: tar.TypeReg, body: []byte("hello\n")}})

	t.Run("extra-bytes-after-tar-end-marker", func(t *testing.T) {
		var xb bytes.Buffer
		xw, err := newXZWriter(&xb, 1)
		if err != nil {
			t.Fatalf("newXZWriter: %v", err)
		}
		if _, err := xw.Write(append(append([]byte(nil), validTar...), []byte("EXTRA")...)); err != nil {
			t.Fatalf("xz Write: %v", err)
		}
		if err := xw.Close(); err != nil {
			t.Fatalf("xz Close: %v", err)
		}
		arc := filepath.Join(dir, "tar-trailer.ctar")
		sealRawPayload(t, arc, ctp1Payload(t, ctp1CodecXZ, xb.Bytes()), []*argoseal.RecipientPublic{tv.recipient})
		out := filepath.Join(dir, "tar-trailer.out")
		requireExit(t, 4, "unpack", "-i", arc, "-o", out, "--vault", tv.vaultPath, "--passphrase-file", tv.passPath)
		assertPathAbsent(t, out)
		assertNoStaging(t, dir)
	})

	t.Run("second-xz-stream-after-first", func(t *testing.T) {
		var xb bytes.Buffer
		xw, err := newXZWriter(&xb, 1)
		if err != nil {
			t.Fatalf("newXZWriter: %v", err)
		}
		if _, err := xw.Write(validTar); err != nil {
			t.Fatalf("xz Write: %v", err)
		}
		if err := xw.Close(); err != nil {
			t.Fatalf("xz Close: %v", err)
		}
		secondStart := xb.Len()
		xw2, err := newXZWriter(&xb, 1)
		if err != nil {
			t.Fatalf("newXZWriter(2): %v", err)
		}
		if _, err := xw2.Write([]byte("second stream")); err != nil {
			t.Fatalf("xz Write(2): %v", err)
		}
		if err := xw2.Close(); err != nil {
			t.Fatalf("xz Close(2): %v", err)
		}
		if xb.Len() <= secondStart {
			t.Fatal("second xz stream was not appended")
		}
		arc := filepath.Join(dir, "two-streams.ctar")
		sealRawPayload(t, arc, ctp1Payload(t, ctp1CodecXZ, xb.Bytes()), []*argoseal.RecipientPublic{tv.recipient})
		out := filepath.Join(dir, "two-streams.out")
		requireExit(t, 4, "unpack", "-i", arc, "-o", out, "--vault", tv.vaultPath, "--passphrase-file", tv.passPath)
		assertPathAbsent(t, out)
		assertNoStaging(t, dir)
	})

	t.Run("garbage-instead-of-xz", func(t *testing.T) {
		arc := filepath.Join(dir, "not-xz.ctar")
		sealRawPayload(t, arc, ctp1Payload(t, ctp1CodecXZ, []byte("this authenticated payload is not an xz stream")), []*argoseal.RecipientPublic{tv.recipient})
		out := filepath.Join(dir, "not-xz.out")
		requireExit(t, 4, "unpack", "-i", arc, "-o", out, "--vault", tv.vaultPath, "--passphrase-file", tv.passPath)
		assertPathAbsent(t, out)
		assertNoStaging(t, dir)
	})
}

func TestCTP1HeaderContract(t *testing.T) {
	dir := t.TempDir()
	tv := newTestVault(t, dir, "alice", testPass)
	recipients := []*argoseal.RecipientPublic{tv.recipient}
	tarBytes := buildTestTar(t, []testTarEntry{
		{name: "a.txt", typeflag: tar.TypeReg, body: []byte("hello from the raw-tar CTP1 codec\n")},
		{name: "dir", typeflag: tar.TypeDir},
		{name: "dir/b.txt", typeflag: tar.TypeReg, body: []byte("b\n")},
	})

	// A valid xz stream used to build malformed/legacy CTP1 payloads.
	var xzBytes bytes.Buffer
	xw, err := newXZWriter(&xzBytes, 1)
	if err != nil {
		t.Fatalf("newXZWriter: %v", err)
	}
	if _, err := xw.Write(tarBytes); err != nil {
		t.Fatalf("xz Write: %v", err)
	}
	if err := xw.Close(); err != nil {
		t.Fatalf("xz Close: %v", err)
	}
	xzBody := xzBytes.Bytes()

	// The format defines codec 0 = raw tar as well. A CTP1 header that names
	// it explicitly is honoured (pack itself only ever writes codec 1).
	t.Run("codec-0-raw-tar", func(t *testing.T) {
		arc := filepath.Join(dir, "raw-ctp1.ctar")
		sealRawPayload(t, arc, ctp1Payload(t, ctp1CodecRawTar, tarBytes), recipients)
		out := filepath.Join(dir, "raw-ctp1.out")
		mustCLI(t, "unpack", "-i", arc, "-o", out, "--vault", tv.vaultPath, "--passphrase-file", tv.passPath)
		snap := treeSnapshot{
			files: map[string][]byte{"a.txt": []byte("hello from the raw-tar CTP1 codec\n"), "dir/b.txt": []byte("b\n")},
			dirs:  map[string]struct{}{"dir": {}},
		}
		verifyRestoredTree(t, out, snap)
	})

	t.Run("codec-0-raw-tar-with-trailing-bytes", func(t *testing.T) {
		arc := filepath.Join(dir, "raw-ctp1-trailer.ctar")
		body := append(append([]byte(nil), tarBytes...), []byte("EXTRA")...)
		sealRawPayload(t, arc, ctp1Payload(t, ctp1CodecRawTar, body), recipients)
		out := filepath.Join(dir, "raw-ctp1-trailer.out")
		requireExit(t, 4, "unpack", "-i", arc, "-o", out, "--vault", tv.vaultPath, "--passphrase-file", tv.passPath)
		assertPathAbsent(t, out)
		assertNoStaging(t, dir)
	})

	// Every one of these is an authenticated A2-S kind=1 archive whose inner
	// payload is wrong. None may be sniffed, guessed, or decoded by fallback.
	bad := []struct {
		name    string
		payload []byte
	}{
		{"empty-payload", []byte{}},
		{"truncated-ctp1-header", []byte("CTP1\x01\x01\x00")},
		{"legacy-headerless-xz", append([]byte(nil), xzBody...)},
		{"bad-magic", append([]byte("CTP2\x01\x01\x00\x00\x00\x00"), xzBody...)},
		{"unsupported-version", append([]byte("CTP1\x02\x01\x00\x00\x00\x00"), xzBody...)},
		{"unknown-codec-2", append([]byte("CTP1\x01\x02\x00\x00\x00\x00"), xzBody...)},
		{"nonzero-flags", append([]byte("CTP1\x01\x01\x01\x00\x00\x00"), xzBody...)},
		{"nonzero-reserved-0", append([]byte("CTP1\x01\x01\x00\x01\x00\x00"), xzBody...)},
		{"nonzero-reserved-1", append([]byte("CTP1\x01\x01\x00\x00\x01\x00"), xzBody...)},
		{"nonzero-reserved-2", append([]byte("CTP1\x01\x01\x00\x00\x00\x01"), xzBody...)},
		{"codec-1-but-raw-tar-body", ctp1Payload(t, ctp1CodecXZ, tarBytes)},
		{"codec-0-but-xz-body", ctp1Payload(t, ctp1CodecRawTar, xzBody)},
		{"codec-1-with-garbage-body", ctp1Payload(t, ctp1CodecXZ, []byte("garbage after a valid CTP1 header"))},
	}
	for _, tc := range bad {
		t.Run(tc.name, func(t *testing.T) {
			arc := filepath.Join(dir, tc.name+".ctar")
			out := filepath.Join(dir, tc.name+".out")
			sealRawPayload(t, arc, tc.payload, recipients)
			res := requireExit(t, 4, "unpack", "-i", arc, "-o", out, "--vault", tv.vaultPath, "--passphrase-file", tv.passPath)
			if res.stderr == "" || strings.Contains(res.stderr, "认证失败") {
				t.Errorf("expected a format/unsupported error (exit 4), got stderr %q", res.stderr)
			}
			assertPathAbsent(t, out)
			assertNoStaging(t, dir)
		})
	}
}

func TestValidationAndLevelUnits(t *testing.T) {
	t.Parallel()
	hXZ, err := encodeCTP1Header(ctp1CodecXZ)
	if err != nil {
		t.Fatalf("encodeCTP1Header(xz): %v", err)
	}
	if want := [ctp1HeaderSize]byte{'C', 'T', 'P', '1', 1, 1, 0, 0, 0, 0}; hXZ != want {
		t.Errorf("CTP1 xz header = % x, want % x", hXZ, want)
	}
	hRaw, err := encodeCTP1Header(ctp1CodecRawTar)
	if err != nil {
		t.Fatalf("encodeCTP1Header(raw): %v", err)
	}
	if want := [ctp1HeaderSize]byte{'C', 'T', 'P', '1', 1, 0, 0, 0, 0, 0}; hRaw != want {
		t.Errorf("CTP1 raw header = % x, want % x", hRaw, want)
	}
	if codec, err := parseCTP1Header(hXZ[:]); err != nil || codec != ctp1CodecXZ {
		t.Errorf("parseCTP1Header(xz) = %d, %v", codec, err)
	}
	if codec, err := parseCTP1Header(hRaw[:]); err != nil || codec != ctp1CodecRawTar {
		t.Errorf("parseCTP1Header(raw) = %d, %v", codec, err)
	}
	for _, codec := range []byte{2, 255} {
		if _, err := encodeCTP1Header(codec); err == nil {
			t.Errorf("encodeCTP1Header(%d) unexpectedly accepted an undefined codec", codec)
		}
	}
	if _, err := parseCTP1Header(hXZ[:ctp1HeaderSize-1]); err == nil {
		t.Error("parseCTP1Header accepted a 9-byte header")
	}

	if got := canonicalFileMode(0644); got != 0644 {
		t.Errorf("canonicalFileMode(0644) = %o", got)
	}
	if got := canonicalFileMode(0600); got != 0644 {
		t.Errorf("canonicalFileMode(0600) = %o", got)
	}
	for _, p := range []os.FileMode{0100, 0010, 0001, 0755, 0700, 0711} {
		if got := canonicalFileMode(p); got != 0755 {
			t.Errorf("canonicalFileMode(%o) = %o, want 0755", p, got)
		}
	}

	valid := map[string]bool{"a": false, "a/b": false, "数据-α.txt": false, "spaced dir/file name.txt": false, "dir/": true}
	for name, isDir := range valid {
		if _, err := validateArchiveName(name, isDir); err != nil {
			t.Errorf("validateArchiveName(%q, %v) unexpectedly rejected: %v", name, isDir, err)
		}
	}
	invalid := []string{"", "/abs", "../escape", "a/../../b", "a/./b", "a//b", "a\\b", "C:evil", "CON", "nul.txt", "trailing ", "trailing.", "x/..", "a/b/", "a\x00b", "a\nb", "a<b", "a|b", "a?b", "a*b", "a\"b"}
	for _, name := range invalid {
		if _, err := validateArchiveName(name, false); err == nil {
			t.Errorf("validateArchiveName(%q) unexpectedly accepted as a file", name)
		}
	}
	if _, err := validateArchiveName("a/b/", true); err != nil {
		t.Errorf("directory with one trailing slash should be accepted: %v", err)
	}
	if _, err := validateArchiveName("a/b//", true); err == nil {
		t.Errorf("directory with two trailing slashes should be rejected")
	}
	if _, err := validateArchiveName("a/../b", true); err == nil {
		t.Errorf("directory with a dot segment should be rejected")
	}

	// Collisions: exact duplicate, case-fold duplicate and file/dir conflicts.
	tracker := newNameTracker()
	if _, err := tracker.add("Dir/a.txt", false); err != nil {
		t.Fatalf("tracker add: %v", err)
	}
	for _, c := range []struct {
		name  string
		isDir bool
	}{
		{"Dir/a.txt", false},
		{"dir/A.TXT", false},
		{"Dir", false},
		{"Dir/a.txt/child", false},
		{"Dir/a.txt", true},
	} {
		if _, err := tracker.add(c.name, c.isDir); err == nil {
			t.Errorf("tracker unexpectedly accepted colliding entry %q (dir=%v)", c.name, c.isDir)
		}
	}
}

func TestParseByteSizeUnits(t *testing.T) {
	t.Parallel()
	good := map[string]uint64{
		"1": 1, "1024": 1024, "1K": 1 << 10, "1KB": 1 << 10, "1KiB": 1 << 10, "2M": 2 << 20,
		"3MiB": 3 << 20, "4G": 4 << 30, "5GiB": 5 << 30, "6T": 6 << 40, "7TiB": 7 << 40,
		" 8mib ": 8 << 20, "9223372036854775807": 9223372036854775807,
	}
	for in, want := range good {
		got, err := parseByteSize(in)
		if err != nil || got != want {
			t.Errorf("parseByteSize(%q) = %d, %v; want %d", in, got, err, want)
		}
	}
	for _, in := range []string{"", "0", "00", "-1", "+1", "1.5G", "K", "1024KBx", "0x10", "1XB", "18446744073709551616", "99999999999999999999T"} {
		if _, err := parseByteSize(in); err == nil {
			t.Errorf("parseByteSize(%q) unexpectedly succeeded", in)
		}
	}
}

func TestLevelTable(t *testing.T) {
	t.Parallel()
	for level := minLevel; level <= maxLevel; level++ {
		lc, err := levelFrom(level)
		if err != nil {
			t.Fatalf("levelFrom(%d): %v", level, err)
		}
		if lc.dictCap < 1<<20 || lc.dictCap > maxXZDictCap {
			t.Errorf("level %d dictCap %d outside [1MiB, %d]", level, lc.dictCap, maxXZDictCap)
		}
		if lc.bufCap < 4096 {
			t.Errorf("level %d BufSize %d below the minimum lookahead", level, lc.bufCap)
		}
		// The writer dictionary must never exceed what the unpacker allows.
		if lc.dictCap > maxXZDictCap {
			t.Errorf("level %d dictionary is not decodable by this prototype", level)
		}
	}
	if _, err := levelFrom(0); err == nil {
		t.Error("level 0 accepted")
	}
	if _, err := levelFrom(10); err == nil {
		t.Error("level 10 accepted")
	}
	if _, ok := levelTable[defaultLevel]; !ok {
		t.Fatal("default level missing from table")
	}
}
