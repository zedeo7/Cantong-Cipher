package main

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"argoseal"
	"argoseal/internal/cantong"
)

const (
	testPassphrase   = "ctzip P0 test passphrase 2026"
	fixtureBridgeKey = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	fixtureWrongKey  = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
)

type testEnv struct {
	dir, vault, recipient, passFile string
	recipientPublic                 *argoseal.RecipientPublic
}

func newTestEnv(t *testing.T, dir, pass string) testEnv {
	t.Helper()
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	params, err := argoseal.ProfileParams("fast")
	if err != nil {
		t.Fatalf("ProfileParams: %v", err)
	}
	vaultBytes, rec, err := argoseal.CreateVault([]byte(pass), params, nil)
	if err != nil {
		t.Fatalf("CreateVault: %v", err)
	}
	env := testEnv{dir: dir, vault: filepath.Join(dir, "me.avlt"), recipient: filepath.Join(dir, "me.recipient.json"), passFile: filepath.Join(dir, "pass.txt"), recipientPublic: rec}
	if err := os.WriteFile(env.vault, vaultBytes, 0600); err != nil {
		t.Fatal(err)
	}
	bundle, err := rec.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(env.recipient, append(bundle, '\n'), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(env.passFile, []byte(pass+"\r\n"), 0600); err != nil {
		t.Fatal(err)
	}
	return env
}

func writeTreeFile(t *testing.T, root, rel string, data []byte) {
	t.Helper()
	p := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, data, 0600); err != nil {
		t.Fatal(err)
	}
}

func runCTZIP(args ...string) (int, string, string) {
	var out, errb bytes.Buffer
	code := run(args, &out, &errb)
	return code, out.String(), errb.String()
}

func mustCTZIP(t *testing.T, args ...string) (string, string) {
	t.Helper()
	code, out, errb := runCTZIP(args...)
	if code != 0 {
		t.Fatalf("ctzip %v: exit %d\nstdout=%s\nstderr=%s", args, code, out, errb)
	}
	return out, errb
}

func requireCTZIPCode(t *testing.T, want int, args ...string) (string, string) {
	t.Helper()
	code, out, errb := runCTZIP(args...)
	if code != want {
		t.Fatalf("ctzip %v: exit %d want %d\nstdout=%s\nstderr=%s", args, code, want, out, errb)
	}
	return out, errb
}

func snapshotTree(t *testing.T, root string) map[string][32]byte {
	t.Helper()
	got := make(map[string][32]byte)
	err := filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		got[filepath.ToSlash(rel)] = sha256.Sum256(b)
		return nil
	})
	if err != nil {
		t.Fatalf("snapshot %s: %v", root, err)
	}
	return got
}

func requireSameTree(t *testing.T, want, got string) {
	t.Helper()
	a, b := snapshotTree(t, want), snapshotTree(t, got)
	if len(a) != len(b) {
		t.Fatalf("tree file count differs: want %d got %d", len(a), len(b))
	}
	for p, h := range a {
		if b[p] != h {
			t.Fatalf("tree member %q differs or missing", p)
		}
	}
}

func requireNoStaging(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		n := strings.ToLower(e.Name())
		if strings.Contains(n, "ctzip-partial") || strings.Contains(n, "ctzip-source") || strings.Contains(n, "cantong-partial") {
			t.Fatalf("staging residue left behind: %s", e.Name())
		}
	}
}

func makeSourceTree(t *testing.T, dir string) {
	t.Helper()
	writeTreeFile(t, dir, "a.txt", []byte("alpha\n"))
	writeTreeFile(t, dir, "empty.bin", nil)
	writeTreeFile(t, dir, "sub/说明.txt", []byte("说明 αβ\n"))
	if err := os.MkdirAll(filepath.Join(dir, "sub", "empty-dir"), 0700); err != nil {
		t.Fatal(err)
	}
}

func TestNativePackUnpackExtractCompatibility(t *testing.T) {
	env := newTestEnv(t, t.TempDir(), testPassphrase)
	src := filepath.Join(env.dir, "source")
	makeSourceTree(t, src)
	ctar := filepath.Join(env.dir, "native.ctar")
	mustCTZIP(t, "pack", "--to", env.recipient, "-o", ctar, "--profile", "fast", src)

	// Old cantong CLI reads the ctzip-produced archive.
	var oldOut, oldErr bytes.Buffer
	if code := cantong.Main([]string{"unpack", "-i", ctar, "-o", filepath.Join(env.dir, "old-out"), "--vault", env.vault, "--passphrase-file", env.passFile}, &oldOut, &oldErr); code != 0 {
		t.Fatalf("old cantong unpack exit %d: %s", code, oldErr.String())
	}
	requireSameTree(t, src, filepath.Join(env.dir, "old-out"))

	// ctzip unpack and native extract both use the same authenticated chain.
	mustCTZIP(t, "unpack", ctar, "-o", filepath.Join(env.dir, "unpack-out"), "--vault", env.vault, "--passphrase-file", env.passFile)
	requireSameTree(t, src, filepath.Join(env.dir, "unpack-out"))
	mustCTZIP(t, "extract", ctar, "-o", filepath.Join(env.dir, "extract-out"), "--vault", env.vault, "--passphrase-file", env.passFile)
	requireSameTree(t, src, filepath.Join(env.dir, "extract-out"))

	// Reverse compatibility: cantong pack -> ctzip extract.
	oldCtar := filepath.Join(env.dir, "old.ctar")
	if code := cantong.Main([]string{"pack", "--to", env.recipient, "-o", oldCtar, "--level", "1", src}, io.Discard, io.Discard); code != 0 {
		t.Fatalf("old cantong pack exit %d", code)
	}
	mustCTZIP(t, "extract", oldCtar, "-o", filepath.Join(env.dir, "old-extract"), "--vault", env.vault, "--passphrase-file", env.passFile)
	requireSameTree(t, src, filepath.Join(env.dir, "old-extract"))

	// Native archives never go through a standard-format backend on wrong vault.
	wrongPass := filepath.Join(env.dir, "wrong-pass.txt")
	if err := os.WriteFile(wrongPass, []byte("definitely not the right vault passphrase\n"), 0600); err != nil {
		t.Fatal(err)
	}
	requireCTZIPCode(t, 3, "extract", ctar, "-o", filepath.Join(env.dir, "wrong-vault"), "--vault", env.vault, "--passphrase-file", wrongPass)
	requireNoStaging(t, env.dir)
}

func TestPortableBridgeRoundTripKeyAndManifest(t *testing.T) {
	env := newTestEnv(t, t.TempDir(), testPassphrase)
	src := filepath.Join(env.dir, "source")
	makeSourceTree(t, src)
	zipPath := filepath.Join(env.dir, "bridge.portable.zip")
	keyPath := filepath.Join(env.dir, "bridge.portable.ctkey")
	mustCTZIP(t, "export-portable", src, "-o", zipPath, "--to", env.recipient)

	// Default output is a non-secret summary; --verify-only never reveals.
	defOut, _ := mustCTZIP(t, "key-unlock", "-i", keyPath, "--portable", zipPath, "--vault", env.vault, "--passphrase-file", env.passFile)
	verifyOut, _ := mustCTZIP(t, "key-unlock", "-i", keyPath, "--portable", zipPath, "--vault", env.vault, "--passphrase-file", env.passFile, "--verify-only")
	if !strings.Contains(defOut, "bridge_key=HIDDEN") || !strings.Contains(verifyOut, "CTK1 OK") {
		t.Fatalf("unexpected non-secret summary: default=%q verify=%q", defOut, verifyOut)
	}
	revealed, _ := mustCTZIP(t, "key-unlock", "-i", keyPath, "--portable", zipPath, "--vault", env.vault, "--passphrase-file", env.passFile, "--reveal")
	key := strings.TrimSpace(revealed)
	if !regexp.MustCompile(`^[0-9a-f]{64}$`).MatchString(key) {
		t.Fatalf("revealed key is not 64 lowercase hex: %q", key)
	}
	if strings.Contains(defOut, key) || strings.Contains(verifyOut, key) {
		t.Fatal("key leaked into a non-reveal output")
	}
	keyFile := filepath.Join(env.dir, "bridge.pass")
	if err := os.WriteFile(keyFile, []byte(key+"\n"), 0600); err != nil {
		t.Fatal(err)
	}

	// Independent standard-library view of the produced ZIP headers: all
	// regular files are method 99 (AES), encrypted, AE-2, strength 3, and
	// version-needed >= 5.1; directories are plain Store.
	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range zr.File {
		isDir := f.FileInfo().IsDir() || strings.HasSuffix(f.Name, "/")
		aes, err := parseZipAESExtra(f.Extra)
		if err != nil {
			t.Fatal(err)
		}
		if isDir {
			if f.Flags != 0x0808 || aes.present || f.Method != zip.Store {
				t.Fatalf("directory %q not plain Store", f.Name)
			}
			continue
		}
		if f.Flags != 0x0809 || f.Method != 99 || f.ReaderVersion < 51 || f.CRC32 != 0 {
			t.Fatalf("member %q bad AES header flags=%x method=%d version=%d crc=%x", f.Name, f.Flags, f.Method, f.ReaderVersion, f.CRC32)
		}
		if !aes.present || aes.version != 2 || aes.vendor != 0x4541 || aes.strength != 3 || aes.method != zip.Deflate {
			t.Fatalf("member %q bad 0x9901 AES extra: %+v", f.Name, aes)
		}
	}
	_ = zr.Close()

	// The same routine used by key-unlock also opens the bridge as an explicit
	// encrypted ZIP extract.
	mustCTZIP(t, "extract", zipPath, "-o", filepath.Join(env.dir, "zip-out"), "--password-file", keyFile)
	requireSameTree(t, src, filepath.Join(env.dir, "zip-out"))
	// No password and wrong password both fail before committing a directory.
	requireCTZIPCode(t, 3, "extract", zipPath, "-o", filepath.Join(env.dir, "zip-nopass"))
	wrong := filepath.Join(env.dir, "wrong.pass")
	if err := os.WriteFile(wrong, []byte(fixtureWrongKey), 0600); err != nil {
		t.Fatal(err)
	}
	requireCTZIPCode(t, 3, "extract", zipPath, "-o", filepath.Join(env.dir, "zip-wrongpass"), "--password-file", wrong)

	// CTK1 wire layout and key binding. Read the A2-S opaque payload directly.
	ctkeyBytes, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	vaultBytes, err := os.ReadFile(env.vault)
	if err != nil {
		t.Fatal(err)
	}
	vault, err := argoseal.ParseVault(vaultBytes, []byte(testPassphrase), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer vault.Close()
	var payload bytes.Buffer
	if _, err := argoseal.A2Open(&payload, bytes.NewReader(ctkeyBytes), vault, &argoseal.A2OpenOptions{MaxOutputBytes: maxPortableCapsulePayload}); err != nil {
		t.Fatalf("A2Open(.ctkey): %v", err)
	}
	cb := payload.Bytes()
	if len(cb) < ctk1FixedSize || string(cb[0:4]) != "CTK1" || cb[4] != 1 || cb[5] != 1 || cb[6] != 0 || cb[7] != 32 {
		t.Fatalf("bad CTK1 fixed header")
	}
	for _, off := range []int{8, 9, 10, 11, 64, 65, 66, 67} {
		if cb[off] != 0 {
			t.Fatalf("CTK1 reserved byte %d non-zero", off)
		}
	}
	if int(cb[60])<<24|int(cb[61])<<16|int(cb[62])<<8|int(cb[63]) != len(cb)-ctk1FixedSize {
		t.Fatal("CTK1 manifest_len mismatch")
	}
	if got := hex.EncodeToString(cb[68:100]); got != key {
		t.Fatal("CTK1 Bridge Key differs from explicit reveal")
	}
	if got := sha256.Sum256(cb[ctk1FixedSize:]); !bytes.Equal(got[:], cb[100:132]) {
		t.Fatal("CTK1 manifest SHA-256 mismatch")
	}
	capsule, err := parseCTK1(cb)
	if err != nil {
		t.Fatal(err)
	}
	if capsule.Expires != 0 || len(capsule.Entries) != 5 {
		t.Fatalf("unexpected CTK1 fields entries=%d expires=%d", len(capsule.Entries), capsule.Expires)
	}

	// Wrong Vault, tampered capsule, wrong key and manifest mismatch are all
	// clean failures with no reveal output and no staging residue.
	other := newTestEnv(t, filepath.Join(env.dir, "other"), "another unrelated vault passphrase")
	for _, args := range [][]string{
		{"key-unlock", "-i", keyPath, "--vault", other.vault, "--passphrase-file", other.passFile, "--reveal"},
		{"key-unlock", "-i", keyPath, "--portable", zipPath, "--vault", env.vault, "--passphrase-file", env.passFile, "--reveal", "--verify-only"},
	} {
		code, out, _ := runCTZIP(args...)
		if code == 0 || strings.Contains(out, key) {
			t.Fatalf("negative key-unlock %v unexpectedly succeeded/leaked: exit %d out=%q", args, code, out)
		}
	}
	requireCTZIPCode(t, 3, "key-unlock", "-i", keyPath, "--vault", other.vault, "--passphrase-file", other.passFile, "--reveal")

	tamperedCTK := filepath.Join(env.dir, "tampered.ctkey")
	cd, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	cd[len(cd)-20] ^= 1
	if err := os.WriteFile(tamperedCTK, cd, 0600); err != nil {
		t.Fatal(err)
	}
	code, out, _ := runCTZIP("key-unlock", "-i", tamperedCTK, "--vault", env.vault, "--passphrase-file", env.passFile, "--reveal")
	if code != 3 && code != 4 || strings.Contains(out, key) {
		t.Fatalf("tampered CTKEY: exit %d out=%q", code, out)
	}

	// Wrong key: replace the ZIP's every key-dependent byte? A clean proxy is
	// to seal a CTK1 with another random Bridge Key and try to verify this ZIP.
	// Tamper an encrypted payload byte instead: authentication must fail.
	rawZip, err := os.ReadFile(zipPath)
	if err != nil {
		t.Fatal(err)
	}
	zr2, err := zip.OpenReader(zipPath)
	if err != nil {
		t.Fatal(err)
	}
	var dataOff int64 = -1
	for _, f := range zr2.File {
		if f.Flags&1 != 0 {
			dataOff, err = f.DataOffset()
			if err != nil {
				t.Fatal(err)
			}
			break
		}
	}
	_ = zr2.Close()
	if dataOff < 0 {
		t.Fatal("no encrypted ZIP member found")
	}
	tamperedZip := filepath.Join(env.dir, "tampered.portable.zip")
	tzw := append([]byte(nil), rawZip...)
	tzw[dataOff+25] ^= 1
	if err := os.WriteFile(tamperedZip, tzw, 0600); err != nil {
		t.Fatal(err)
	}
	code, out, _ = runCTZIP("key-unlock", "-i", keyPath, "--portable", tamperedZip, "--vault", env.vault, "--passphrase-file", env.passFile, "--reveal")
	if code != 3 && code != 6 || strings.Contains(out, key) {
		t.Fatalf("tampered portable data: exit %d out=%q", code, out)
	}

	// Rename the root file a.txt -> b.txt in local and central headers. This
	// leaves all crypto valid but violates the CTK1 member manifest (exit 6).
	renamedZip := filepath.Join(env.dir, "renamed.portable.zip")
	if !bytes.Contains(rawZip, []byte("a.txt")) {
		t.Fatal("fixture ZIP lacks expected a.txt name")
	}
	if err := os.WriteFile(renamedZip, bytes.ReplaceAll(rawZip, []byte("a.txt"), []byte("b.txt")), 0600); err != nil {
		t.Fatal(err)
	}
	_, errb := requireCTZIPCode(t, 6, "key-unlock", "-i", keyPath, "--portable", renamedZip, "--vault", env.vault, "--passphrase-file", env.passFile, "--reveal")
	if strings.Contains(errb, key) {
		t.Fatal("key leaked in manifest mismatch error")
	}

	// .ctar input path: fully authenticate/unpack first, then export.
	ctar := filepath.Join(env.dir, "native.ctar")
	mustCTZIP(t, "pack", "--to", env.recipient, "-o", ctar, src)
	fromCtar := filepath.Join(env.dir, "fromctar.portable.zip")
	mustCTZIP(t, "export-portable", "-i", ctar, "-o", fromCtar, "--to", env.recipient, "--vault", env.vault, "--passphrase-file", env.passFile)
	mustCTZIP(t, "key-unlock", "-i", strings.TrimSuffix(fromCtar, ".zip")+".ctkey", "--portable", fromCtar, "--vault", env.vault, "--passphrase-file", env.passFile, "--verify-only")
	ctarKey, _ := mustCTZIP(t, "key-unlock", "-i", strings.TrimSuffix(fromCtar, ".zip")+".ctkey", "--vault", env.vault, "--passphrase-file", env.passFile, "--reveal")
	if strings.TrimSpace(ctarKey) == key {
		t.Fatal("two exports reused the same Bridge Key")
	}
	requireCTZIPCode(t, 3, "export-portable", "-i", ctar, "-o", filepath.Join(env.dir, "bad.portable.zip"), "--to", env.recipient, "--vault", other.vault, "--passphrase-file", other.passFile)
	requireNoStaging(t, env.dir)
}

func TestExtractFormatDetectionSafetyAndNoCommit(t *testing.T) {
	env := newTestEnv(t, t.TempDir(), testPassphrase)
	src := filepath.Join(env.dir, "source")
	makeSourceTree(t, src)

	// Build a plain tar with archive/tar and a plain ZIP with archive/zip.
	tarPath := filepath.Join(env.dir, "plain.tar")
	writeTestTar(t, tarPath, src)
	mustCTZIP(t, "extract", tarPath, "-o", filepath.Join(env.dir, "tar-out"))
	requireSameTree(t, src, filepath.Join(env.dir, "tar-out"))
	zipPath := filepath.Join(env.dir, "plain.zip")
	writeTestZip(t, zipPath, src)
	mustCTZIP(t, "extract", zipPath, "-o", filepath.Join(env.dir, "zip-out"))
	requireSameTree(t, src, filepath.Join(env.dir, "zip-out"))

	// Malicious tar and ZIP names are rejected by the shared tracker, never by
	// trusting archive/tar or archive/zip path handling, and leave no output.
	badTar := filepath.Join(env.dir, "evil.tar")
	tf, err := os.Create(badTar)
	if err != nil {
		t.Fatal(err)
	}
	tw := tar.NewWriter(tf)
	if err := tw.WriteHeader(&tar.Header{Name: "../escape.txt", Mode: 0644, Size: 4, Typeflag: tar.TypeReg}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write([]byte("evil")); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	_ = tf.Close()
	requireCTZIPCode(t, 6, "extract", badTar, "-o", filepath.Join(env.dir, "evil-out"))
	if _, err := os.Stat(filepath.Join(env.dir, "escape.txt")); !os.IsNotExist(err) {
		t.Fatal("tar traversal wrote outside staging")
	}

	badZip := filepath.Join(env.dir, "evil.zip")
	zf, err := os.Create(badZip)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(zf)
	w, err := zw.Create("../escape.txt")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte("evil")); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	_ = zf.Close()
	requireCTZIPCode(t, 6, "extract", badZip, "-o", filepath.Join(env.dir, "evil-zip-out"))
	if _, err := os.Stat(filepath.Join(env.dir, "escape.txt")); !os.IsNotExist(err) {
		t.Fatal("zip traversal wrote outside staging")
	}

	// Existing destination is never overwritten.
	existing := filepath.Join(env.dir, "existing")
	if err := os.MkdirAll(existing, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(existing, "keep.txt"), []byte("keep"), 0600); err != nil {
		t.Fatal(err)
	}
	requireCTZIPCode(t, 6, "extract", zipPath, "-o", existing)
	if b, _ := os.ReadFile(filepath.Join(existing, "keep.txt")); string(b) != "keep" {
		t.Fatal("existing destination was altered")
	}

	// Extension/content mismatch is refused, not dispatched to the weaker parser.
	ctar := filepath.Join(env.dir, "native.ctar")
	mustCTZIP(t, "pack", "--to", env.recipient, "-o", ctar, src)
	disguised := filepath.Join(env.dir, "disguised.zip")
	if b, err := os.ReadFile(ctar); err != nil {
		t.Fatal(err)
	} else if err := os.WriteFile(disguised, b, 0600); err != nil {
		t.Fatal(err)
	}
	requireCTZIPCode(t, 4, "extract", disguised, "-o", filepath.Join(env.dir, "disguised-out"), "--vault", env.vault, "--passphrase-file", env.passFile)
	requireNoStaging(t, env.dir)
}

func writeTestTar(t *testing.T, path, root string) {
	t.Helper()
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	tw := tar.NewWriter(f)
	err = filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, p)
		if err != nil || rel == "." {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		name := filepath.ToSlash(rel)
		if d.IsDir() {
			return tw.WriteHeader(&tar.Header{Name: name + "/", Mode: 0755, Typeflag: tar.TypeDir, ModTime: time.Unix(0, 0)})
		}
		h := &tar.Header{Name: name, Mode: 0644, Size: info.Size(), Typeflag: tar.TypeReg, ModTime: time.Unix(0, 0)}
		if err := tw.WriteHeader(h); err != nil {
			return err
		}
		bf, err := os.Open(p)
		if err != nil {
			return err
		}
		_, cpErr := io.Copy(tw, bf)
		_ = bf.Close()
		return cpErr
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
}

func writeTestZip(t *testing.T, path, root string) {
	t.Helper()
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(f)
	err = filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, p)
		if err != nil || rel == "." {
			return err
		}
		name := filepath.ToSlash(rel)
		if d.IsDir() {
			_, err := zw.Create(name + "/")
			return err
		}
		w, err := zw.Create(name)
		if err != nil {
			return err
		}
		bf, err := os.Open(p)
		if err != nil {
			return err
		}
		_, cpErr := io.Copy(w, bf)
		_ = bf.Close()
		return cpErr
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
}
