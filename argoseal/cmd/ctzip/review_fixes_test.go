package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	yeka "github.com/yeka/zip"
)

// These public review fixtures were generated with 7-Zip 21.07 by the
// independent P0 review probes: stored.7z (plain Store), crc-invalid.7z (one
// stored byte flipped, only CRC detects it) and aes-copy.7z (Store + AES-256,
// plaintext header). The two *-source.txt files are the expected plaintext.
func TestSevenZipCRCAndWrongPasswordRejected(t *testing.T) {
	reviewDir := filepath.Join("testdata", "review")
	wantStored, err := os.ReadFile(filepath.Join(reviewDir, "stored-source.txt"))
	if err != nil {
		t.Fatal(err)
	}
	// Plain Store baseline.
	outDir := filepath.Join(t.TempDir(), "stored-out")
	mustCTZIP(t, "extract", filepath.Join(reviewDir, "stored.7z"), "-o", outDir)
	got, err := os.ReadFile(filepath.Join(outDir, "important.txt"))
	if err != nil || !bytes.Equal(got, wantStored) {
		t.Fatalf("plain stored 7z content differs: %v", err)
	}

	// CRC-only corruption must not commit, even though bodgit/sevenzip's reader
	// returns EOF at the declared length and its Close reports nil.
	badParent := t.TempDir()
	badOut := filepath.Join(badParent, "crc-invalid-out")
	code, _, errText := runCTZIP("extract", filepath.Join(reviewDir, "crc-invalid.7z"), "-o", badOut)
	if code != 4 {
		t.Fatalf("CRC-invalid stored 7z: exit %d, want 4; stderr=%s", code, errText)
	}
	if !strings.Contains(errText, "CRC32") || strings.Contains(errText, "Vault 口令错误") {
		t.Fatalf("CRC-invalid 7z diagnostic is not accurate: %s", errText)
	}
	if _, err := os.Stat(badOut); !os.IsNotExist(err) {
		t.Fatal("CRC-invalid 7z committed a target")
	}
	requireNoStaging(t, badParent)

	// AES-256 + Store: a wrong password can produce the right number of random
	// bytes. Only independent CRC32 verification (plus the header checks) makes
	// this a clean failure; no random output may be committed.
	const correct = "review-throwaway-correct-password"
	const wrong = "review-throwaway-wrong-password"
	correctFile := filepath.Join(t.TempDir(), "correct.txt")
	wrongFile := filepath.Join(t.TempDir(), "wrong.txt")
	if err := os.WriteFile(correctFile, []byte(correct+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(wrongFile, []byte(wrong+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	wantAES, err := os.ReadFile(filepath.Join(reviewDir, "aes-copy-source.txt"))
	if err != nil {
		t.Fatal(err)
	}
	aesOut := filepath.Join(t.TempDir(), "aes-out")
	mustCTZIP(t, "extract", filepath.Join(reviewDir, "aes-copy.7z"), "-o", aesOut, "--password-file", correctFile)
	got, err = os.ReadFile(filepath.Join(aesOut, "important.txt"))
	if err != nil || !bytes.Equal(got, wantAES) {
		t.Fatalf("AES+Copy correct password content differs: %v", err)
	}
	wrongParent := t.TempDir()
	wrongOut := filepath.Join(wrongParent, "aes-wrong-out")
	code, _, errText = runCTZIP("extract", filepath.Join(reviewDir, "aes-copy.7z"), "-o", wrongOut, "--password-file", wrongFile)
	if code != 3 {
		t.Fatalf("AES+Copy wrong password: exit %d, want 3; stderr=%s", code, errText)
	}
	if !strings.Contains(errText, "CRC32") || strings.Contains(errText, "Vault 口令错误") {
		t.Fatalf("AES+Copy wrong-password diagnostic is not accurate: %s", errText)
	}
	if _, err := os.Stat(wrongOut); !os.IsNotExist(err) {
		t.Fatal("AES+Copy wrong password committed random bytes")
	}
	requireNoStaging(t, wrongParent)

	// Bit flip in the encrypted data of the same AES+Copy archive: must also
	// fail and never commit, regardless of which layer reports the corruption.
	raw, err := os.ReadFile(filepath.Join(reviewDir, "aes-copy.7z"))
	if err != nil {
		t.Fatal(err)
	}
	flipped := append([]byte(nil), raw...)
	flipped[64] ^= 0x01
	badAES := filepath.Join(t.TempDir(), "aes-copy-bitflip.7z")
	if err := os.WriteFile(badAES, flipped, 0600); err != nil {
		t.Fatal(err)
	}
	flipParent := t.TempDir()
	flipOut := filepath.Join(flipParent, "aes-flip-out")
	code, _, errText = runCTZIP("extract", badAES, "-o", flipOut, "--password-file", correctFile)
	if code == 0 {
		t.Fatalf("bit-flipped AES+Copy 7z unexpectedly succeeded; stderr=%s", errText)
	}
	if _, err := os.Stat(flipOut); !os.IsNotExist(err) {
		t.Fatal("bit-flipped AES+Copy 7z committed a target")
	}
	requireNoStaging(t, flipParent)
}

func writeMixedAESPlainZIP(t *testing.T, path, password string) {
	t.Helper()
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	zw := yeka.NewWriter(f)
	h := &yeka.FileHeader{Name: "secret.txt", Method: yeka.Deflate}
	h.SetPassword(password)
	h.SetEncryptionMethod(yeka.AES256Encryption)
	w, err := zw.CreateHeader(h)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte("encrypted member\n")); err != nil {
		t.Fatal(err)
	}
	h = &yeka.FileHeader{Name: "injected.txt", Method: yeka.Deflate}
	w, err = zw.CreateHeader(h)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte("attacker-chosen plaintext member\n")); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestExtractRejectsMixedEncryptedPlainZIP(t *testing.T) {
	parent := t.TempDir()
	zipPath := filepath.Join(parent, "mixed.zip")
	password := "review-throwaway-correct-password"
	writeMixedAESPlainZIP(t, zipPath, password)
	passFile := filepath.Join(t.TempDir(), "pass.txt")
	if err := os.WriteFile(passFile, []byte(password+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(parent, "mixed-out")
	code, _, errText := runCTZIP("extract", zipPath, "-o", out, "--password-file", passFile)
	if code != 4 {
		t.Fatalf("mixed AES/plain ZIP: exit %d, want 4; stderr=%s", code, errText)
	}
	if !strings.Contains(errText, "混合") || strings.Contains(errText, "Vault 口令错误") {
		t.Fatalf("mixed ZIP diagnostic is not accurate: %s", errText)
	}
	if _, err := os.Stat(out); !os.IsNotExist(err) {
		t.Fatal("mixed AES/plain ZIP committed a target")
	}
	requireNoStaging(t, parent)
}

func TestZIPWrongPasswordDiagnosticAndPortableLayoutTamper(t *testing.T) {
	env := newTestEnv(t, t.TempDir(), testPassphrase)
	src := filepath.Join(env.dir, "source")
	makeSourceTree(t, src)
	zipPath := filepath.Join(env.dir, "bridge.portable.zip")
	keyPath := filepath.Join(env.dir, "bridge.portable.ctkey")
	mustCTZIP(t, "export-portable", src, "-o", zipPath, "--to", env.recipient)
	keyLine, _ := mustCTZIP(t, "key-unlock", "-i", keyPath, "--vault", env.vault, "--passphrase-file", env.passFile, "--reveal")
	key := strings.TrimSpace(keyLine)

	// Wrong password / HMAC failure must report the ZIP category, not the
	// generic A2/Vault authentication text.
	wrong := filepath.Join(t.TempDir(), "wrong.pass")
	if err := os.WriteFile(wrong, []byte(fixtureWrongKey+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	wpParent := t.TempDir()
	code, _, errText := runCTZIP("extract", zipPath, "-o", filepath.Join(wpParent, "wrong-out"), "--password-file", wrong)
	if code != 3 {
		t.Fatalf("wrong AES ZIP password: exit %d, want 3; stderr=%s", code, errText)
	}
	if !strings.Contains(errText, "ZIP 条目") || !strings.Contains(errText, "WinZip AES") || strings.Contains(errText, "Vault 口令错误") {
		t.Fatalf("wrong-password error is still misleading: %s", errText)
	}
	requireNoStaging(t, wpParent)

	raw, err := os.ReadFile(zipPath)
	if err != nil {
		t.Fatal(err)
	}
	// Rename only the local-header name a.txt -> b.txt; the central directory
	// and all encrypted data remain byte-identical. yeka alone would accept it.
	loc := bytes.Index(raw, []byte("a.txt"))
	if loc < 0 {
		t.Fatal("bridge ZIP does not contain expected local name a.txt")
	}
	localRename := append([]byte(nil), raw...)
	localRename[loc] = 'b'
	localRenamePath := filepath.Join(env.dir, "local-rename.portable.zip")
	if err := os.WriteFile(localRenamePath, localRename, 0600); err != nil {
		t.Fatal(err)
	}
	code, out, errText := runCTZIP("key-unlock", "-i", keyPath, "--portable", localRenamePath, "--vault", env.vault, "--passphrase-file", env.passFile, "--reveal")
	if code != 4 {
		t.Fatalf("local/central name mismatch: exit %d, want 4; stdout=%q stderr=%s", code, out, errText)
	}
	if strings.Contains(out, key) || strings.Contains(errText, key) {
		t.Fatal("key leaked on local/central layout rejection")
	}

	// Trailing bytes after the EOCD must be rejected, not silently ignored.
	trailingPath := filepath.Join(env.dir, "trailing.portable.zip")
	trailing := append(append([]byte(nil), raw...), []byte("JUNK")...)
	if err := os.WriteFile(trailingPath, trailing, 0600); err != nil {
		t.Fatal(err)
	}
	code, out, errText = runCTZIP("key-unlock", "-i", keyPath, "--portable", trailingPath, "--vault", env.vault, "--passphrase-file", env.passFile, "--reveal")
	if code != 4 {
		t.Fatalf("trailing bytes after EOCD: exit %d, want 4; stdout=%q stderr=%s", code, out, errText)
	}
	if strings.Contains(out, key) || strings.Contains(errText, key) {
		t.Fatal("key leaked on trailing-data rejection")
	}
}
