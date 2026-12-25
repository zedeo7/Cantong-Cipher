package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeCLITestFile(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
}

func TestT1CLIHelpVersionExperimentalGateAndCompressUsage(t *testing.T) {
	code, stdout, stderr := runCLI(t, "--version")
	if code != 0 || stdout != "argoseal 3.0.0\n" || stderr != "" {
		t.Errorf("--version: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	code, stdout, stderr = runCLI(t, "--help")
	if code != 0 || stderr != "" {
		t.Errorf("--help: code=%d stderr=%q", code, stderr)
	}
	for _, word := range []string{"cseal", "copen", "cpack", "cunpack", "xseal", "xopen", "xpack", "xunpack", "--experimental", "未验证", "T1X", "--compress"} {
		if !strings.Contains(stdout, word) {
			t.Errorf("--help does not mention %q", word)
		}
	}
	for _, command := range []string{"xseal", "xopen", "xpack", "xunpack"} {
		code, stdout, stderr = runCLI(t, command)
		if code != exitUsage || stdout != "" || !strings.Contains(stderr, t1XGateMessage) {
			t.Errorf("%s without --experimental: code=%d stdout=%q stderr=%q", command, code, stdout, stderr)
		}
		code, stdout, stderr = runCLI(t, command, "--help")
		if code != exitUsage || stdout != "" || !strings.Contains(stderr, t1XGateMessage) {
			t.Errorf("%s --help without --experimental: code=%d stdout=%q stderr=%q", command, code, stdout, stderr)
		}
		code, stdout, stderr = runCLI(t, command, "--experimental", "--help")
		if code != 0 || stderr != "" || !strings.Contains(stdout, "EXPERIMENTAL") || !strings.Contains(stdout, "未验证") {
			t.Errorf("%s --experimental --help: code=%d stdout=%q stderr=%q", command, code, stdout, stderr)
		}
	}
	dir := t.TempDir()
	pw := filepath.Join(dir, "pw")
	in := filepath.Join(dir, "in")
	writeCLITestFile(t, pw, []byte("ArgoSeal T1 CLI usage passphrase\n"))
	writeCLITestFile(t, in, []byte("usage input"))
	out := filepath.Join(dir, "out")
	code, stdout, stderr = runCLI(t, "cseal", "--profile", "fast", "--compress", "gzip", "--passphrase-file", pw, in, "-o", out)
	if code != exitUsage || stdout != "" || !strings.Contains(stderr, "无效 compress") {
		t.Errorf("invalid --compress: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	if _, err := os.Lstat(out); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("invalid --compress created output: %v", err)
	}
	for _, args := range [][]string{
		{"cseal", "--experimental", "--passphrase-file", pw, in, "-o", out},
		{"xseal", "--experimental=1", "--passphrase-file", pw, in, "-o", out},
		{"xseal", "--experimental", "--compress", "brotli", "--passphrase-file", pw, in, "-o", out},
		{"copen", "--compress", "none", "--passphrase-file", pw, in, "-o", out},
	} {
		code, stdout, stderr = runCLI(t, args...)
		if code != exitUsage || stdout != "" {
			t.Errorf("args %q: code=%d stdout=%q stderr=%q", args, code, stdout, stderr)
		}
	}
}

func TestT1CLICSealCOpenAllCompressAndInspectJSON(t *testing.T) {
	dir := t.TempDir()
	pw := filepath.Join(dir, "pw")
	key := filepath.Join(dir, "key")
	in := filepath.Join(dir, "input.zip")
	plain := bytes.Repeat([]byte("PK\x03\x04 fake zip payload ArgoSeal T1 CLI 0123456789\n"), 5000)
	writeCLITestFile(t, pw, []byte("ArgoSeal T1 CLI passphrase\r\n"))
	writeCLITestFile(t, key, []byte("ArgoSeal T1 CLI keyfile"))
	writeCLITestFile(t, in, plain)
	for i, compress := range []string{"auto", "none", "deflate", "zstd"} {
		arc := filepath.Join(dir, "c-"+compress+".aseal")
		out := filepath.Join(dir, "c-"+compress+".out")
		code, stdout, stderr := runCLI(t, "cseal", "--profile=fast", "--compress="+compress, "--keyfile", key, "--passphrase-file", pw, in, "-o", arc)
		if code != 0 || stdout != "" || stderr != "" {
			t.Fatalf("cseal %s: code=%d stdout=%q stderr=%q", compress, code, stdout, stderr)
		}
		raw, err := os.ReadFile(arc)
		if err != nil || !bytes.HasPrefix(raw, []byte("ARGSEAL2")) || len(raw) <= 134 {
			t.Fatalf("cseal %s did not write ARGSEAL2 archive: err=%v", compress, err)
		}
		code, stdout, stderr = runCLI(t, "copen", "--passphrase-file", pw, "--keyfile", key, arc, "-o", out)
		if code != 0 || stdout != "" || stderr != "" {
			t.Fatalf("copen %s: code=%d stdout=%q stderr=%q", compress, code, stdout, stderr)
		}
		got, err := os.ReadFile(out)
		if err != nil || !bytes.Equal(got, plain) {
			t.Fatalf("copen %s plaintext mismatch (err=%v len=%d)", compress, err, len(got))
		}
		if i == 0 {
			for _, extra := range []string{"--json"} {
				code, stdout, stderr = runCLI(t, "inspect", extra, arc)
				if code != 0 || stderr != "" {
					t.Fatalf("inspect T1 %s: code=%d stderr=%q", extra, code, stderr)
				}
			}
			var doc map[string]interface{}
			if err := json.Unmarshal([]byte(stdout), &doc); err != nil {
				t.Fatalf("inspect T1 JSON: %v (%q)", err, stdout)
			}
			if doc["authenticated"] != false || doc["format"] != "ArgoSeal-T1" || doc["version"] != float64(2) ||
				doc["suite_id"] != float64(2) || doc["kdf_id"] != float64(2) || doc["transform_id"] != float64(0) ||
				doc["experimental"] != false || doc["payload_kind"] != float64(1) {
				t.Errorf("unexpected T1 inspect JSON: %#v", doc)
			}
			if w, _ := doc["warning"].(string); strings.TrimSpace(w) == "" {
				t.Error("T1 inspect JSON warning is empty")
			}
		}
	}
	arc := filepath.Join(dir, "c-auto.aseal")
	code, stdout, stderr := runCLI(t, "inspect", arc)
	if code != 0 || stderr != "" || !strings.Contains(stdout, "authenticated: false") || !strings.Contains(stdout, "transform_id: 0") || !strings.Contains(stdout, "experimental: false") {
		t.Errorf("T1 text inspect: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}

	// Wrong password/keyfile, tampering and truncation: exit codes and no
	// final output or staging residue.
	wrong := filepath.Join(dir, "wrong")
	writeCLITestFile(t, wrong, []byte("not the T1 CLI passphrase\n"))
	badOut := filepath.Join(dir, "bad-out")
	code, stdout, stderr = runCLI(t, "copen", "--passphrase-file", wrong, "--keyfile", key, arc, "-o", badOut)
	if code != exitAuth || stdout != "" || !strings.HasPrefix(stderr, "argoseal: 认证失败: ") {
		t.Errorf("copen wrong password: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	if _, err := os.Lstat(badOut); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("copen wrong password created output")
	}
	raw, _ := os.ReadFile(arc)
	tampered := append([]byte(nil), raw...)
	tampered[134+8+3] ^= 0x01
	tamperedPath := filepath.Join(dir, "tampered.aseal")
	writeCLITestFile(t, tamperedPath, tampered)
	code, stdout, stderr = runCLI(t, "copen", "--passphrase-file", pw, "--keyfile", key, tamperedPath, "-o", badOut)
	if code != exitAuth || stdout != "" {
		t.Errorf("copen tampered data: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	if _, err := os.Lstat(badOut); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("copen tampered data created output")
	}
	truncatedPath := filepath.Join(dir, "truncated.aseal")
	writeCLITestFile(t, truncatedPath, raw[:len(raw)-1])
	code, _, _ = runCLI(t, "copen", "--passphrase-file", pw, "--keyfile", key, truncatedPath, "-o", badOut)
	if code != exitFormat {
		t.Errorf("copen truncated: code=%d, want %d", code, exitFormat)
	}
	existing := filepath.Join(dir, "existing")
	writeCLITestFile(t, existing, []byte("KEEP"))
	code, _, _ = runCLI(t, "copen", "--passphrase-file", pw, "--keyfile", key, arc, "-o", existing)
	if code != exitPolicy {
		t.Errorf("copen existing destination: code=%d, want %d", code, exitPolicy)
	}
	if got, _ := os.ReadFile(existing); string(got) != "KEEP" {
		t.Error("copen replaced existing destination")
	}
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if strings.Contains(e.Name(), ".argoseal-partial-") {
			t.Errorf("CLI leftover staging file: %q", e.Name())
		}
	}
}

func TestT1CLIXCommandsInspectCrossReject(t *testing.T) {
	dir := t.TempDir()
	pw := filepath.Join(dir, "pw")
	key := filepath.Join(dir, "key")
	in := filepath.Join(dir, "input.bin")
	plain := bytes.Repeat([]byte("T1X CLI experimental command payload\n"), 1000)
	writeCLITestFile(t, pw, []byte("ArgoSeal T1X CLI passphrase\n"))
	writeCLITestFile(t, key, []byte("ArgoSeal T1X CLI keyfile"))
	writeCLITestFile(t, in, plain)
	xarc := filepath.Join(dir, "x.aseal")
	code, stdout, stderr := runCLI(t, "xseal", "--experimental", "--profile", "fast", "--compress", "auto", "--keyfile", key, "--passphrase-file", pw, in, "-o", xarc)
	if code != 0 || stdout != "" || !strings.Contains(stderr, "EXPERIMENTAL") || !strings.Contains(stderr, "实验") {
		t.Fatalf("xseal success: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	xout := filepath.Join(dir, "x.out")
	code, stdout, stderr = runCLI(t, "xopen", "--experimental", "--keyfile", key, "--passphrase-file", pw, xarc, "-o", xout)
	if code != 0 || stdout != "" || !strings.Contains(stderr, "EXPERIMENTAL") {
		t.Fatalf("xopen success: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	got, err := os.ReadFile(xout)
	if err != nil || !bytes.Equal(got, plain) {
		t.Fatalf("xopen plaintext mismatch: err=%v len=%d", err, len(got))
	}
	code, stdout, stderr = runCLI(t, "inspect", "--json", xarc)
	if code != 0 || stderr != "" {
		t.Fatalf("inspect T1X: code=%d stderr=%q", code, stderr)
	}
	var doc map[string]interface{}
	if err := json.Unmarshal([]byte(stdout), &doc); err != nil {
		t.Fatal(err)
	}
	if doc["authenticated"] != false || doc["format"] != "ArgoSeal-T1X" || doc["suite_id"] != float64(3) ||
		doc["transform_id"] != float64(1) || doc["experimental"] != true || doc["version"] != float64(2) {
		t.Errorf("unexpected T1X inspect JSON: %#v", doc)
	}
	code, stdout, stderr = runCLI(t, "inspect", xarc)
	if code != 0 || stderr != "" || !strings.Contains(stdout, "EXPERIMENTAL") || !strings.Contains(stdout, "experimental: true") || !strings.Contains(stdout, "transform_id: 1") {
		t.Errorf("T1X text inspect: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}

	// copen rejects T1X and xopen rejects T1; each remains suite-specific.
	rejectOut := filepath.Join(dir, "reject.out")
	code, stdout, stderr = runCLI(t, "copen", "--experimental", "--passphrase-file", pw, xarc, "-o", rejectOut)
	if code != exitUsage || stdout != "" {
		// --experimental is deliberately not a copen option.
		t.Errorf("copen --experimental: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	code, stdout, stderr = runCLI(t, "copen", "--keyfile", key, "--passphrase-file", pw, xarc, "-o", rejectOut)
	if code != exitFormat || stdout != "" {
		t.Errorf("copen T1X suite: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	carc := filepath.Join(dir, "c.aseal")
	code, stdout, stderr = runCLI(t, "cseal", "--profile", "fast", "--compress", "none", "--keyfile", key, "--passphrase-file", pw, in, "-o", carc)
	if code != 0 || stdout != "" || stderr != "" {
		t.Fatalf("cseal: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	code, stdout, stderr = runCLI(t, "xopen", "--experimental", "--keyfile", key, "--passphrase-file", pw, carc, "-o", rejectOut)
	if code != exitFormat || stdout != "" {
		// The EXPLICIT experimental gate only prints a success warning after
		// an X command succeeds; a failed open still returns a format error.
		t.Errorf("xopen T1 suite: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
}

func TestT1CLIPackUnpackRoundTrip(t *testing.T) {
	dir := t.TempDir()
	pw := filepath.Join(dir, "pw")
	key := filepath.Join(dir, "key")
	writeCLITestFile(t, pw, []byte("ArgoSeal T1 CLI pack passphrase\n"))
	writeCLITestFile(t, key, []byte("ArgoSeal T1 CLI pack keyfile"))
	src := filepath.Join(dir, "source")
	if err := os.MkdirAll(filepath.Join(src, "nested", "目录"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(src, "empty-dir"), 0700); err != nil {
		t.Fatal(err)
	}
	content := bytes.Repeat([]byte("cpack/cunpack payload\n"), 500)
	writeCLITestFile(t, filepath.Join(src, "nested", "文件.txt"), content)
	writeCLITestFile(t, filepath.Join(src, "empty.txt"), nil)
	arc := filepath.Join(dir, "packed.aseal")
	code, stdout, stderr := runCLI(t, "cpack", "--profile", "fast", "--compress", "auto", "--keyfile", key, "--passphrase-file", pw, src, "-o", arc)
	if code != 0 || stdout != "" || stderr != "" {
		t.Fatalf("cpack: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	outDir := filepath.Join(dir, "out")
	code, stdout, stderr = runCLI(t, "cunpack", "--keyfile", key, "--passphrase-file", pw, arc, "-o", outDir)
	if code != 0 || stdout != "" || stderr != "" {
		t.Fatalf("cunpack: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	got, err := os.ReadFile(filepath.Join(outDir, "nested", "文件.txt"))
	if err != nil || !bytes.Equal(got, content) {
		t.Errorf("cunpack file mismatch: err=%v", err)
	}
	if info, err := os.Stat(filepath.Join(outDir, "empty-dir")); err != nil || !info.IsDir() {
		t.Errorf("cunpack did not restore empty directory: err=%v", err)
	}
	if got, err := os.ReadFile(filepath.Join(outDir, "empty.txt")); err != nil || len(got) != 0 {
		t.Errorf("cunpack empty file: err=%v len=%d", err, len(got))
	}
	code, stdout, _ = runCLI(t, "inspect", "--json", arc)
	if code != 0 {
		t.Fatalf("inspect packed archive: code=%d", code)
	}
	var doc map[string]interface{}
	if err := json.Unmarshal([]byte(stdout), &doc); err != nil {
		t.Fatal(err)
	}
	if doc["payload_kind"] != float64(2) || doc["suite_id"] != float64(2) {
		t.Errorf("packed inspect: %#v", doc)
	}
	// xpack/xunpack are suite=3 and require the explicit gate.
	xarc := filepath.Join(dir, "xpacked.aseal")
	code, stdout, stderr = runCLI(t, "xpack", "--experimental", "--profile", "fast", "--compress", "none", "--keyfile", key, "--passphrase-file", pw, src, "-o", xarc)
	if code != 0 || stdout != "" || !strings.Contains(stderr, "EXPERIMENTAL") {
		t.Fatalf("xpack: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	xout := filepath.Join(dir, "xout")
	code, stdout, stderr = runCLI(t, "xunpack", "--experimental", "--keyfile", key, "--passphrase-file", pw, xarc, "-o", xout)
	if code != 0 || stdout != "" || !strings.Contains(stderr, "EXPERIMENTAL") {
		t.Fatalf("xunpack: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	got, err = os.ReadFile(filepath.Join(xout, "nested", "文件.txt"))
	if err != nil || !bytes.Equal(got, content) {
		t.Errorf("xunpack file mismatch: err=%v", err)
	}
}
