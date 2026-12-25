package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestA2CLIVaultSealOpenInspect(t *testing.T) {
	dir := t.TempDir()
	pw := filepath.Join(dir, "pw")
	in := filepath.Join(dir, "in.bin")
	plain := bytes.Repeat([]byte("A2 CLI vault and multi-recipient payload\n"), 1000)
	writeCLITestFile(t, pw, []byte("ArgoSeal A2 CLI vault passphrase\n"))
	writeCLITestFile(t, in, plain)
	vault := filepath.Join(dir, "vault")
	code, stdout, stderr := runCLI(t, "vault-init", "--profile", "fast", "--passphrase-file", pw, "-o", vault)
	if code != 0 || stdout != "" || stderr != "" {
		t.Fatalf("vault-init: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	vb, _ := os.ReadFile(vault)
	if !bytes.HasPrefix(vb, []byte("ARGVAULT")) {
		t.Fatal("vault-init output is not ARGVAULT")
	}
	rec := filepath.Join(dir, "recipient.json")
	code, stdout, stderr = runCLI(t, "vault-pub", "-i", vault, "--passphrase-file", pw, "-o", rec)
	if code != 0 || stdout != "" || stderr != "" {
		t.Fatalf("vault-pub: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	arc := filepath.Join(dir, "a2.aseal")
	code, stdout, stderr = runCLI(t, "a2seal", "-o", arc, "--to", rec, "--to="+rec, "--compress=zstd", in)
	if code != 0 || stdout != "" || stderr != "" {
		t.Fatalf("a2seal: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	out := filepath.Join(dir, "out.bin")
	code, stdout, stderr = runCLI(t, "a2open", "-i", arc, "-o", out, "--vault", vault, "--passphrase-file", pw)
	if code != 0 || stdout != "" || stderr != "" {
		t.Fatalf("a2open: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	got, _ := os.ReadFile(out)
	if !bytes.Equal(got, plain) {
		t.Fatal("a2open plaintext mismatch")
	}
	code, stdout, stderr = runCLI(t, "inspect", "--json", arc)
	if code != 0 || stderr != "" {
		t.Fatalf("inspect A2: code=%d stderr=%q", code, stderr)
	}
	var doc map[string]interface{}
	if err := json.Unmarshal([]byte(stdout), &doc); err != nil {
		t.Fatal(err)
	}
	if doc["authenticated"] != false || doc["format"] != "ArgoSeal-A2" || doc["version"] != float64(3) ||
		doc["suite_id"] != float64(4) || doc["transform_id"] != float64(0) || doc["payload_kind"] != float64(1) ||
		doc["slot_count"] != float64(2) || doc["experimental"] != false {
		t.Errorf("unexpected A2 inspect JSON: %#v", doc)
	}
	if w, _ := doc["warning"].(string); strings.TrimSpace(w) == "" {
		t.Error("A2 inspect warning is empty")
	}
	// Missing --to and bad --compress are usage errors.
	code, stdout, _ = runCLI(t, "a2seal", "-o", filepath.Join(dir, "no-to"), in)
	if code != exitUsage || stdout != "" {
		t.Errorf("a2seal without --to: code=%d stdout=%q", code, stdout)
	}
	code, _, _ = runCLI(t, "a2seal", "--to", rec, "--compress", "brotli", "-o", filepath.Join(dir, "bad-codec"), in)
	if code != exitUsage {
		t.Errorf("a2seal invalid --compress: code=%d", code)
	}
	// Wrong Vault passphrase is a unified authentication failure and leaves no
	// recipient output.
	wrong := filepath.Join(dir, "wrong")
	writeCLITestFile(t, wrong, []byte("not the A2 CLI vault passphrase\n"))
	badRec := filepath.Join(dir, "bad-recipient.json")
	code, stdout, stderr = runCLI(t, "vault-pub", "-i", vault, "--passphrase-file", wrong, "-o", badRec)
	if code != exitAuth || stdout != "" || !strings.HasPrefix(stderr, "argoseal: 认证失败: ") {
		t.Errorf("vault-pub wrong pass: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	if _, err := os.Lstat(badRec); !os.IsNotExist(err) {
		t.Error("vault-pub wrong pass created output")
	}
}

func TestA2CLIExperimentalGateCrossRejectAndPack(t *testing.T) {
	dir := t.TempDir()
	pw := filepath.Join(dir, "pw")
	writeCLITestFile(t, pw, []byte("ArgoSeal A2 CLI experimental passphrase\n"))
	vault := filepath.Join(dir, "vault")
	rec := filepath.Join(dir, "rec.json")
	if code, _, stderr := runCLI(t, "vault-init", "--profile", "fast", "--passphrase-file", pw, "-o", vault); code != 0 {
		t.Fatalf("vault-init: %d %s", code, stderr)
	}
	if code, _, stderr := runCLI(t, "vault-pub", "-i", vault, "--passphrase-file", pw, "-o", rec); code != 0 {
		t.Fatalf("vault-pub: %d %s", code, stderr)
	}
	for _, command := range []string{"a2xseal", "a2xopen", "a2xpack", "a2xunpack"} {
		code, stdout, stderr := runCLI(t, command)
		if code != exitUsage || stdout != "" || !strings.Contains(stderr, a2XGateMessage) || !strings.Contains(stderr, "实验") {
			t.Errorf("%s without --experimental: code=%d stdout=%q stderr=%q", command, code, stdout, stderr)
		}
		code, stdout, stderr = runCLI(t, command, "--experimental", "--help")
		if code != 0 || stderr != "" || !strings.Contains(stdout, "EXPERIMENTAL") {
			t.Errorf("%s --experimental --help: code=%d stdout=%q stderr=%q", command, code, stdout, stderr)
		}
	}
	src := filepath.Join(dir, "source")
	if err := os.MkdirAll(filepath.Join(src, "nested", "目录"), 0700); err != nil {
		t.Fatal(err)
	}
	content := bytes.Repeat([]byte("A2 CLI pack/unpack nested file\n"), 200)
	writeCLITestFile(t, filepath.Join(src, "nested", "目录", "文件.txt"), content)
	writeCLITestFile(t, filepath.Join(src, "empty.txt"), nil)
	arc := filepath.Join(dir, "stable.aseal")
	xarc := filepath.Join(dir, "tensor.aseal")
	code, stdout, stderr := runCLI(t, "a2pack", "-o", arc, "--to", rec, "--compress", "auto", src)
	if code != 0 || stdout != "" || stderr != "" {
		t.Fatalf("a2pack: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	outDir := filepath.Join(dir, "out")
	code, stdout, stderr = runCLI(t, "a2unpack", "-i", arc, "-o", outDir, "--vault", vault, "--passphrase-file", pw)
	if code != 0 || stdout != "" || stderr != "" {
		t.Fatalf("a2unpack: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	got, err := os.ReadFile(filepath.Join(outDir, "nested", "目录", "文件.txt"))
	if err != nil || !bytes.Equal(got, content) {
		t.Errorf("a2unpack file mismatch: %v", err)
	}
	// A2-X commands require the gate, print a warning on success, and inspect
	// distinguishes suite 5/transform 2.
	code, stdout, stderr = runCLI(t, "a2xpack", "--experimental", "-o", xarc, "--to", rec, "--compress", "none", src)
	if code != 0 || stdout != "" || !strings.Contains(stderr, "EXPERIMENTAL") || !strings.Contains(stderr, "实验") {
		t.Fatalf("a2xpack: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	xout := filepath.Join(dir, "xout")
	code, stdout, stderr = runCLI(t, "a2xunpack", "--experimental", "-i", xarc, "-o", xout, "--vault", vault, "--passphrase-file", pw)
	if code != 0 || stdout != "" || !strings.Contains(stderr, "EXPERIMENTAL") {
		t.Fatalf("a2xunpack: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	got, err = os.ReadFile(filepath.Join(xout, "nested", "目录", "文件.txt"))
	if err != nil || !bytes.Equal(got, content) {
		t.Errorf("a2xunpack file mismatch: %v", err)
	}
	code, stdout, stderr = runCLI(t, "inspect", "--json", xarc)
	if code != 0 || stderr != "" {
		t.Fatalf("inspect A2X: %d %q", code, stderr)
	}
	var doc map[string]interface{}
	if err := json.Unmarshal([]byte(stdout), &doc); err != nil {
		t.Fatal(err)
	}
	if doc["authenticated"] != false || doc["format"] != "ArgoSeal-A2-X" || doc["suite_id"] != float64(5) ||
		doc["transform_id"] != float64(2) || doc["experimental"] != true || doc["payload_kind"] != float64(2) {
		t.Errorf("unexpected A2X inspect JSON: %#v", doc)
	}
	// Suite-specific readers reject each other with a format error.
	badOut := filepath.Join(dir, "cross.out")
	code, stdout, _ = runCLI(t, "a2open", "-i", xarc, "-o", badOut, "--vault", vault, "--passphrase-file", pw)
	if code != exitFormat || stdout != "" {
		t.Errorf("a2open accepted A2-X: code=%d stdout=%q", code, stdout)
	}
	code, stdout, _ = runCLI(t, "a2xopen", "--experimental", "-i", arc, "-o", badOut, "--vault", vault, "--passphrase-file", pw)
	if code != exitFormat || stdout != "" {
		t.Errorf("a2xopen accepted A2: code=%d stdout=%q", code, stdout)
	}
	// Existing output is never replaced.
	existing := filepath.Join(dir, "existing")
	writeCLITestFile(t, existing, []byte("KEEP"))
	code, _, _ = runCLI(t, "a2open", "-i", arc, "-o", existing, "--vault", vault, "--passphrase-file", pw)
	if code != exitPolicy {
		t.Errorf("a2open existing output: code=%d, want %d", code, exitPolicy)
	}
	if got, _ := os.ReadFile(existing); string(got) != "KEEP" {
		t.Error("a2open replaced existing output")
	}
}
