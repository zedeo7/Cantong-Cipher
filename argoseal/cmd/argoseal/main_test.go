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

func runCLI(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	code := run(args, &stdout, &stderr)
	return code, stdout.String(), stderr.String()
}

func TestRunUsageVersionAndSimpleErrors(t *testing.T) {
	code, stdout, stderr := runCLI(t)
	if code != 2 || stdout != "" || !strings.HasPrefix(stderr, "argoseal: ") {
		t.Errorf("no args: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	code, stdout, stderr = runCLI(t, "--version")
	if code != 0 || !strings.Contains(stdout, "3.0.0") || stderr != "" {
		t.Errorf("--version: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	code, stdout, stderr = runCLI(t, "--help")
	if code != 0 || stderr != "" {
		t.Errorf("--help: code=%d stderr=%q", code, stderr)
	}
	for _, word := range []string{"seal", "open", "pack", "unpack", "inspect", "selftest"} {
		if !strings.Contains(stdout, word) {
			t.Errorf("--help does not mention %s", word)
		}
	}
	for _, args := range [][]string{
		{"frobnicate"},
		{"seal"},
		{"open"},
		{"pack"},
		{"unpack"},
		{"inspect"},
		{"seal", "--passphrase-file"},
		{"seal", "--force", "x", "-o", "y"},
		{"seal", "--password", "secret", "x", "-o", "y"},
		{"inspect", "--json", "--bogus", "x"},
		{"selftest", "extra"},
	} {
		code, stdout, stderr = runCLI(t, args...)
		if code != 2 {
			t.Errorf("args %q: code=%d, want 2 (stderr=%q)", args, code, stderr)
		}
		if stdout != "" {
			t.Errorf("args %q: usage failure wrote stdout %q", args, stdout)
		}
		if !strings.HasPrefix(stderr, "argoseal: ") || strings.Count(strings.TrimSuffix(stderr, "\n"), "\n") != 0 {
			t.Errorf("args %q: diagnostic is not a single prefixed line: %q", args, stderr)
		}
	}
	code, stdout, _ = runCLI(t, "selftest")
	if code != 0 || !strings.Contains(stdout, "通过") {
		t.Errorf("selftest: code=%d stdout=%q", code, stdout)
	}
}

func TestParseArgsFlagForms(t *testing.T) {
	o, err := parseArgs([]string{"in", "-o", "out", "--profile=fast", "--keyfile", "k", "--passphrase-file=pw"}, sealFlags)
	if err != nil {
		t.Fatal(err)
	}
	if len(o.positionals) != 1 || o.positionals[0] != "in" || o.output != "out" || o.profile != "fast" || o.keyfile != "k" || o.passphraseFile != "pw" {
		t.Errorf("unexpected parse: %+v", o)
	}
	o, err = parseArgs([]string{"--profile", "fast", "--", "-weird-name"}, sealFlags)
	if err != nil || len(o.positionals) != 1 || o.positionals[0] != "-weird-name" || o.profile != "fast" {
		t.Errorf("-- terminator parse: %+v err=%v", o, err)
	}
	for _, args := range [][]string{
		{"--unknown", "x"},
		{"--profile", "fast", "--profile", "balanced"},
		{"--json"},
		{"-x"},
		{"--profile"},
	} {
		if _, err := parseArgs(args, sealFlags); err == nil {
			t.Errorf("parseArgs(%q) error = %v, want usage error", args, err)
		}
	}
	// --json is only allowed for inspect.
	if _, err := parseArgs([]string{"--json"}, inspectFlags); err != nil {
		t.Errorf("inspect --json rejected: %v", err)
	}
	if _, err := parseArgs([]string{"--profile=fast", "-o=out", "in"}, sealFlags); err != nil {
		t.Errorf("equals forms rejected: %v", err)
	}
}

func TestPassphraseFileLineEndingsAndWhitespace(t *testing.T) {
	dir := t.TempDir()
	cases := []struct {
		name string
		data string
		want string
	}{
		{"none", " pass phrase \t", " pass phrase \t"},
		{"lf", "pass phrase\n", "pass phrase"},
		{"crlf", "pass phrase\r\n", "pass phrase"},
		{"cr", "pass phrase\r", "pass phrase"},
		{"two lf leaves one", "pass\n\n", "pass\n"},
		{"leading and trailing spaces preserved", "  spaced  \n", "  spaced  "},
		{"crlf leaves earlier cr", "x\r\r\n", "x\r"},
	}
	for i, tc := range cases {
		path := filepath.Join(dir, "pw-"+string(rune('a'+i)))
		if err := os.WriteFile(path, []byte(tc.data), 0600); err != nil {
			t.Fatal(err)
		}
		got, err := loadPassphraseFile(path)
		if err != nil || string(got) != tc.want {
			t.Errorf("%s: got %q err=%v, want %q", tc.name, got, err, tc.want)
		}
	}
	for _, data := range []string{"", "\n", "\r", "\r\n"} {
		path := filepath.Join(dir, "empty")
		if err := os.WriteFile(path, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := loadPassphraseFile(path); err == nil {
			t.Errorf("passphrase file %q was accepted", data)
		}
	}
	// At most 1 MiB + 2 bytes are read from a passphrase file.
	path := filepath.Join(dir, "huge")
	if err := os.WriteFile(path, bytes.Repeat([]byte{'a'}, maxPassphraseFileRead+1), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadPassphraseFile(path); err == nil {
		t.Errorf("oversized passphrase file was accepted")
	}
}

func TestNoTerminalWithoutPassphraseFileIsUsageError(t *testing.T) {
	dir := t.TempDir()
	pw := filepath.Join(dir, "pw")
	if err := os.WriteFile(pw, []byte("ArgoSeal CLI Go test passphrase\n"), 0600); err != nil {
		t.Fatal(err)
	}
	in := filepath.Join(dir, "in")
	if err := os.WriteFile(in, []byte("payload"), 0600); err != nil {
		t.Fatal(err)
	}
	// Replace stdin with the null device so the test itself can never block on
	// a terminal prompt, regardless of how `go test` was launched.
	devnull, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer devnull.Close()
	saved := os.Stdin
	os.Stdin = devnull
	defer func() { os.Stdin = saved }()

	var stdout, stderr bytes.Buffer
	code := run([]string{"seal", "--profile", "fast", in, "-o", filepath.Join(dir, "out")}, &stdout, &stderr)
	if code != exitUsage {
		t.Errorf("seal without a terminal or --passphrase-file: code=%d, want %d; stderr=%q", code, exitUsage, stderr.String())
	}
	if stdout.Len() != 0 || !strings.Contains(stderr.String(), "--passphrase-file") {
		t.Errorf("unexpected no-terminal diagnostic: stdout=%q stderr=%q", stdout.String(), stderr.String())
	}
	if _, err := os.Lstat(filepath.Join(dir, "out")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("no-terminal failure created the output")
	}
}

func TestRunSealOpenInspectAndFailureCodes(t *testing.T) {
	dir := t.TempDir()
	pw := filepath.Join(dir, "pw")
	wrong := filepath.Join(dir, "wrong")
	if err := os.WriteFile(pw, []byte("ArgoSeal CLI Go test passphrase\r\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(wrong, []byte("not the ArgoSeal test passphrase\n"), 0600); err != nil {
		t.Fatal(err)
	}
	plain := bytes.Repeat([]byte("0123456789abcdef"), 70000)
	in := filepath.Join(dir, "in.bin")
	if err := os.WriteFile(in, plain, 0600); err != nil {
		t.Fatal(err)
	}
	arc := filepath.Join(dir, "arc.aseal")
	code, stdout, stderr := runCLI(t, "seal", "--profile", "fast", "--passphrase-file", pw, in, "-o", arc)
	if code != 0 || stdout != "" || stderr != "" {
		t.Fatalf("seal: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	out := filepath.Join(dir, "out.bin")
	code, _, stderr = runCLI(t, "open", "--passphrase-file", pw, arc, "-o", out)
	if code != 0 || stderr != "" {
		t.Fatalf("open: code=%d stderr=%q", code, stderr)
	}
	got, err := os.ReadFile(out)
	if err != nil || !bytes.Equal(got, plain) {
		t.Fatalf("open output mismatch: err=%v len=%d", err, len(got))
	}
	code, stdout, _ = runCLI(t, "inspect", "--json", arc)
	if code != 0 {
		t.Fatalf("inspect: code=%d", code)
	}
	var doc map[string]interface{}
	if err := json.Unmarshal([]byte(stdout), &doc); err != nil {
		t.Fatalf("inspect JSON: %v (%q)", err, stdout)
	}
	if v, ok := doc["authenticated"].(bool); !ok || v {
		t.Errorf("inspect authenticated field = %#v, want boolean false", doc["authenticated"])
	}
	if w, _ := doc["warning"].(string); strings.TrimSpace(w) == "" {
		t.Errorf("inspect JSON has no warning text")
	}
	params, _ := doc["params"].(map[string]interface{})
	if params == nil || params["memory_kib"] != float64(64<<10) || params["time"] != float64(2) || params["threads"] != float64(1) || params["rom_rounds"] != float64(32) {
		t.Errorf("inspect JSON params = %#v, want fast profile values", params)
	}

	// Wrong passphrase: exit 3, no output, no secret leakage.
	wrongOut := filepath.Join(dir, "wrong-out.bin")
	code, stdout, stderr = runCLI(t, "open", "--passphrase-file", wrong, arc, "-o", wrongOut)
	if code != exitAuth || stdout != "" || !strings.HasPrefix(stderr, "argoseal: 认证失败: ") {
		t.Errorf("wrong passphrase: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	if strings.Contains(stderr, "not the ArgoSeal") || strings.Contains(stderr, string(plain[:32])) {
		t.Errorf("auth diagnostic leaked a secret: %q", stderr)
	}
	if _, err := os.Lstat(wrongOut); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("wrong passphrase created output")
	}
	authStderr := stderr

	// Tampered data: the same unified authentication message, exit 3.
	data, err := os.ReadFile(arc)
	if err != nil {
		t.Fatal(err)
	}
	data[134+8+10] ^= 0x01
	tampered := filepath.Join(dir, "tampered.aseal")
	if err := os.WriteFile(tampered, data, 0600); err != nil {
		t.Fatal(err)
	}
	tamperOut := filepath.Join(dir, "tamper-out.bin")
	code, stdout, stderr = runCLI(t, "open", "--passphrase-file", pw, tampered, "-o", tamperOut)
	if code != exitAuth || stdout != "" || stderr != authStderr {
		t.Errorf("tampered data: code=%d stdout=%q stderr=%q, want same as wrong password (%q)", code, stdout, stderr, authStderr)
	}
	if _, err := os.Lstat(tamperOut); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("tampered data created output")
	}

	// Truncation: exit 4, no output.
	trunc := filepath.Join(dir, "trunc.aseal")
	original, err := os.ReadFile(arc)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(trunc, original[:len(original)-1], 0600); err != nil {
		t.Fatal(err)
	}
	truncOut := filepath.Join(dir, "trunc-out.bin")
	code, _, _ = runCLI(t, "open", "--passphrase-file", pw, trunc, "-o", truncOut)
	if code != exitFormat {
		t.Errorf("truncated archive: code=%d, want %d", code, exitFormat)
	}
	if _, err := os.Lstat(truncOut); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("truncated archive created output")
	}

	// Existing target: exit 6, contents unchanged, no staging leftovers.
	existing := filepath.Join(dir, "existing.bin")
	if err := os.WriteFile(existing, []byte("KEEP"), 0600); err != nil {
		t.Fatal(err)
	}
	code, _, _ = runCLI(t, "open", "--passphrase-file", pw, arc, "-o", existing)
	if code != exitPolicy {
		t.Errorf("existing output: code=%d, want %d", code, exitPolicy)
	}
	if got, _ := os.ReadFile(existing); string(got) != "KEEP" {
		t.Errorf("existing output was modified: %q", got)
	}
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if strings.Contains(e.Name(), ".argoseal-partial-") {
			t.Errorf("staging leftover after CLI operations: %q", e.Name())
		}
	}
}
