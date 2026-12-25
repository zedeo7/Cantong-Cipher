package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestNativeDictionariesCompleteAndBilingual(t *testing.T) {
	zh, en := nativeStrings("zh"), nativeStrings("en")
	if len(zh) < 70 {
		t.Fatalf("zh dictionary unexpectedly small: %d", len(zh))
	}
	for key, text := range zh {
		if text == "" {
			t.Errorf("zh key %q is empty", key)
		}
		if _, ok := en[key]; !ok {
			t.Errorf("en dictionary lacks key %q", key)
		}
	}
	for key, text := range en {
		if text == "" {
			t.Errorf("en key %q is empty", key)
		}
		if _, ok := zh[key]; !ok {
			t.Errorf("zh dictionary lacks key %q", key)
		}
	}
	for _, key := range []string{
		"tab.pack", "tab.extract", "tab.bridge", "tab.key", "common.browse", "common.addKeys",
		"pack.create", "extract.run", "bridge.export", "key.verify", "key.reveal", "key.copy",
		"footer.native", "footer.portable", "footer.versionFmt", "bridge.warning", "key.confirm",
	} {
		if zh[key] == "" || en[key] == "" {
			t.Errorf("critical key %q missing", key)
		}
	}
	if !strings.Contains(zh["footer.native"], "Cantong-S") || !strings.Contains(zh["footer.portable"], "降级") {
		t.Fatal("zh security footer no longer distinguishes native .ctar from portable ZIP")
	}
	if !strings.Contains(en["footer.native"], "Cantong-S") || !strings.Contains(en["footer.portable"], "downgraded") {
		t.Fatal("en security footer no longer distinguishes native .ctar from portable ZIP")
	}
	if zh["tab.key"] == en["tab.key"] || zh["pack.create"] == en["pack.create"] {
		t.Fatal("language switch would not change key visible labels")
	}
}

func TestParseNativeArgs(t *testing.T) {
	opts, err := parseNativeArgs(nil)
	if err != nil || opts.lang != "zh" {
		t.Fatalf("default opts=%+v err=%v", opts, err)
	}
	if opts, err = parseNativeArgs([]string{"--lang=en"}); err != nil || opts.lang != "en" {
		t.Fatalf("--lang=en opts=%+v err=%v", opts, err)
	}
	if opts, err = parseNativeArgs([]string{"--lang", "zh"}); err != nil || opts.lang != "zh" {
		t.Fatalf("--lang zh opts=%+v err=%v", opts, err)
	}
	if opts, err = parseNativeArgs([]string{"--help"}); err != nil || !opts.help {
		t.Fatalf("--help opts=%+v err=%v", opts, err)
	}
	if opts, err = parseNativeArgs([]string{"--version"}); err != nil || !opts.version {
		t.Fatalf("--version opts=%+v err=%v", opts, err)
	}
	for _, bad := range [][]string{
		{"--lang", "fr"}, {"--listen", "127.0.0.1:0"}, {"pack"}, {"--bogus"}, {"--lang"},
	} {
		if _, err := parseNativeArgs(bad); err == nil {
			t.Errorf("parseNativeArgs(%q) unexpectedly succeeded", bad)
		}
	}
	if !strings.Contains(nativeUsageText, "CTZIP.exe") || !strings.Contains(nativeUsageText, "no browser") {
		t.Fatal("native usage text is incomplete")
	}
}

func TestNativePackArgs(t *testing.T) {
	form := nativePackForm{
		SourceDir:     `C:\data\--source with spaces`,
		RecipientsRaw: " alice.json \r\n\r\n  C:\\keys\\bob.json\n",
		Out:           `C:\out\archive.CTAR`,
		ProfileIndex:  2,
	}
	args, errKey := nativePackArgs(form)
	if errKey != "" {
		t.Fatalf("unexpected validation error %q", errKey)
	}
	want := []string{"pack", "--to=alice.json", `--to=C:\keys\bob.json`, `--output=C:\out\archive.CTAR`, "--profile=max", "--", `C:\data\--source with spaces`}
	if strings.Join(args, "\x00") != strings.Join(want, "\x00") {
		t.Fatalf("args = %q, want %q", args, want)
	}
	for i, idx := range []int{-1, 0, 1, 2, 99} {
		form.ProfileIndex = idx
		args, _ = nativePackArgs(form)
		wantProfile := []string{"balanced", "fast", "balanced", "max", "balanced"}[i]
		found := false
		for _, a := range args {
			if a == "--profile="+wantProfile {
				found = true
			}
		}
		if !found {
			t.Errorf("profile index %d produced %q, want %q", idx, args, wantProfile)
		}
	}
	cases := []struct {
		form nativePackForm
		key  string
	}{
		{nativePackForm{RecipientsRaw: "a", Out: "x.ctar"}, "err.pack.src.required"},
		{nativePackForm{SourceDir: "s", Out: "x.ctar"}, "err.pack.recipients"},
		{nativePackForm{SourceDir: "s", RecipientsRaw: "\n \r\n", Out: "x.ctar"}, "err.pack.recipients"},
		{nativePackForm{SourceDir: "s", RecipientsRaw: "a"}, "err.pack.out.required"},
		{nativePackForm{SourceDir: "s", RecipientsRaw: "a", Out: "x.zip"}, "err.pack.out.ext"},
	}
	for _, tc := range cases {
		if _, got := nativePackArgs(tc.form); got != tc.key {
			t.Errorf("nativePackArgs(%+v) errKey=%q, want %q", tc.form, got, tc.key)
		}
	}
	many := strings.Repeat("k.json\n", guiMaxRecipients+1)
	if _, got := nativePackArgs(nativePackForm{SourceDir: "s", RecipientsRaw: many, Out: "x.ctar"}); got != "err.too.many.recipients" {
		t.Errorf("too many recipients error = %q", got)
	}
}

func TestNativeExtractArgs(t *testing.T) {
	args, errKey := nativeExtractArgs(nativeExtractForm{
		Archive: `C:\a\secret.ctar`, Out: `C:\out\new`, Vault: `C:\k\v.avlt`,
		PassphraseFile: `C:\k\pass.txt`, MaxOutput: "1GiB",
	})
	if errKey != "" {
		t.Fatal(errKey)
	}
	want := []string{"extract", `--input=C:\a\secret.ctar`, `--output=C:\out\new`, `--vault=C:\k\v.avlt`, `--passphrase-file=C:\k\pass.txt`, "--max-output=1GiB"}
	if strings.Join(args, "\x00") != strings.Join(want, "\x00") {
		t.Fatalf("args = %q, want %q", args, want)
	}
	args, errKey = nativeExtractArgs(nativeExtractForm{Archive: "a.zip", Out: "o", PasswordFile: "pw.txt"})
	if errKey != "" || strings.Join(args, " ") != "extract --input=a.zip --output=o --password-file=pw.txt" {
		t.Fatalf("third-party extract args=%q err=%q", args, errKey)
	}
	args, errKey = nativeExtractArgs(nativeExtractForm{Archive: "A.CTAR", Out: "o", Vault: "v", PassphraseFile: "p"})
	if errKey != "" || len(args) != 5 {
		t.Fatalf("uppercase .CTAR args=%q err=%q", args, errKey)
	}
	cases := []struct {
		form nativeExtractForm
		key  string
	}{
		{nativeExtractForm{Out: "o"}, "err.extract.archive.required"},
		{nativeExtractForm{Archive: "a.zip"}, "err.extract.out.required"},
		{nativeExtractForm{Archive: "a.ctar", Out: "o", PassphraseFile: "p"}, "err.extract.vault.required"},
		{nativeExtractForm{Archive: "a.ctar", Out: "o", Vault: "v"}, "err.extract.passphrase.required"},
		{nativeExtractForm{Archive: "a.zip", Out: "o", Vault: "v"}, "err.extract.passphrase.required"},
	}
	for _, tc := range cases {
		if _, got := nativeExtractArgs(tc.form); got != tc.key {
			t.Errorf("nativeExtractArgs(%+v) errKey=%q, want %q", tc.form, got, tc.key)
		}
	}
}

func TestNativeBridgeArgs(t *testing.T) {
	dirForm := nativeBridgeForm{
		InputMode: nativeBridgeModeDir, SourceDir: `C:\data\dir`, RecipientsRaw: "r1.json\nr2.json",
		OutZip: `C:\out\bridge.portable.zip`, Vault: "stale-vault", PassphraseFile: "stale-pass",
	}
	args, errKey := nativeBridgeArgs(dirForm)
	if errKey != "" {
		t.Fatal(errKey)
	}
	want := []string{"export-portable", `--output=C:\out\bridge.portable.zip`, "--to=r1.json", "--to=r2.json", "--", `C:\data\dir`}
	if strings.Join(args, "\x00") != strings.Join(want, "\x00") {
		t.Fatalf("dir args = %q, want %q", args, want)
	}
	if strings.Join(args, " ") != "export-portable --output=C:\\out\\bridge.portable.zip --to=r1.json --to=r2.json -- C:\\data\\dir" {
		t.Fatalf("unexpected dir args: %q", args)
	}
	if strings.Contains(strings.Join(args, " "), "stale") {
		t.Fatal("directory mode leaked hidden/stale Vault fields into argv")
	}

	ctarForm := nativeBridgeForm{
		InputMode: nativeBridgeModeCtar, InputCtar: `C:\in\secret.ctar`, RecipientsRaw: "r.json",
		Vault: `C:\k\vault.avlt`, PassphraseFile: `C:\k\pass.txt`, OutZip: `C:\out\bridge.zip`,
	}
	args, errKey = nativeBridgeArgs(ctarForm)
	if errKey != "" {
		t.Fatal(errKey)
	}
	want = []string{"export-portable", `--input=C:\in\secret.ctar`, `--output=C:\out\bridge.zip`, "--to=r.json", `--vault=C:\k\vault.avlt`, `--passphrase-file=C:\k\pass.txt`}
	if strings.Join(args, "\x00") != strings.Join(want, "\x00") {
		t.Fatalf("ctar args = %q, want %q", args, want)
	}
	cases := []struct {
		form nativeBridgeForm
		key  string
	}{
		{nativeBridgeForm{RecipientsRaw: "r", InputMode: nativeBridgeModeDir, SourceDir: "s"}, "err.bridge.out.required"},
		{nativeBridgeForm{RecipientsRaw: "r", InputMode: nativeBridgeModeDir, SourceDir: "s", OutZip: "x.ctar"}, "err.bridge.out.zip"},
		{nativeBridgeForm{InputMode: nativeBridgeModeDir, SourceDir: "s", OutZip: "x.zip"}, "err.bridge.recipients"},
		{nativeBridgeForm{RecipientsRaw: "r", InputMode: nativeBridgeModeDir, OutZip: "x.zip"}, "err.bridge.source.required"},
		{nativeBridgeForm{RecipientsRaw: "r", InputMode: nativeBridgeModeCtar, OutZip: "x.zip"}, "err.bridge.ctar.required"},
		{nativeBridgeForm{RecipientsRaw: "r", InputMode: nativeBridgeModeCtar, InputCtar: "a.ctar", OutZip: "x.zip"}, "err.bridge.vault.required"},
		{nativeBridgeForm{RecipientsRaw: "r", InputMode: nativeBridgeModeCtar, InputCtar: "a.ctar", Vault: "v", OutZip: "x.zip"}, "err.bridge.passphrase.required"},
	}
	for _, tc := range cases {
		if _, got := nativeBridgeArgs(tc.form); got != tc.key {
			t.Errorf("nativeBridgeArgs(%+v) errKey=%q, want %q", tc.form, got, tc.key)
		}
	}
}

func TestNativeUnlockArgs(t *testing.T) {
	base := nativeUnlockForm{Ctkey: `C:\k\a.ctkey`, Vault: `C:\k\v.avlt`, PassphraseFile: `C:\k\p.txt`}
	args, errKey := nativeUnlockArgs(base)
	if errKey != "" {
		t.Fatal(errKey)
	}
	for _, want := range []string{"key-unlock", `--input=C:\k\a.ctkey`, `--vault=C:\k\v.avlt`, `--passphrase-file=C:\k\p.txt`, "--verify-only"} {
		if !strings.Contains(strings.Join(args, "\x00"), want) {
			t.Errorf("verify args %q missing %q", args, want)
		}
	}
	if strings.Contains(strings.Join(args, " "), "--reveal") {
		t.Fatal("verify-only argv contains --reveal")
	}
	base.Reveal, base.Portable = true, `C:\k\a.portable.zip`
	args, errKey = nativeUnlockArgs(base)
	if errKey != "" || !strings.Contains(strings.Join(args, " "), "--reveal") || !strings.Contains(strings.Join(args, " "), "--portable=") || strings.Contains(strings.Join(args, " "), "--verify-only") {
		t.Fatalf("reveal args=%q err=%q", args, errKey)
	}
	for _, tc := range []struct {
		form nativeUnlockForm
		key  string
	}{
		{nativeUnlockForm{Vault: "v", PassphraseFile: "p"}, "err.key.ctkey.required"},
		{nativeUnlockForm{Ctkey: "c", PassphraseFile: "p"}, "err.key.vault.required"},
		{nativeUnlockForm{Ctkey: "c", Vault: "v"}, "err.key.pass.required"},
	} {
		if _, got := nativeUnlockArgs(tc.form); got != tc.key {
			t.Errorf("nativeUnlockArgs(%+v) errKey=%q, want %q", tc.form, got, tc.key)
		}
	}
}

func TestNativeBuildResultKeyHandling(t *testing.T) {
	key := strings.Repeat("ab", 32)
	res := nativeBuildResult(nativeActionUnlock, 0, key+"\n", "diagnostic without secrets\n", true)
	if !res.OK || !res.Revealed || res.Key != key {
		t.Fatalf("valid reveal result = %+v", res)
	}
	if strings.Contains(res.Output, key) || strings.Contains(res.Message, key) {
		t.Fatal("reveal key leaked into Output/Message")
	}
	if !strings.Contains(res.Output, "diagnostic") {
		t.Fatal("safe stderr diagnostic was dropped from reveal result")
	}
	verify := nativeBuildResult(nativeActionUnlock, 0, "CTK1 OK: verified\n", "", false)
	if !verify.OK || verify.Key != "" || verify.Revealed || !strings.Contains(verify.Output, "CTK1 OK") {
		t.Fatalf("verify-only result = %+v", verify)
	}
	for _, bad := range []string{"", "xyz", strings.Repeat("AB", 32), key + "\nextra", "prefix " + key, key + "00"} {
		badRes := nativeBuildResult(nativeActionUnlock, 0, bad, "stderr", true)
		if badRes.OK || badRes.Key != "" || badRes.Revealed || badRes.ErrorKey != "err.key.format" {
			t.Errorf("malformed reveal stdout %q accepted: %+v", bad, badRes)
		}
		if strings.Contains(badRes.Output, key) || strings.Contains(badRes.Message, key) {
			t.Errorf("malformed reveal echoed stdout for %q: %+v", bad, badRes)
		}
	}
	fail := nativeBuildResult(nativeActionUnlock, exitAuth, "", "ctzip: 认证失败: bad passphrase\n", true)
	if fail.OK || fail.Code != exitAuth || fail.Key != "" || fail.Revealed || !strings.Contains(fail.Message, "认证失败") {
		t.Fatalf("failed unlock result = %+v", fail)
	}
	noDiag := nativeBuildResult(nativeActionPack, exitIO, "", "", false)
	if noDiag.OK || noDiag.ErrorKey != "status.noOutputFmt" || noDiag.Output != "" {
		t.Fatalf("no-diagnostic failure = %+v", noDiag)
	}
	pack := nativeBuildResult(nativeActionPack, 0, "packed\n", "", false)
	if !pack.OK || pack.Key != "" || pack.Output != "packed" {
		t.Fatalf("pack result = %+v", pack)
	}
}

func TestNativeKeyStateClearing(t *testing.T) {
	key := strings.Repeat("0f", 32)
	otherKey := strings.Repeat("1a", 32)
	var state nativeKeyState
	state.Clear()
	epoch := state.Epoch()
	if state.Accept(epoch, key, true, false) {
		t.Fatal("key accepted while the Bridge Key tab is not current")
	}
	if state.value != "" {
		t.Fatal("rejected key was stored")
	}
	if !state.Accept(epoch, key, true, true) || state.value != key {
		t.Fatal("valid key was not accepted on the key tab")
	}
	state.Clear()
	if state.value != "" {
		t.Fatal("Clear did not remove key")
	}
	// A reveal started before a tab switch/edit/clear must not be allowed to
	// display its result after the invalidation.
	state.Clear()
	epoch = state.Epoch()
	state.Clear() // simulates switching tabs or editing a key-related field
	if state.Accept(epoch, otherKey, true, true) || state.value != "" {
		t.Fatal("pending reveal survived a tab switch/edit/clear")
	}
	epoch = state.Epoch()
	if state.Accept(epoch, otherKey, false, true) || state.value != "" {
		t.Fatal("verify-only result stored or displayed a key")
	}
	if !state.Accept(epoch, otherKey, true, true) || state.value != otherKey {
		t.Fatal("fresh reveal after invalidation was not accepted")
	}
}

func TestNativeEnsureExtensions(t *testing.T) {
	if got := nativeEnsureExtension(`C:\out\a`, ".ctar"); got != `C:\out\a.ctar` {
		t.Errorf("ctar extension = %q", got)
	}
	if got := nativeEnsureExtension(`C:\out\a.CTAR`, ".ctar"); got != `C:\out\a.CTAR` {
		t.Errorf("existing ctar extension changed = %q", got)
	}
	if got := nativeEnsurePortableZip(`C:\out\a`); got != `C:\out\a.portable.zip` {
		t.Errorf("portable extension = %q", got)
	}
	if got := nativeEnsurePortableZip(`C:\out\a.zip`); got != `C:\out\a.zip` {
		t.Errorf("existing zip extension changed = %q", got)
	}
	if got := nativeEscapeMenuText("Open & Extract"); got != "Open && Extract" {
		t.Errorf("menu-text escaping = %q", got)
	}
}

// TestNativeWorkflowEndToEnd feeds the same argv produced for the native
// buttons into run(), using the package's normal in-process test fixtures.
// It covers pack -> extract -> export-portable -> unlock verify/reveal without
// the HTTP GUI or a browser.
func TestNativeWorkflowEndToEnd(t *testing.T) {
	env := newTestEnv(t, t.TempDir(), testPassphrase)
	src := filepath.Join(env.dir, "source")
	writeTreeFile(t, src, "docs/hello.txt", []byte("hello from the native UI\n"))
	writeTreeFile(t, src, "empty.bin", []byte{})
	ctar := filepath.Join(env.dir, "native.ctar")

	args, errKey := nativePackArgs(nativePackForm{SourceDir: src, RecipientsRaw: env.recipient + "\r\n", Out: ctar, ProfileIndex: 0})
	if errKey != "" {
		t.Fatalf("pack validation: %s", errKey)
	}
	code, stdout, stderr := runCTZIP(args...)
	packRes := nativeBuildResult(nativeActionPack, code, stdout, stderr, false)
	if code != 0 || !packRes.OK {
		t.Fatalf("native pack args %q: code=%d res=%+v", args, code, packRes)
	}

	outDir := filepath.Join(env.dir, "restored")
	args, errKey = nativeExtractArgs(nativeExtractForm{Archive: ctar, Out: outDir, Vault: env.vault, PassphraseFile: env.passFile})
	if errKey != "" {
		t.Fatalf("extract validation: %s", errKey)
	}
	code, stdout, stderr = runCTZIP(args...)
	extractRes := nativeBuildResult(nativeActionExtract, code, stdout, stderr, false)
	if code != 0 || !extractRes.OK {
		t.Fatalf("native extract args %q: code=%d res=%+v", args, code, extractRes)
	}
	got, err := os.ReadFile(filepath.Join(outDir, "docs", "hello.txt"))
	if err != nil || string(got) != "hello from the native UI\n" {
		t.Fatalf("restored content = %q, err=%v", got, err)
	}

	outZip := filepath.Join(env.dir, "native.portable.zip")
	args, errKey = nativeBridgeArgs(nativeBridgeForm{
		InputMode: nativeBridgeModeDir, SourceDir: src, RecipientsRaw: env.recipient,
		OutZip: outZip,
	})
	if errKey != "" {
		t.Fatalf("bridge validation: %s", errKey)
	}
	code, stdout, stderr = runCTZIP(args...)
	bridgeRes := nativeBuildResult(nativeActionExport, code, stdout, stderr, false)
	if code != 0 || !bridgeRes.OK {
		t.Fatalf("native export args %q: code=%d res=%+v", args, code, bridgeRes)
	}
	ctkey := outZip[:len(outZip)-4] + ".ctkey"
	if _, err := os.Stat(ctkey); err != nil {
		t.Fatalf("expected .ctkey capsule: %v", err)
	}

	base := nativeUnlockForm{Ctkey: ctkey, Portable: outZip, Vault: env.vault, PassphraseFile: env.passFile}
	args, errKey = nativeUnlockArgs(base)
	if errKey != "" {
		t.Fatalf("verify validation: %s", errKey)
	}
	code, stdout, stderr = runCTZIP(args...)
	verifyRes := nativeBuildResult(nativeActionUnlock, code, stdout, stderr, false)
	if code != 0 || !verifyRes.OK || verifyRes.Key != "" || verifyRes.Revealed || !strings.Contains(verifyRes.Output, "CTK1 OK") {
		t.Fatalf("native verify args %q: code=%d res=%+v", args, code, verifyRes)
	}

	base.Reveal = true
	args, errKey = nativeUnlockArgs(base)
	if errKey != "" {
		t.Fatalf("reveal validation: %s", errKey)
	}
	code, stdout, stderr = runCTZIP(args...)
	revealRes := nativeBuildResult(nativeActionUnlock, code, stdout, stderr, true)
	if code != 0 || !revealRes.OK || !revealRes.Revealed || !nativeValidBridgeKey(revealRes.Key) {
		// Never print stdout here: on this path it is the key.
		t.Fatalf("native reveal failed: code=%d ok=%v revealed=%v keyValid=%v", code, revealRes.OK, revealRes.Revealed, nativeValidBridgeKey(revealRes.Key))
	}
	if strings.Contains(revealRes.Output, revealRes.Key) || strings.Contains(revealRes.Message, revealRes.Key) {
		t.Fatal("reveal key leaked into UI output fields")
	}
	if revealRes.Key == fixtureWrongKey {
		t.Fatal("unexpected fixture key")
	}
}
