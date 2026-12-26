package main

import (
	"fmt"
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

func TestNativeLensDictionaryCoverage(t *testing.T) {
	zh, en := nativeStrings("zh"), nativeStrings("en")
	keys := []string{
		"tab.lens", "dlg.lens.archive",
		"lens.intro", "lens.help", "lens.archive.label", "lens.vault.label", "lens.passphrase.label",
		"lens.mode.label", "lens.mode.search", "lens.mode.list", "lens.mode.read",
		"lens.query.label", "lens.path.label", "lens.regex", "lens.case", "lens.maxhits.label",
		"lens.run", "lens.empty", "lens.failureFmt", "lens.noDiagFmt",
		"lens.truncatedStdoutFmt", "lens.truncatedStderrFmt",
		"err.lens.archive.required", "err.lens.archive.ext", "err.lens.vault.required",
		"err.lens.pass.required", "err.lens.query.required", "err.lens.path.required",
		"err.lens.maxhits", "err.lens.mode",
	}
	for _, key := range keys {
		if zh[key] == "" {
			t.Errorf("zh lacks Lens string %q", key)
		}
		if en[key] == "" {
			t.Errorf("en lacks Lens string %q", key)
		}
	}
	for _, key := range []string{
		"tab.lens", "lens.intro", "lens.help", "lens.archive.label", "lens.vault.label",
		"lens.passphrase.label", "lens.mode.label", "lens.mode.search", "lens.mode.list",
		"lens.mode.read", "lens.query.label", "lens.path.label", "lens.regex", "lens.case",
		"lens.maxhits.label", "lens.run", "err.lens.query.required", "err.lens.path.required",
	} {
		if zh[key] == en[key] {
			t.Errorf("Lens string %q is identical in zh and en", key)
		}
	}
	if !strings.Contains(zh["lens.help"], "不解压") && !strings.Contains(zh["lens.intro"], "无需解压") {
		t.Error("zh Lens intro/help does not explain that no extraction is needed")
	}
	if !strings.Contains(strings.ToLower(en["lens.intro"]), "without extracting") {
		t.Error("en Lens intro does not explain that no extraction is needed")
	}
	for _, formatKey := range []string{"lens.failureFmt", "lens.truncatedStdoutFmt", "lens.truncatedStderrFmt"} {
		if strings.Count(zh[formatKey], "%") < 2 || strings.Count(en[formatKey], "%") < 2 {
			t.Errorf("Lens format string %q lost its placeholders", formatKey)
		}
	}
}

func TestNativeLensArgs(t *testing.T) {
	base := nativeLensForm{
		Archive: `C:\归档\my notes.ctar`, Vault: `C:\k\v.avlt`, PassphraseFile: `C:\k\pass phrase.txt`,
		Mode: nativeLensModeSearch, Query: "--need -le needle", Regex: true, CaseSensitive: true, MaxHits: "250",
	}
	args, errKey := nativeLensArgs(base)
	if errKey != "" {
		t.Fatalf("unexpected validation error %q", errKey)
	}
	want := []string{
		"lens", `--vault=C:\k\v.avlt`, `--passphrase-file=C:\k\pass phrase.txt`,
		"--query=--need -le needle", "--regex", "--case-sensitive", "--max-hits=250", "--",
		`C:\归档\my notes.ctar`,
	}
	if strings.Join(args, "\x00") != strings.Join(want, "\x00") {
		t.Fatalf("search args = %q, want %q", args, want)
	}

	// A query that looks like another mode's flag stays an attached value.
	inject := base
	inject.Query, inject.Regex, inject.CaseSensitive, inject.MaxHits = "--list", false, false, ""
	args, errKey = nativeLensArgs(inject)
	if errKey != "" {
		t.Fatal(errKey)
	}
	want = []string{"lens", `--vault=C:\k\v.avlt`, `--passphrase-file=C:\k\pass phrase.txt`, "--query=--list", "--", `C:\归档\my notes.ctar`}
	if strings.Join(args, "\x00") != strings.Join(want, "\x00") {
		t.Fatalf("flag-like query args = %q, want %q", args, want)
	}
	joined := strings.Join(args, " ")
	if strings.Contains(joined, "--max-hits") || strings.Contains(joined, "--regex") || strings.Contains(joined, "--case-sensitive") || strings.Contains(joined, "--show") {
		t.Fatalf("default search leaked irrelevant options: %q", args)
	}

	// List mode ignores every search/read field, including stale UI values.
	list := nativeLensForm{
		Archive: `C:\a\b.ctar`, Vault: "v", PassphraseFile: "p", Mode: nativeLensModeList,
		Query: "stale query", Path: "stale/path.txt", Regex: true, CaseSensitive: true, MaxHits: "999",
	}
	args, errKey = nativeLensArgs(list)
	if errKey != "" {
		t.Fatal(errKey)
	}
	want = []string{"lens", "--vault=v", "--passphrase-file=p", "--list", "--", `C:\a\b.ctar`}
	if strings.Join(args, "\x00") != strings.Join(want, "\x00") {
		t.Fatalf("list args = %q, want %q", args, want)
	}

	// Read mode only emits --show; query/regex/case/max-hits are never sent.
	read := nativeLensForm{
		Archive: `C:\a\b.ctar`, Vault: "v", PassphraseFile: "p", Mode: nativeLensModeRead,
		Query: "stale query", Path: "docs/notes.txt", Regex: true, CaseSensitive: true, MaxHits: "999",
	}
	args, errKey = nativeLensArgs(read)
	if errKey != "" {
		t.Fatal(errKey)
	}
	want = []string{"lens", "--vault=v", "--passphrase-file=p", "--show=docs/notes.txt", "--", `C:\a\b.ctar`}
	if strings.Join(args, "\x00") != strings.Join(want, "\x00") {
		t.Fatalf("read args = %q, want %q", args, want)
	}
	read.Path = "-leading-dash.txt"
	args, errKey = nativeLensArgs(read)
	if errKey != "" || !strings.Contains(strings.Join(args, "\x00"), "--show=-leading-dash.txt") {
		t.Fatalf("dash-prefixed --show path args=%q err=%q", args, errKey)
	}

	valid := nativeLensForm{Archive: "a.CTAR", Vault: "v", PassphraseFile: "p", Mode: nativeLensModeSearch, Query: "q"}
	for _, mh := range []string{"", "0", "1", "1000", "1000000", "0001"} {
		valid.MaxHits = mh
		if _, got := nativeLensArgs(valid); got != "" {
			t.Errorf("valid max hits %q rejected: %q", mh, got)
		}
	}
	valid.MaxHits = ""

	cases := []struct {
		name string
		form nativeLensForm
		key  string
	}{
		{"missing archive", nativeLensForm{Vault: "v", PassphraseFile: "p", Mode: nativeLensModeList}, "err.lens.archive.required"},
		{"blank archive", nativeLensForm{Archive: "  ", Vault: "v", PassphraseFile: "p", Mode: nativeLensModeList}, "err.lens.archive.required"},
		{"not ctar", nativeLensForm{Archive: "a.zip", Vault: "v", PassphraseFile: "p", Mode: nativeLensModeList}, "err.lens.archive.ext"},
		{"missing vault", nativeLensForm{Archive: "a.ctar", PassphraseFile: "p", Mode: nativeLensModeList}, "err.lens.vault.required"},
		{"missing passphrase", nativeLensForm{Archive: "a.ctar", Vault: "v", Mode: nativeLensModeList}, "err.lens.pass.required"},
		{"unknown mode", nativeLensForm{Archive: "a.ctar", Vault: "v", PassphraseFile: "p", Mode: 3}, "err.lens.mode"},
		{"negative mode", nativeLensForm{Archive: "a.ctar", Vault: "v", PassphraseFile: "p", Mode: -1}, "err.lens.mode"},
		{"empty query", nativeLensForm{Archive: "a.ctar", Vault: "v", PassphraseFile: "p", Mode: nativeLensModeSearch}, "err.lens.query.required"},
		{"blank query", nativeLensForm{Archive: "a.ctar", Vault: "v", PassphraseFile: "p", Mode: nativeLensModeSearch, Query: " \t "}, "err.lens.query.required"},
		{"bad max hits text", nativeLensForm{Archive: "a.ctar", Vault: "v", PassphraseFile: "p", Mode: nativeLensModeSearch, Query: "q", MaxHits: "1.5"}, "err.lens.maxhits"},
		{"signed max hits", nativeLensForm{Archive: "a.ctar", Vault: "v", PassphraseFile: "p", Mode: nativeLensModeSearch, Query: "q", MaxHits: "+5"}, "err.lens.maxhits"},
		{"negative max hits", nativeLensForm{Archive: "a.ctar", Vault: "v", PassphraseFile: "p", Mode: nativeLensModeSearch, Query: "q", MaxHits: "-1"}, "err.lens.maxhits"},
		{"max hits overflow", nativeLensForm{Archive: "a.ctar", Vault: "v", PassphraseFile: "p", Mode: nativeLensModeSearch, Query: "q", MaxHits: "1000001"}, "err.lens.maxhits"},
		{"empty read path", nativeLensForm{Archive: "a.ctar", Vault: "v", PassphraseFile: "p", Mode: nativeLensModeRead}, "err.lens.path.required"},
		{"blank read path", nativeLensForm{Archive: "a.ctar", Vault: "v", PassphraseFile: "p", Mode: nativeLensModeRead, Path: "  "}, "err.lens.path.required"},
	}
	for _, tc := range cases {
		if args, got := nativeLensArgs(tc.form); got != tc.key || args != nil {
			t.Errorf("%s: nativeLensArgs(%+v) = (%q, %q), want (nil, %q)", tc.name, tc.form, args, got, tc.key)
		}
	}
}

func TestNativeCappedBufferBounds(t *testing.T) {
	b := newNativeCappedBuffer(8)
	if n, err := b.Write([]byte("hello")); err != nil || n != 5 {
		t.Fatalf("first write n=%d err=%v", n, err)
	}
	if n, err := b.Write([]byte(" world!!")); err != nil || n != 8 {
		t.Fatalf("second write n=%d err=%v", n, err)
	}
	if b.String() != "hello wo" || b.Dropped() != 5 || !b.Truncated() {
		t.Fatalf("after over-limit write: %q dropped=%d truncated=%v", b.String(), b.Dropped(), b.Truncated())
	}
	for i := 0; i < 1000; i++ {
		if n, err := b.Write([]byte("0123456789")); err != nil || n != 10 {
			t.Fatalf("bulk write %d: n=%d err=%v", i, n, err)
		}
	}
	if b.String() != "hello wo" || b.Dropped() != 5+10000 {
		t.Fatalf("bulk writes grew the buffer: len=%d dropped=%d", len(b.String()), b.Dropped())
	}

	// Exactly filling the limit is not truncation; the next non-empty write is.
	exact := newNativeCappedBuffer(5)
	_, _ = exact.Write([]byte("hello"))
	_, _ = exact.Write(nil)
	if exact.Truncated() || exact.Dropped() != 0 || exact.String() != "hello" {
		t.Fatalf("exact fit reported truncation: dropped=%d truncated=%v", exact.Dropped(), exact.Truncated())
	}
	_, _ = exact.Write([]byte("!"))
	if !exact.Truncated() || exact.Dropped() != 1 || exact.String() != "hello" {
		t.Fatalf("overflow after exact fit: dropped=%d truncated=%v", exact.Dropped(), exact.Truncated())
	}

	zero := newNativeCappedBuffer(0)
	if n, _ := zero.Write([]byte("abc")); n != 3 || zero.String() != "" || zero.Dropped() != 3 || !zero.Truncated() {
		t.Fatalf("zero-limit buffer: %q dropped=%d", zero.String(), zero.Dropped())
	}
}

func TestNativeLensBuildResult(t *testing.T) {
	zh, en := nativeStrings("zh"), nativeStrings("en")

	ok := nativeLensBuildResult(0, "docs/notes.txt:2: needle here\n", "", 0, 0, "zh")
	if !ok.OK || ok.Action != nativeActionLens || !strings.Contains(ok.Output, "docs/notes.txt:2: needle here") {
		t.Fatalf("search success result = %+v", ok)
	}
	if ok.Key != "" || ok.Revealed || ok.Message != "" {
		t.Fatalf("search success carried unexpected fields: %+v", ok)
	}

	// No hits and no diagnostics: a localized placeholder, not an empty box.
	if empty := nativeLensBuildResult(0, "", "", 0, 0, "zh"); !empty.OK || empty.Output != zh["lens.empty"] {
		t.Fatalf("zh empty result = %+v", empty)
	}
	if empty := nativeLensBuildResult(0, " \r\n", "", 0, 0, "en"); !empty.OK || empty.Output != en["lens.empty"] {
		t.Fatalf("en empty result = %+v", empty)
	}

	// Hits truncated by the CLI: the warning is on stderr but must stay visible.
	withDiag := nativeLensBuildResult(0, "a.txt:1: x\n", "hits truncated at 1000\n", 0, 0, "en")
	if !withDiag.OK || !strings.Contains(withDiag.Output, "a.txt:1: x") || !strings.Contains(withDiag.Output, "hits truncated at 1000") {
		t.Fatalf("stdout+stderr success result = %+v", withDiag)
	}

	// Failure always carries the exit code and stderr; stdout cannot masquerade as success.
	fail := nativeLensBuildResult(exitAuth, "", "ctzip: authentication failed: bad passphrase\n", 0, 0, "zh")
	if fail.OK || fail.Code != exitAuth || fail.ErrorKey != "" {
		t.Fatalf("auth failure result = %+v", fail)
	}
	if !strings.Contains(fail.Message, "退出码 3") || !strings.Contains(fail.Message, "bad passphrase") || fail.Output != fail.Message {
		t.Fatalf("auth failure message = %q", fail.Message)
	}
	noDiag := nativeLensBuildResult(exitResource, "", "", 0, 0, "en")
	if noDiag.OK || !strings.Contains(noDiag.Message, "exit code 7") || !strings.Contains(noDiag.Message, fmt.Sprintf(en["lens.noDiagFmt"], exitResource)) {
		t.Fatalf("no-diagnostic failure = %+v", noDiag)
	}
	withOut := nativeLensBuildResult(exitFormat, "partial output\n", "ctzip: text target not found\n", 0, 0, "en")
	if withOut.OK || !strings.Contains(withOut.Output, "partial output") || !strings.Contains(withOut.Output, "text target not found") || !strings.Contains(withOut.Output, "exit code 4") {
		t.Fatalf("failure with stdout = %+v", withOut)
	}

	// GUI capture limits: a 4 MiB prefix plus a localized warning, never more.
	huge := strings.Repeat("a", nativeLensOutputLimit)
	warned := nativeLensBuildResult(0, huge, "", 987654321, 0, "zh")
	if !warned.OK || !strings.Contains(warned.Output, "显示已截断") || !strings.Contains(warned.Output, "987654321") {
		t.Fatalf("stdout truncation warning missing")
	}
	if len(warned.Output) > nativeLensOutputLimit+4096 {
		t.Fatalf("truncated result grew to %d bytes", len(warned.Output))
	}
	enWarn := nativeLensBuildResult(0, "ok\n", "", 4096, 0, "en")
	if !enWarn.OK || !strings.Contains(enWarn.Output, "Display truncated") || !strings.Contains(enWarn.Output, "4.0 MiB") || !strings.Contains(enWarn.Output, "4096 more bytes") {
		t.Fatalf("en truncation warning = %q", enWarn.Output)
	}
	errWarn := nativeLensBuildResult(exitAuth, "", "denied", 0, 200, "zh")
	if errWarn.OK || !strings.Contains(errWarn.Output, "错误输出已截断") || !strings.Contains(errWarn.Output, "200") || !strings.Contains(errWarn.Output, "退出码 3") {
		t.Fatalf("stderr truncation warning = %q", errWarn.Output)
	}
}

// TestNativeLensWorkflowEndToEnd drives the exact argv produced by the Lens
// tab through run(): pack a .ctar with text and binary files, then search,
// list, read, apply regex/case flags, and confirm a wrong passphrase fails
// without writing anything to stdout. It performs no extraction to disk.
func TestNativeLensWorkflowEndToEnd(t *testing.T) {
	env := newTestEnv(t, t.TempDir(), testPassphrase)
	src := filepath.Join(env.dir, "lens-source")
	const notes = "Alpha beta gamma\nsecond line needs a needle here\n"
	writeTreeFile(t, src, "docs/notes.txt", []byte(notes))
	writeTreeFile(t, src, "docs/other.md", []byte("another markdown needle\n"))
	writeTreeFile(t, src, "binary.bin", []byte{0x00, 0x01, 0x02, 0x03})
	ctar := filepath.Join(env.dir, "lens.ctar")

	args, errKey := nativePackArgs(nativePackForm{SourceDir: src, RecipientsRaw: env.recipient, Out: ctar, ProfileIndex: 0})
	if errKey != "" {
		t.Fatalf("pack validation: %s", errKey)
	}
	if code, _, stderr := runCTZIP(args...); code != 0 {
		t.Fatalf("pack for Lens failed: code=%d stderr=%s", code, stderr)
	}
	packed, _ := os.ReadFile(ctar)
	before := len(packed)

	runLens := func(f nativeLensForm) (int, nativeResult) {
		t.Helper()
		args, errKey := nativeLensArgs(f)
		if errKey != "" {
			t.Fatalf("lens validation for %+v: %s", f, errKey)
		}
		stdout := newNativeCappedBuffer(nativeLensOutputLimit)
		stderr := newNativeCappedBuffer(nativeLensErrorLimit)
		code := run(args, stdout, stderr)
		res := nativeLensBuildResult(code, stdout.String(), stderr.String(), stdout.Dropped(), stderr.Dropped(), "zh")
		if res.OK != (code == 0) {
			t.Fatalf("result OK=%v disagrees with code=%d for %q", res.OK, code, args)
		}
		return code, res
	}
	base := nativeLensForm{Archive: ctar, Vault: env.vault, PassphraseFile: env.passFile, Mode: nativeLensModeSearch, Query: "needle", MaxHits: nativeLensDefaultMaxHits}

	code, res := runLens(base)
	if code != 0 || !strings.Contains(res.Output, "needle") {
		t.Fatalf("search failed: code=%d out=%q", code, res.Output)
	}
	if !strings.Contains(res.Output, "docs/notes.txt") || !strings.Contains(res.Output, "docs/other.md") {
		t.Fatalf("search did not report both text hits: %q", res.Output)
	}
	if strings.Contains(res.Output, "binary.bin") {
		t.Fatalf("search output mentioned the binary file: %q", res.Output)
	}

	regex := base
	regex.Query = "^second line"
	regex.Regex = true
	code, res = runLens(regex)
	if code != 0 || !strings.Contains(res.Output, "second line needs a needle here") || strings.Contains(res.Output, "docs/other.md") {
		t.Fatalf("regex search: code=%d out=%q", code, res.Output)
	}

	upper := base
	upper.Query = "ALPHA"
	var uncased nativeResult
	code, uncased = runLens(upper)
	if code != 0 || !strings.Contains(uncased.Output, "Alpha beta gamma") {
		t.Fatalf("case-insensitive default search: code=%d out=%q", code, uncased.Output)
	}
	sensitive := upper
	sensitive.CaseSensitive = true
	code, res = runLens(sensitive)
	if code != 0 || strings.Contains(res.Output, "Alpha beta gamma") || res.Output != nativeStrings("zh")["lens.empty"] {
		t.Fatalf("case-sensitive search should not match ALPHA: code=%d out=%q", code, res.Output)
	}

	list := nativeLensForm{Archive: ctar, Vault: env.vault, PassphraseFile: env.passFile, Mode: nativeLensModeList}
	code, res = runLens(list)
	if code != 0 || !strings.Contains(res.Output, "docs/notes.txt") || !strings.Contains(res.Output, "docs/other.md") || strings.Contains(res.Output, "binary.bin") {
		t.Fatalf("list text files: code=%d out=%q", code, res.Output)
	}

	read := nativeLensForm{Archive: ctar, Vault: env.vault, PassphraseFile: env.passFile, Mode: nativeLensModeRead, Path: "docs/notes.txt"}
	code, res = runLens(read)
	if code != 0 || !strings.Contains(res.Output, "Alpha beta gamma") || !strings.Contains(res.Output, "second line needs a needle here") {
		t.Fatalf("read text file: code=%d out=%q", code, res.Output)
	}
	missing := read
	missing.Path = "docs/missing.txt"
	code, res = runLens(missing)
	if code == 0 || res.OK || res.Output == "" {
		t.Fatalf("missing read target should fail with a diagnostic: code=%d out=%q", code, res.Output)
	}

	// Wrong passphrase: non-zero exit, nothing on stdout, no passphrase contents echoed.
	const wrongSecret = "definitely-the-wrong-lens-passphrase"
	wrongPass := filepath.Join(env.dir, "wrong-pass.txt")
	if err := os.WriteFile(wrongPass, []byte(wrongSecret), 0600); err != nil {
		t.Fatal(err)
	}
	wrong := base
	wrong.PassphraseFile = wrongPass
	args, errKey = nativeLensArgs(wrong)
	if errKey != "" {
		t.Fatal(errKey)
	}
	stdout := newNativeCappedBuffer(nativeLensOutputLimit)
	stderr := newNativeCappedBuffer(nativeLensErrorLimit)
	code = run(args, stdout, stderr)
	if code == 0 {
		t.Fatalf("wrong passphrase unexpectedly succeeded: %q", stdout.String())
	}
	if stdout.String() != "" {
		t.Fatalf("wrong passphrase wrote to stdout: %q", stdout.String())
	}
	res = nativeLensBuildResult(code, stdout.String(), stderr.String(), stdout.Dropped(), stderr.Dropped(), "zh")
	if res.OK || !strings.Contains(res.Output, fmt.Sprintf("%d", code)) || !strings.Contains(res.Output, "退出码") || !strings.Contains(res.Output, strings.TrimSpace(stderr.String())) {
		t.Fatalf("wrong-passphrase failure result: %+v", res)
	}
	if strings.Contains(res.Output, wrongSecret) {
		t.Fatal("the passphrase file contents were echoed into the result")
	}
	if strings.Contains(strings.Join(args, " "), wrongSecret) {
		t.Fatal("the passphrase contents leaked into argv")
	}

	// Search must not have modified the archive (nothing was extracted or rewritten).
	after, err := os.ReadFile(ctar)
	if err != nil || len(after) != before {
		t.Fatalf("Lens changed the archive: before=%d after=%d err=%v", before, len(after), err)
	}
}
