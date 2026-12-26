package main

// Browser-GUI tests for the fifth workspace, Literature Lens (action=lens).
// They reuse the existing GUI test helpers (startTestGUI, guiTestPost, ...)
// and the general test fixture helper newTestEnv, so no second test harness is
// introduced.

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// ----------------------------------------------------------------- auth + request validation

func TestGUILensAuthAndRequestValidation(t *testing.T) {
	srv, ts := startTestGUI(t, "zh")
	base, token := ts.URL, srv.token
	// These paths deliberately do not exist: every request in this test must be
	// rejected by authentication or by request validation before run() is called.
	basePayload := func() map[string]interface{} {
		return map[string]interface{}{
			"action":          "lens",
			"lens_mode":       "search",
			"archive":         filepath.Join(t.TempDir(), "missing.ctar"),
			"vault":           filepath.Join(t.TempDir(), "missing.avlt"),
			"passphrase_file": filepath.Join(t.TempDir(), "missing.pass.txt"),
			"query":           "alpha",
		}
	}

	// ---- authentication is enforced before any parsing or execution.
	if r := guiTestPost(t, base+"/api/run", "", basePayload()); r.status != http.StatusUnauthorized {
		t.Errorf("lens without token: status %d, want 401", r.status)
	} else if m := guiTestJSONMap(t, r); m["ok"] != false || m["error_key"] != "status.unauthorized" || m["code"] != float64(exitAuth) {
		t.Errorf("lens 401 body: %v", m)
	}
	if r := guiTestPost(t, base+"/api/run", "definitely-not-the-token", basePayload()); r.status != http.StatusForbidden {
		t.Errorf("lens with wrong token: status %d, want 403", r.status)
	} else if m := guiTestJSONMap(t, r); m["ok"] != false || m["error_key"] != "status.unauthorized" {
		t.Errorf("lens 403 body: %v", m)
	}

	// ---- request-level validation failures are HTTP 400 with exitUsage and no output.
	cases := []struct {
		name    string
		mutate  func(m map[string]interface{})
		wantKey string
	}{
		{"missing archive", func(m map[string]interface{}) { delete(m, "archive") }, "lens.archive.required"},
		{"blank archive", func(m map[string]interface{}) { m["archive"] = "   " }, "lens.archive.ext"},
		{"non-ctar archive", func(m map[string]interface{}) { m["archive"] = "notes.zip" }, "lens.archive.ext"},
		{"ctar suffix via query-like name", func(m map[string]interface{}) { m["archive"] = "notes.ctar.zip" }, "lens.archive.ext"},
		{"archive with newline", func(m map[string]interface{}) { m["archive"] = "bad\n.ctar" }, ""},
		{"missing vault", func(m map[string]interface{}) { delete(m, "vault") }, "lens.vault.required"},
		{"missing passphrase file", func(m map[string]interface{}) { delete(m, "passphrase_file") }, "passphrase.required"},
		{"missing query", func(m map[string]interface{}) { delete(m, "query") }, "lens.query.required"},
		{"blank query", func(m map[string]interface{}) { m["query"] = "   \t " }, "lens.query.required"},
		{"query with newline", func(m map[string]interface{}) { m["query"] = "bad\nline" }, ""},
		{"bad mode", func(m map[string]interface{}) { m["lens_mode"] = "grep" }, "lens.mode"},
		{"bad mode casing", func(m map[string]interface{}) { m["lens_mode"] = "Search" }, "lens.mode"},
		{"negative max hits string", func(m map[string]interface{}) { m["max_hits"] = "-1" }, "lens.maxhits"},
		{"too large max hits string", func(m map[string]interface{}) { m["max_hits"] = "1000001" }, "lens.maxhits"},
		{"non-numeric max hits", func(m map[string]interface{}) { m["max_hits"] = "many" }, "lens.maxhits"},
		{"fractional max hits", func(m map[string]interface{}) { m["max_hits"] = "1.5" }, "lens.maxhits"},
		{"too large max hits number", func(m map[string]interface{}) { m["max_hits"] = 1000001 }, "lens.maxhits"},
		{"negative max hits number", func(m map[string]interface{}) { m["max_hits"] = -1 }, "lens.maxhits"},
		{"null max hits", func(m map[string]interface{}) { m["max_hits"] = nil }, "status.badRequest"},
		{"bool max hits", func(m map[string]interface{}) { m["max_hits"] = true }, "status.badRequest"},
		{"object max hits", func(m map[string]interface{}) { m["max_hits"] = map[string]interface{}{"n": 1} }, "status.badRequest"},
		{"show missing path", func(m map[string]interface{}) { m["lens_mode"] = "show"; delete(m, "query") }, "lens.path.required"},
		{"show blank path", func(m map[string]interface{}) { m["lens_mode"] = "show"; delete(m, "query"); m["lens_path"] = "  " }, "lens.path.required"},
		{"show path with newline", func(m map[string]interface{}) { m["lens_mode"] = "show"; delete(m, "query"); m["lens_path"] = "a\nb" }, ""},
		{"search with lens_path", func(m map[string]interface{}) { m["lens_path"] = "docs/a.txt" }, "lens.field.mode"},
		{"list with query", func(m map[string]interface{}) { m["lens_mode"] = "list" }, "lens.field.mode"},
		{"list with max hits", func(m map[string]interface{}) { m["lens_mode"] = "list"; delete(m, "query"); m["max_hits"] = "5" }, "lens.field.mode"},
		{"list with regex", func(m map[string]interface{}) { m["lens_mode"] = "list"; delete(m, "query"); m["regex"] = true }, "lens.field.mode"},
		{"list with case sensitive", func(m map[string]interface{}) {
			m["lens_mode"] = "list"
			delete(m, "query")
			m["case_sensitive"] = true
		}, "lens.field.mode"},
		{"show with max hits", func(m map[string]interface{}) {
			m["lens_mode"] = "show"
			delete(m, "query")
			m["lens_path"] = "docs/a.txt"
			m["max_hits"] = "5"
		}, "lens.field.mode"},
		{"show with regex", func(m map[string]interface{}) {
			m["lens_mode"] = "show"
			delete(m, "query")
			m["lens_path"] = "docs/a.txt"
			m["regex"] = true
		}, "lens.field.mode"},
		{"show with case sensitive", func(m map[string]interface{}) {
			m["lens_mode"] = "show"
			delete(m, "query")
			m["lens_path"] = "docs/a.txt"
			m["case_sensitive"] = true
		}, "lens.field.mode"},
		{"show with query", func(m map[string]interface{}) { m["lens_mode"] = "show"; m["lens_path"] = "docs/a.txt" }, "lens.field.mode"},
	}
	for _, tc := range cases {
		m := basePayload()
		tc.mutate(m)
		r := guiTestPost(t, base+"/api/run", token, m)
		if r.status != http.StatusBadRequest {
			t.Errorf("%s: status %d, want 400 (body %s)", tc.name, r.status, r.body)
			continue
		}
		var res guiRunResult
		if err := jsonUnmarshalForGUILensTest(r.body, &res); err != nil {
			t.Errorf("%s: invalid JSON: %v (%s)", tc.name, err, r.body)
			continue
		}
		if res.OK || res.Code != exitUsage || res.Output != "" || res.Busy || res.Key != "" {
			t.Errorf("%s: want ok=false code=2 with no output, got %+v", tc.name, res)
		}
		if res.ErrorKey != tc.wantKey {
			t.Errorf("%s: error_key %q, want %q", tc.name, res.ErrorKey, tc.wantKey)
		}
		if r.header.Get("Cache-Control") != "no-store" {
			t.Errorf("%s: missing no-store", tc.name)
		}
		guiTestNoSecret(t, tc.name, r, token)
	}

	// ---- unknown fields are rejected by the strict JSON decoder, Lens or not.
	unknown := basePayload()
	unknown["argv"] = []string{"lens"}
	if r := guiTestPost(t, base+"/api/run", token, unknown); r.status != http.StatusBadRequest {
		t.Errorf("lens with unknown argv field: status %d, want 400", r.status)
	}
	unknown = basePayload()
	unknown["lens_extra"] = true
	if r := guiTestPost(t, base+"/api/run", token, unknown); r.status != http.StatusBadRequest {
		t.Errorf("lens with unknown lens_extra field: status %d, want 400", r.status)
	}

	// ---- fields exclusive to action=lens must not be accepted by older actions.
	// Presence counts even when the value is the zero value (false/empty).
	for _, field := range []string{"lens_mode", "query", "lens_path", "regex", "case_sensitive", "max_hits"} {
		var value interface{} = "x"
		if field == "regex" || field == "case_sensitive" {
			value = false
		}
		pack := map[string]interface{}{
			"action": "pack", "input_dir": t.TempDir(), "to": []string{"recipient.json"},
			"out": "never-created.ctar", "profile": "fast", field: value,
		}
		r := guiTestPost(t, base+"/api/run", token, pack)
		if r.status != http.StatusBadRequest {
			t.Errorf("pack with lens field %q: status %d, want 400 (%s)", field, r.status, r.body)
			continue
		}
		var res guiRunResult
		if err := jsonUnmarshalForGUILensTest(r.body, &res); err != nil || res.OK || res.ErrorKey != "lens.field.mode" {
			t.Errorf("pack with lens field %q: unexpected rejection body %s", field, r.body)
		}
	}

	// ---- validation accepts valid shapes and defaults lens_mode to search.
	validate := func(req guiRunRequest) *guiValidationError {
		t.Helper()
		return validateGUIRunRequest(&req)
	}
	search := guiRunRequest{Action: "lens", Archive: "a.CTAR", Vault: "v.avlt", PassphraseFile: "p.txt", Query: "  spaced  "}
	if verr := validateGUIRunRequest(&search); verr != nil {
		t.Fatalf("valid default-search request rejected: %+v", verr)
	}
	if search.LensMode != "search" {
		t.Errorf("omitted lens_mode: got %q, want default %q", search.LensMode, "search")
	}
	for _, mh := range []guiLensMaxHits{"", "0", "1", "1000", "0001", "1000000"} {
		req := guiRunRequest{Action: "lens", Archive: "a.ctar", Vault: "v", PassphraseFile: "p", LensMode: "search", Query: "a", MaxHits: mh}
		if verr := validate(req); verr != nil {
			t.Errorf("max_hits %q rejected: %+v", mh, verr)
		}
	}
	for _, req := range []guiRunRequest{
		{Action: "lens", Archive: "a.ctar", Vault: "v", PassphraseFile: "p", LensMode: "list"},
		{Action: "lens", Archive: "a.ctar", Vault: "v", PassphraseFile: "p", LensMode: "show", LensPath: "docs/a.txt"},
	} {
		if verr := validate(req); verr != nil {
			t.Errorf("valid %s request rejected: %+v", req.LensMode, verr)
		}
	}
}

// jsonUnmarshalForGUILensTest keeps the import list explicit for this file.
func jsonUnmarshalForGUILensTest(data []byte, v interface{}) error {
	return json.Unmarshal(data, v)
}

// ----------------------------------------------------------------- argv mapping

func TestGUILensRunArgs(t *testing.T) {
	common := guiRunRequest{
		Action: "lens", Archive: "--archive-name.ctar", Vault: "--vault-name.avlt", PassphraseFile: "--pass-file.txt",
	}
	got := func(req guiRunRequest) []string { return guiRunArgs(req) }
	want := func(rest ...string) []string {
		return append([]string{"lens", "--vault=--vault-name.avlt", "--passphrase-file=--pass-file.txt"}, rest...)
	}

	// Search with every option. The values start with "--" and contain spaces;
	// exact single-element checks below prove they stay attached to their flag.
	search := common
	search.LensMode = "search"
	search.Query = "--list -n alpha beta"
	search.Regex = true
	search.CaseSensitive = true
	search.MaxHits = "1000"
	wantSearch := want("--query=--list -n alpha beta", "--regex", "--case-sensitive", "--max-hits=1000", "--", "--archive-name.ctar")
	if args := got(search); !reflect.DeepEqual(args, wantSearch) {
		t.Errorf("search argv:\n got %q\nwant %q", args, wantSearch)
	}

	// Minimal search omits regex, case-sensitive and max-hits.
	minimal := common
	minimal.Query = "alpha"
	wantMinimal := want("--query=alpha", "--", "--archive-name.ctar")
	if args := got(minimal); !reflect.DeepEqual(args, wantMinimal) {
		t.Errorf("minimal search argv:\n got %q\nwant %q", args, wantMinimal)
	}
	if args := got(minimal); args[len(args)-2] != "--" || args[len(args)-1] != "--archive-name.ctar" {
		t.Errorf("search archive must be the sole positional argument after --: %q", args)
	}

	// A query that looks like another flag is still only the --query value.
	dash := common
	dash.Query = "--list"
	if args := got(dash); len(args) != 6 || args[3] != "--query=--list" || args[4] != "--" || args[5] != "--archive-name.ctar" {
		t.Errorf("flag-looking query was not kept attached: %q", args)
	}

	// list: even with every irrelevant field populated, only --list is emitted.
	list := common
	list.LensMode = "list"
	list.Query = "ignored query"
	list.LensPath = "ignored/path.txt"
	list.Regex = true
	list.CaseSensitive = true
	list.MaxHits = "7"
	wantList := want("--list", "--", "--archive-name.ctar")
	if args := got(list); !reflect.DeepEqual(args, wantList) {
		t.Errorf("list argv:\n got %q\nwant %q", args, wantList)
	}

	// show: path stays attached to --show; no query/regex/case/max-hits.
	show := common
	show.LensMode = "show"
	show.LensPath = "-leading.txt"
	show.Query = "ignored query"
	show.Regex = true
	show.CaseSensitive = true
	show.MaxHits = "7"
	wantShow := want("--show=-leading.txt", "--", "--archive-name.ctar")
	if args := got(show); !reflect.DeepEqual(args, wantShow) {
		t.Errorf("show argv:\n got %q\nwant %q", args, wantShow)
	}

	// An unknown mode never produces argv (validation rejects it first).
	bad := common
	bad.LensMode = "unknown"
	if args := got(bad); args != nil {
		t.Errorf("unknown lens_mode produced argv %q, want nil", args)
	}
}

// ----------------------------------------------------------------- output caps

func TestGUICappedBufferAndLensOutput(t *testing.T) {
	// A write crossing the limit reports the full length and nil error; the
	// excess is counted and discarded.
	c := &guiCappedBuffer{limit: 4}
	n, err := c.Write([]byte("abcde"))
	if n != 5 || err != nil || c.buf.String() != "abcd" || c.dropped != 1 {
		t.Fatalf("first capped write: n=%d err=%v buf=%q dropped=%d", n, err, c.buf.String(), c.dropped)
	}
	n, err = c.Write([]byte("fg"))
	if n != 2 || err != nil || c.buf.String() != "abcd" || c.dropped != 3 {
		t.Fatalf("second capped write: n=%d err=%v buf=%q dropped=%d", n, err, c.buf.String(), c.dropped)
	}
	// Filling exactly to the limit is not truncation; the next byte is.
	exact := &guiCappedBuffer{limit: 4}
	if n, err := exact.Write([]byte("abcd")); n != 4 || err != nil || exact.dropped != 0 {
		t.Fatalf("exact-limit write: n=%d err=%v dropped=%d", n, err, exact.dropped)
	}
	if n, err := exact.Write([]byte("e")); n != 1 || err != nil || exact.dropped != 1 {
		t.Fatalf("write after exact limit: n=%d err=%v dropped=%d", n, err, exact.dropped)
	}

	// Lens output keeps success stdout + stderr and flags a capped stream.
	out := &guiCappedBuffer{limit: 3}
	errb := &guiCappedBuffer{limit: 4}
	_, _ = out.Write([]byte("abcdef\n"))
	_, _ = errb.Write([]byte("hint\n"))
	joined, truncated := guiLensOutputText(out, errb)
	if !truncated || !strings.HasPrefix(joined, "abc\n") || !strings.Contains(joined, "GUI stdout truncated") || !strings.Contains(joined, "hint") {
		t.Errorf("capped lens output = %q truncated=%v", joined, truncated)
	}
	smallOut := &guiCappedBuffer{limit: 64}
	smallErr := &guiCappedBuffer{limit: 64}
	_, _ = smallOut.Write([]byte("  hit one\n"))
	_, _ = smallErr.Write([]byte("notice\n"))
	joined, truncated = guiLensOutputText(smallOut, smallErr)
	if truncated || joined != "  hit one\nnotice" {
		t.Errorf("uncapped lens output = %q truncated=%v", joined, truncated)
	}
	// --show must preserve the exact text bytes, including a leading/trailing
	// newline. The GUI's display cap may truncate large content, but uncapped
	// stdout is not whitespace-normalized.
	showOut := &guiCappedBuffer{limit: 64}
	_, _ = showOut.Write([]byte("\nline one\nline two\n\n"))
	joined, truncated = guiLensOutputText(showOut, &guiCappedBuffer{limit: 64})
	if truncated || joined != "\nline one\nline two\n\n" {
		t.Errorf("show whitespace not preserved: %q truncated=%v", joined, truncated)
	}
	if joined, truncated = guiLensOutputText(&guiCappedBuffer{limit: 8}, &guiCappedBuffer{limit: 8}); joined != "" || truncated {
		t.Errorf("empty lens output = %q truncated=%v", joined, truncated)
	}
}

// ----------------------------------------------------------------- HTTP end to end

func TestGUILensHTTPEndToEnd(t *testing.T) {
	env := newTestEnv(t, t.TempDir(), testPassphrase)
	const (
		notesText   = "Alpha first line\nsecond line\n"
		guideText   = "intro\nsecond ALPHA line with alpha again\n"
		binaryText  = "Alpha hidden by extension\n"
		noMatchText = "nothing to see here\n"
	)
	src := filepath.Join(env.dir, "source")
	writeTreeFile(t, src, "docs/notes.txt", []byte(notesText))
	writeTreeFile(t, src, "docs/guide.md", []byte(guideText))
	writeTreeFile(t, src, "raw.bin", []byte(binaryText))
	writeTreeFile(t, src, "empty.log", []byte(noMatchText))
	archive := filepath.Join(env.dir, "lens.ctar")
	mustCTZIP(t, "pack", "--to", env.recipient, "-o", archive, "--profile", "fast", src)
	original, err := os.ReadFile(archive)
	if err != nil {
		t.Fatal(err)
	}
	// Snapshot the whole fixture tree before any Lens call; successful and
	// failed Lens calls must leave every file (including the archive) intact
	// and must not add files.
	before := snapshotTree(t, env.dir)

	srv, ts := startTestGUI(t, "zh")
	base, token := ts.URL, srv.token
	payload := func(extra map[string]interface{}) map[string]interface{} {
		m := map[string]interface{}{
			"action": "lens", "archive": archive, "vault": env.vault, "passphrase_file": env.passFile,
		}
		for k, v := range extra {
			m[k] = v
		}
		return m
	}
	mustLens := func(name string, req map[string]interface{}) (guiTestResponse, guiRunResult) {
		t.Helper()
		r, res := guiTestRun(t, base, token, req)
		if r.status != http.StatusOK || !res.OK || res.Code != 0 || res.Action != "lens" {
			t.Fatalf("%s: want HTTP 200 ok=true code=0 action=lens, got status %d res=%+v body=%s", name, r.status, res, r.body)
		}
		guiTestNoSecret(t, name, r, token, testPassphrase)
		return r, res
	}
	hitLine := regexp.MustCompile(`(?m)^(?:docs/notes\.txt|docs/guide\.md):[0-9]+:`)

	// ---- search (default lens_mode): Unicode case-insensitive, one line per
	// matching source line, only default text extensions are searched.
	_, res := mustLens("search default", payload(map[string]interface{}{"query": "alpha"}))
	for _, wantPart := range []string{
		"docs/notes.txt:1: Alpha first line",
		"docs/guide.md:2: second ALPHA line with alpha again",
	} {
		if !strings.Contains(res.Output, wantPart) {
			t.Errorf("default search output missing %q:\n%s", wantPart, res.Output)
		}
	}
	if strings.Count(res.Output, "docs/notes.txt:") != 1 || strings.Count(res.Output, "docs/guide.md:") != 1 {
		t.Errorf("default search should return one hit per matching line: %q", res.Output)
	}
	if strings.Contains(res.Output, "raw.bin") || strings.Contains(res.Output, binaryText) || strings.Contains(res.Output, "Alpha hidden") {
		t.Errorf("default search leaked the non-text-extension member: %q", res.Output)
	}

	// ---- case_sensitive=true distinguishes Alpha from ALPHA and alpha.
	_, res = mustLens("search case sensitive", payload(map[string]interface{}{
		"query": "Alpha", "case_sensitive": true, "max_hits": 1000,
	}))
	if !strings.Contains(res.Output, "docs/notes.txt:1: Alpha first line") {
		t.Errorf("case-sensitive search missed notes line: %q", res.Output)
	}
	if strings.Contains(res.Output, "docs/guide.md:") {
		t.Errorf("case-sensitive search should not match ALPHA/alpha in guide.md: %q", res.Output)
	}

	// ---- regex=true with a numeric max_hits accepted as a JSON number.
	_, res = mustLens("search regex", payload(map[string]interface{}{
		"query": "^second", "regex": true, "max_hits": 1000,
	}))
	for _, wantPart := range []string{
		"docs/notes.txt:2: second line",
		"docs/guide.md:2: second ALPHA line with alpha again",
	} {
		if !strings.Contains(res.Output, wantPart) {
			t.Errorf("regex search output missing %q:\n%s", wantPart, res.Output)
		}
	}

	// ---- max_hits=1 retains one hit and reports the CLI hint on stderr, which
	// the GUI appends to the result. The archive is still fully verified.
	_, res = mustLens("search max hits", payload(map[string]interface{}{"query": "alpha", "max_hits": "1"}))
	if n := len(hitLine.FindAllString(res.Output, -1)); n != 1 {
		t.Errorf("max_hits=1 returned %d hit lines, want 1:\n%s", n, res.Output)
	}
	if !strings.Contains(res.Output, "命中数达到 --max-hits 1") {
		t.Errorf("max_hits=1 output missing the Lens stderr hint:\n%s", res.Output)
	}

	// ---- a query that looks like a mode flag stays a query, not --list.
	_, res = mustLens("flag-looking query", payload(map[string]interface{}{"query": "--list"}))
	if res.Output != "" {
		t.Errorf("flag-looking query should have no hits, got %q", res.Output)
	}

	// ---- list: text members with original byte sizes; never file contents or
	// the .bin member.
	_, res = mustLens("list", payload(map[string]interface{}{"lens_mode": "list"}))
	for _, wantPart := range []string{
		"docs/notes.txt\t" + strconv.Itoa(len(notesText)),
		"docs/guide.md\t" + strconv.Itoa(len(guideText)),
		"empty.log\t" + strconv.Itoa(len(noMatchText)),
	} {
		if !strings.Contains(res.Output, wantPart) {
			t.Errorf("list output missing %q:\n%s", wantPart, res.Output)
		}
	}
	if strings.Contains(res.Output, "raw.bin") || strings.Contains(res.Output, "Alpha first line") {
		t.Errorf("list output leaked a non-text member or file content:\n%s", res.Output)
	}

	// ---- show: the decoded text member exactly, including its line endings.
	_, res = mustLens("show", payload(map[string]interface{}{"lens_mode": "show", "lens_path": "docs/notes.txt"}))
	if res.Output != notesText {
		t.Errorf("show output = %q, want %q", res.Output, notesText)
	}

	// ---- show errors: missing text path and binary-extension target are exit 4
	// with no stdout/plaintext in the response.
	for _, target := range []string{"docs/missing.txt", "raw.bin"} {
		r, res := guiTestRun(t, base, token, payload(map[string]interface{}{"lens_mode": "show", "lens_path": target}))
		if r.status != http.StatusOK || res.OK || res.Code != exitFormat || res.Output != "" || res.Message == "" {
			t.Errorf("show %q: want HTTP 200 ok=false code=4 with message and no output, got status %d %+v", target, r.status, res)
		}
		guiTestNoSecret(t, "show failure "+target, r, token, testPassphrase, "Alpha first line", binaryText)
	}

	// ---- wrong passphrase: exit 3, no stdout, no plaintext or passphrase in
	// the JSON response or headers.
	wrongPass := filepath.Join(t.TempDir(), "wrong-pass.txt")
	const wrongPassText = "wrong-passphrase-sentinel-0123456789"
	if err := os.WriteFile(wrongPass, []byte(wrongPassText+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	badPassReq := payload(map[string]interface{}{"query": "alpha", "passphrase_file": wrongPass})
	r, res := guiTestRun(t, base, token, badPassReq)
	if r.status != http.StatusOK || res.OK || res.Code != exitAuth || res.Output != "" || res.Message == "" {
		t.Errorf("wrong passphrase: want HTTP 200 ok=false code=3 with message and no output, got status %d %+v", r.status, res)
	}
	guiTestNoSecret(t, "wrong passphrase", r, token, testPassphrase, wrongPassText, "Alpha first line", "second ALPHA line", "Alpha hidden")

	// ---- wrong Vault (a different Vault): authentication failure, no output.
	otherEnv := newTestEnv(t, filepath.Join(t.TempDir(), "other"), "a completely different vault passphrase")
	r, res = guiTestRun(t, base, token, payload(map[string]interface{}{"query": "alpha", "vault": otherEnv.vault}))
	if r.status != http.StatusOK || res.OK || res.Code == 0 || res.Output != "" || res.Message == "" {
		t.Errorf("wrong vault: want HTTP 200 ok=false non-zero code with message and no output, got status %d %+v", r.status, res)
	}
	guiTestNoSecret(t, "wrong vault", r, token, testPassphrase, "Alpha first line", "second ALPHA line")

	// ---- tampered archive: a flipped final byte must fail with exit 3 before
	// any buffered result is returned. Use a copy outside env.dir so the
	// fixture snapshot comparison can still prove Lens did not touch anything.
	tampered := append([]byte(nil), original...)
	tampered[len(tampered)-1] ^= 0x01
	tamperedArchive := filepath.Join(t.TempDir(), "tampered.ctar")
	if err := os.WriteFile(tamperedArchive, tampered, 0600); err != nil {
		t.Fatal(err)
	}
	r, res = guiTestRun(t, base, token, payload(map[string]interface{}{"query": "alpha", "archive": tamperedArchive}))
	if r.status != http.StatusOK || res.OK || res.Code != exitAuth || res.Output != "" || res.Message == "" {
		t.Errorf("tampered archive: want HTTP 200 ok=false code=3 with message and no output, got status %d %+v", r.status, res)
	}
	guiTestNoSecret(t, "tampered archive", r, token, testPassphrase, "Alpha first line", "second ALPHA line", "Alpha hidden")

	// ---- the original archive and the whole fixture tree are untouched; no
	// staging or result files were produced.
	after := snapshotTree(t, env.dir)
	if !reflect.DeepEqual(before, after) {
		t.Errorf("Lens changed files in the fixture directory (no disk extraction/write expected)")
	}
	final, err := os.ReadFile(archive)
	if err != nil || !reflect.DeepEqual(original, final) {
		t.Errorf("the original archive changed during Lens runs (err=%v)", err)
	}
	requireNoStaging(t, env.dir)
}

// ----------------------------------------------------------------- static assets

func TestGUILensStaticAssets(t *testing.T) {
	index, err := guiAssets.ReadFile("gui_assets/index.html")
	if err != nil {
		t.Fatal(err)
	}
	js, err := guiAssets.ReadFile("gui_assets/app.js")
	if err != nil {
		t.Fatal(err)
	}
	css, err := guiAssets.ReadFile("gui_assets/app.css")
	if err != nil {
		t.Fatal(err)
	}
	indexText, jsText, cssText := string(index), string(js), string(css)

	// ---- tab/panel arrays and DOM order: lens is the fifth workspace.
	wantOrder := []string{"create", "extract", "bridge", "key", "lens"}
	tabs := regexp.MustCompile(`data-tab="([^"]+)"`).FindAllStringSubmatch(indexText, -1)
	var gotTabs []string
	for _, m := range tabs {
		gotTabs = append(gotTabs, m[1])
	}
	if !reflect.DeepEqual(gotTabs, wantOrder) {
		t.Errorf("HTML tabs = %q, want %q", gotTabs, wantOrder)
	}
	panels := regexp.MustCompile(`data-panel="([^"]+)"`).FindAllStringSubmatch(indexText, -1)
	var gotPanels []string
	for _, m := range panels {
		gotPanels = append(gotPanels, m[1])
	}
	if !reflect.DeepEqual(gotPanels, wantOrder) {
		t.Errorf("HTML panels = %q, want %q", gotPanels, wantOrder)
	}
	if !strings.Contains(jsText, "var PANELS = ['create', 'extract', 'bridge', 'key', 'lens'];") ||
		!strings.Contains(jsText, "var TABS = ['create', 'extract', 'bridge', 'key', 'lens'];") {
		t.Errorf("app.js PANELS/TABS arrays are not in sync with the five HTML workspaces")
	}

	// ---- Lens tab title (zh + en) and the required control ids/attributes.
	for _, want := range []string{
		`id="tab-lens"`, `aria-controls="panel-lens"`, `data-tab="lens"`, `data-i18n="tab.lens">文献检索<`,
		`id="panel-lens"`, `data-panel="lens"`, `id="lens-form"`, `id="lens-archive"`, `id="lens-vault"`,
		`id="lens-passphrase"`, `id="lens-mode"`, `id="lens-query"`, `id="lens-regex"`, `id="lens-case"`,
		`id="lens-max-hits"`, `id="lens-path"`, `id="lens-result"`, `value="1000"`, `readonly`,
		`data-browse="lens-archive"`, `data-browse="lens-vault"`, `data-browse="lens-passphrase"`,
		`value="search"`, `value="list"`, `value="show"`,
	} {
		if !strings.Contains(indexText, want) {
			t.Errorf("index.html missing Lens control/attribute %q", want)
		}
	}
	if n := strings.Count(indexText, `data-lens-field="search"`); n != 3 {
		t.Errorf(`index.html has %d data-lens-field="search" groups, want 3`, n)
	}
	if n := strings.Count(indexText, `data-lens-field="show"`); n != 1 {
		t.Errorf(`index.html has %d data-lens-field="show" groups, want 1`, n)
	}
	for _, want := range []string{
		`'tab.lens': '文献检索'`, `'tab.lens': 'Literature Lens'`,
		`action: 'lens'`, `buildLensPayload`, `syncLensModeUI`, `renderLensResult`, `data-lens-field`,
		`'lens.run.search'`, `'lens.run.list'`, `'lens.run.show'`,
		`'lens.note'`, `'lens.maxhits'`, `'lens.archive.ext'`, `'lens.mode'`,
	} {
		if !strings.Contains(jsText, want) {
			t.Errorf("app.js missing Lens implementation fragment %q", want)
		}
	}

	// Every Lens i18n key used by the new markup/logic must exist in BOTH
	// dictionaries (each quoted key is counted twice: zh and en).
	lensKeys := []string{
		"tab.lens", "lens.heading", "lens.lead",
		"lens.archive.label", "lens.archive.placeholder", "lens.archive.help",
		"lens.vault.label", "lens.vault.placeholder", "lens.vault.help",
		"lens.passphrase.label", "lens.passphrase.placeholder", "lens.passphrase.help",
		"lens.mode.label", "lens.mode.search", "lens.mode.list", "lens.mode.show", "lens.mode.help",
		"lens.query.label", "lens.query.placeholder", "lens.query.help",
		"lens.regex", "lens.case",
		"lens.maxhits.label", "lens.maxhits.placeholder", "lens.maxhits.help",
		"lens.path.label", "lens.path.placeholder", "lens.path.help", "lens.note",
		"lens.run.search", "lens.run.list", "lens.run.show",
		"lens.result.title", "lens.result.label", "lens.result.note",
		"lens.empty", "lens.truncated", "lens.field.mode",
		"lens.archive.required", "lens.archive.ext", "lens.vault.required",
		"lens.query.required", "lens.path.required", "lens.maxhits", "lens.mode",
	}
	for _, key := range lensKeys {
		if n := strings.Count(jsText, "'"+key+"':"); n != 2 {
			t.Errorf("Lens i18n key %q has %d dictionary entries, want 2 (zh+en)", key, n)
		}
	}

	// Lens-specific markup must keep the no-inline-script/style/handler policy
	// and the single local script reference (the whole-file checks live in
	// TestGUILanguageResourcesAndStaticHygiene; this is a focused guard).
	if strings.Contains(indexText, "<style") || regexp.MustCompile(`\sstyle\s*=`).MatchString(indexText) {
		t.Errorf("index.html contains inline style after the Lens panel was added")
	}
	if regexp.MustCompile(`(?i)\son[a-z]+\s*=`).MatchString(indexText) {
		t.Errorf("index.html contains an inline event-handler attribute")
	}
	if scripts := regexp.MustCompile(`(?i)<script\b[^>]*>`).FindAllString(indexText, -1); len(scripts) != 1 || !strings.Contains(scripts[0], `src="/app.js"`) {
		t.Errorf("index.html should still reference exactly one local script, got %v", scripts)
	}
	// The result area is mandatory read-only, and CSS gives it a usable height.
	if !regexp.MustCompile(`<textarea[^>]*id="lens-result"[^>]*readonly|<textarea[^>]*readonly[^>]*id="lens-result"`).MatchString(indexText) {
		t.Errorf("lens-result must be a read-only textarea")
	}
	if !strings.Contains(cssText, ".lens-result-text") || !strings.Contains(cssText, "min-height: 320px") {
		t.Errorf("app.css is missing the Lens result-area styling")
	}
}
