package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

// ----------------------------------------------------------------- test helpers

type guiTestResponse struct {
	status int
	header http.Header
	body   []byte
}

func guiTestDoRequest(t *testing.T, req *http.Request) guiTestResponse {
	t.Helper()
	client := &http.Client{Timeout: 120 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", req.Method, req.URL.Path, err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	return guiTestResponse{status: resp.StatusCode, header: resp.Header.Clone(), body: data}
}

func guiTestDo(t *testing.T, method, rawURL string, body []byte, headers map[string]string) guiTestResponse {
	t.Helper()
	var rdr io.Reader
	if body != nil {
		rdr = bytes.NewReader(body)
	}
	req, err := http.NewRequest(method, rawURL, rdr)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	return guiTestDoRequest(t, req)
}

func guiTestGet(t *testing.T, rawURL, token string, extra map[string]string) guiTestResponse {
	t.Helper()
	headers := make(map[string]string, len(extra)+1)
	if token != "" {
		headers["X-CTZIP-Token"] = token
	}
	for k, v := range extra {
		headers[k] = v
	}
	return guiTestDo(t, http.MethodGet, rawURL, nil, headers)
}

func guiTestPostRaw(t *testing.T, rawURL, token, contentType string, body []byte) guiTestResponse {
	t.Helper()
	headers := map[string]string{}
	if contentType != "" {
		headers["Content-Type"] = contentType
	}
	if token != "" {
		headers["X-CTZIP-Token"] = token
	}
	return guiTestDo(t, http.MethodPost, rawURL, body, headers)
}

func guiTestPost(t *testing.T, rawURL, token string, payload interface{}) guiTestResponse {
	t.Helper()
	body, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal request: %v", err)
	}
	return guiTestPostRaw(t, rawURL, token, "application/json", body)
}

func guiTestJSONMap(t *testing.T, r guiTestResponse) map[string]interface{} {
	t.Helper()
	var m map[string]interface{}
	if err := json.Unmarshal(r.body, &m); err != nil {
		t.Fatalf("response is not a JSON object (status %d): %v\n%s", r.status, err, r.body)
	}
	return m
}

func startTestGUI(t *testing.T, lang string) (*guiServer, *httptest.Server) {
	t.Helper()
	srv, err := newGUIServer(lang)
	if err != nil {
		t.Fatalf("newGUIServer: %v", err)
	}
	ts := httptest.NewUnstartedServer(srv.handler())
	tcp, ok := ts.Listener.Addr().(*net.TCPAddr)
	if !ok {
		t.Fatalf("unexpected listener address %T", ts.Listener.Addr())
	}
	srv.port = strconv.Itoa(tcp.Port)
	ts.Start()
	t.Cleanup(ts.Close)
	return srv, ts
}

func guiTestPort(t *testing.T, base string) string {
	t.Helper()
	u, err := url.Parse(base)
	if err != nil {
		t.Fatalf("parse base url: %v", err)
	}
	_, port, err := net.SplitHostPort(u.Host)
	if err != nil {
		t.Fatalf("split base host: %v", err)
	}
	return port
}

func guiTestRun(t *testing.T, base, token string, payload interface{}) (guiTestResponse, guiRunResult) {
	t.Helper()
	r := guiTestPost(t, base+"/api/run", token, payload)
	var res guiRunResult
	if err := json.Unmarshal(r.body, &res); err != nil {
		t.Fatalf("run response is not a guiRunResult (status %d): %v\n%s", r.status, err, r.body)
	}
	return r, res
}

// guiTestNoSecret fails if any of the secrets appears in a response body or
// header value. The token-bearing startup URL is intentionally printed to the
// local terminal by cmdGUI; it must never be echoed by the HTTP API or logs.
func guiTestNoSecret(t *testing.T, what string, r guiTestResponse, secrets ...string) {
	t.Helper()
	for _, s := range secrets {
		if s == "" {
			continue
		}
		if strings.Contains(string(r.body), s) {
			t.Fatalf("%s: secret leaked into response body", what)
		}
		for k, vals := range r.header {
			for _, v := range vals {
				if strings.Contains(v, s) {
					t.Fatalf("%s: secret leaked into response header %s", what, k)
				}
			}
		}
	}
}

// ----------------------------------------------------------------- CLI / listen

func TestGUICLIArgsAndLoopbackOnly(t *testing.T) {
	good := map[string]string{
		"127.0.0.1:0":         "127.0.0.1:0",
		"127.0.0.1:8080":      "127.0.0.1:8080",
		"127.0.0.2:9":         "127.0.0.2:9",
		"localhost:0":         "127.0.0.1:0",
		"LOCALHOST:18080":     "127.0.0.1:18080",
		"[::1]:0":             "[::1]:0",
		"[::1]:65535":         "[::1]:65535",
		"[0:0:0:0:0:0:0:1]:0": "[::1]:0",
	}
	for in, want := range good {
		got, err := normalizeGUIListen(in)
		if err != nil {
			t.Errorf("normalizeGUIListen(%q) unexpected error: %v", in, err)
			continue
		}
		if got != want {
			t.Errorf("normalizeGUIListen(%q) = %q, want %q", in, got, want)
		}
	}
	bad := []string{
		"0.0.0.0:0", ":0", "[::]:0", "192.168.1.20:0", "10.0.0.1:8080",
		"example.com:0", "localhost:0:0", "127.0.0.1", "127.0.0.1:", "127.0.0.1:65536",
		"127.0.0.1:-1", "127.0.0.1:abc", "127.0.0.1:080", "localhost", "", "[::1]",
	}
	for _, in := range bad {
		if got, err := normalizeGUIListen(in); err == nil {
			t.Errorf("normalizeGUIListen(%q) = %q, want rejection", in, got)
		}
	}

	opts, err := parseGUIArgs(nil)
	if err != nil {
		t.Fatalf("parseGUIArgs(nil): %v", err)
	}
	if opts.listen != "127.0.0.1:0" || opts.lang != "zh" || opts.noOpen {
		t.Fatalf("unexpected defaults: %+v", opts)
	}
	opts, err = parseGUIArgs([]string{"--listen", "127.0.0.1:1234", "--no-open", "--lang=en"})
	if err != nil || opts.listen != "127.0.0.1:1234" || opts.lang != "en" || !opts.noOpen {
		t.Fatalf("parseGUIArgs flags: %+v, %v", opts, err)
	}

	// A rejected --listen must fail as a usage error before any socket is bound
	// or any browser launch is attempted. These calls therefore return promptly.
	for _, args := range [][]string{
		{"gui", "--listen", "0.0.0.0:0", "--no-open"},
		{"gui", "--listen", "192.168.1.10:0", "--no-open"},
		{"gui", "--listen", "[::]:0", "--no-open"},
		{"gui", "--listen", "example.com:0", "--no-open"},
		{"gui", "--lang", "fr"},
		{"gui", "--no-open", "extra-positional"},
		{"gui", "--no-such-flag"},
		{"gui", "--listen"},
	} {
		var out, errb bytes.Buffer
		code := run(args, &out, &errb)
		if code != exitUsage {
			t.Errorf("run(%v) exit %d, want %d (stderr=%q)", args, code, exitUsage, errb.String())
		}
		if strings.Contains(out.String(), "CTZIP GUI:") {
			t.Errorf("run(%v) printed a session URL despite usage failure", args)
		}
	}

	var out, errb bytes.Buffer
	if code := run([]string{"help", "gui"}, &out, &errb); code != 0 {
		t.Fatalf("help gui exit %d: %s", code, errb.String())
	}
	for _, want := range []string{"--listen", "--no-open", "--lang", "回环", "X-CTZIP-Token"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("help gui missing %q", want)
		}
	}
	out.Reset()
	errb.Reset()
	if code := run([]string{"gui", "--help"}, &out, &errb); code != 0 || !strings.Contains(out.String(), "--no-open") {
		t.Fatalf("gui --help exit %d out=%q err=%q", code, out.String(), errb.String())
	}
	out.Reset()
	if code := run([]string{"--version"}, &out, &errb); code != 0 || strings.TrimSpace(out.String()) != "ctzip "+ctzipVersion {
		t.Fatalf("version output %q (exit %d)", out.String(), code)
	}
}

// ----------------------------------------------------------------- static / auth / host-origin

func TestGUIStaticCSPAndAuthBoundaries(t *testing.T) {
	srv, ts := startTestGUI(t, "zh")
	base := ts.URL
	token := srv.token
	if len(token) != 43 {
		t.Fatalf("token length %d, want 43 (32 bytes base64url)", len(token))
	}
	rawTok, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil || len(rawTok) != 32 {
		t.Fatalf("token is not 32 random bytes in base64url: %v len=%d", err, len(rawTok))
	}

	// Index is public (the token travels in the fragment and is never sent in a
	// navigation request) but is protected by CSP and no-store.
	index := guiTestGet(t, base+"/", "", nil)
	if index.status != http.StatusOK {
		t.Fatalf("GET / status %d", index.status)
	}
	if got := index.header.Get("Content-Security-Policy"); got != guiCSP {
		t.Fatalf("CSP = %q, want %q", got, guiCSP)
	}
	for k, want := range map[string]string{
		"Cache-Control":              "no-store",
		"X-Content-Type-Options":     "nosniff",
		"X-Frame-Options":            "DENY",
		"Referrer-Policy":            "no-referrer",
		"Cross-Origin-Opener-Policy": "same-origin",
	} {
		if got := index.header.Get(k); got != want {
			t.Errorf("%s = %q, want %q", k, got, want)
		}
	}
	if index.header.Get("Access-Control-Allow-Origin") != "" {
		t.Errorf("unexpected CORS allow header on index")
	}
	if !strings.Contains(index.header.Get("Content-Type"), "text/html") {
		t.Errorf("index content type %q", index.header.Get("Content-Type"))
	}
	if !strings.Contains(string(index.body), "CTZIP") || !strings.Contains(string(index.body), `src="/app.js"`) {
		t.Errorf("index body does not look like the embedded CTZIP page")
	}
	guiTestNoSecret(t, "index", index, token)

	for path, wantType := range map[string]string{
		"/app.css":     "text/css",
		"/app.js":      "text/javascript",
		"/favicon.svg": "image/svg+xml",
	} {
		r := guiTestGet(t, base+path, "", nil)
		if r.status != http.StatusOK || len(r.body) == 0 {
			t.Errorf("GET %s status %d len %d", path, r.status, len(r.body))
		}
		if ct := r.header.Get("Content-Type"); !strings.HasPrefix(ct, wantType) {
			t.Errorf("GET %s content-type %q, want prefix %q", path, ct, wantType)
		}
		if r.header.Get("Cache-Control") != "no-store" {
			t.Errorf("GET %s Cache-Control %q", path, r.header.Get("Cache-Control"))
		}
		if r.header.Get("Content-Security-Policy") != guiCSP {
			t.Errorf("GET %s missing CSP", path)
		}
	}
	// Only the five embedded static paths are served; nothing from the repo,
	// embedded FS directory listing, or API namespace falls through.
	for _, path := range []string{"/gui.go", "/main.go", "/api", "/gui_assets/", "/app.js.map"} {
		r := guiTestGet(t, base+path, token, nil)
		if r.status != http.StatusNotFound && r.status != http.StatusUnauthorized {
			t.Errorf("GET %s status %d, want 404 (or 401 for /api)", path, r.status)
		}
	}

	// ---- API token rules
	stateNoToken := guiTestGet(t, base+"/api/state", "", nil)
	if stateNoToken.status != http.StatusUnauthorized {
		t.Fatalf("/api/state without token: status %d, want 401", stateNoToken.status)
	}
	if m := guiTestJSONMap(t, stateNoToken); m["ok"] != false || m["error_key"] != "status.unauthorized" || m["code"] != float64(exitAuth) {
		t.Fatalf("unexpected 401 body: %v", m)
	}
	if ct := stateNoToken.header.Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		t.Errorf("API error content type %q", ct)
	}
	if stateNoToken.header.Get("Cache-Control") != "no-store" {
		t.Errorf("API error Cache-Control %q", stateNoToken.header.Get("Cache-Control"))
	}
	for _, badTok := range []string{"wrong", token + "x", token[:len(token)-1], strings.ToUpper(token)} {
		r := guiTestGet(t, base+"/api/state", badTok, nil)
		if r.status != http.StatusForbidden {
			t.Errorf("wrong token %q: status %d, want 403", badTok, r.status)
		}
	}
	stateOK := guiTestGet(t, base+"/api/state", token, nil)
	if stateOK.status != http.StatusOK {
		t.Fatalf("/api/state with token: status %d, body %s", stateOK.status, stateOK.body)
	}
	var st guiStateResult
	if err := json.Unmarshal(stateOK.body, &st); err != nil {
		t.Fatalf("state JSON: %v", err)
	}
	if !st.OK || st.Code != 0 || st.Lang != "zh" || st.Version != ctzipVersion || st.CWD == "" || st.Home == "" || st.Separator == "" || st.MaxRecipients != guiMaxRecipients {
		t.Fatalf("unexpected state: %+v", st)
	}
	guiTestNoSecret(t, "state", stateOK, token)
	guiTestNoSecret(t, "state-401", stateNoToken, token)
	guiTestNoSecret(t, "state-403", guiTestGet(t, base+"/api/state", "wrong", nil), token)

	// Unknown API endpoints are 404 only after authentication; wrong methods 405.
	if r := guiTestGet(t, base+"/api/nope", "", nil); r.status != http.StatusUnauthorized {
		t.Errorf("unauthenticated unknown API endpoint: status %d, want 401", r.status)
	}
	if r := guiTestGet(t, base+"/api/nope", token, nil); r.status != http.StatusNotFound {
		t.Errorf("authenticated unknown API endpoint: status %d, want 404", r.status)
	}
	if r := guiTestDo(t, http.MethodPost, base+"/api/state", nil, map[string]string{"X-CTZIP-Token": token}); r.status != http.StatusMethodNotAllowed || r.header.Get("Allow") != "GET" {
		t.Errorf("POST /api/state: status %d Allow %q", r.status, r.header.Get("Allow"))
	}
	if r := guiTestDo(t, http.MethodGet, base+"/api/run", nil, map[string]string{"X-CTZIP-Token": token}); r.status != http.StatusMethodNotAllowed || r.header.Get("Allow") != "POST" {
		t.Errorf("GET /api/run: status %d Allow %q", r.status, r.header.Get("Allow"))
	}

	port := guiTestPort(t, base)
	doWith := func(mutate func(req *http.Request)) guiTestResponse {
		t.Helper()
		req, err := http.NewRequest(http.MethodGet, base+"/api/state", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("X-CTZIP-Token", token)
		mutate(req)
		return guiTestDoRequest(t, req)
	}

	// ---- Host must be loopback with THIS listener port (DNS-rebinding guard)
	badHosts := []string{"evil.example:" + port, "192.168.1.5:" + port, "127.0.0.1:1", "127.0.0.1"}
	if port == "80" {
		badHosts = badHosts[:3]
	}
	for _, host := range badHosts {
		r := doWith(func(req *http.Request) { req.Host = host })
		if r.status != http.StatusForbidden {
			t.Errorf("Host %q: status %d, want 403", host, r.status)
		}
		guiTestNoSecret(t, "bad-host", r, token)
	}
	for _, host := range []string{"127.0.0.1:" + port, "localhost:" + port, "[::1]:" + port} {
		r := doWith(func(req *http.Request) { req.Host = host })
		if r.status != http.StatusOK {
			t.Errorf("loopback Host %q: status %d, want 200", host, r.status)
		}
	}

	// ---- Origin, when present, must be this loopback origin over http
	goodOrigins := []string{"http://127.0.0.1:" + port, "http://localhost:" + port}
	badOrigins := []string{
		"http://evil.example", "http://127.0.0.1:1", "https://127.0.0.1:" + port,
		"null", "file://", "http://127.0.0.1:" + port + "/x", "http://user@127.0.0.1:" + port,
	}
	for _, origin := range goodOrigins {
		r := doWith(func(req *http.Request) { req.Header.Set("Origin", origin) })
		if r.status != http.StatusOK {
			t.Errorf("Origin %q: status %d, want 200", origin, r.status)
		}
	}
	for _, origin := range badOrigins {
		r := doWith(func(req *http.Request) { req.Header.Set("Origin", origin) })
		if r.status != http.StatusForbidden {
			t.Errorf("Origin %q: status %d, want 403", origin, r.status)
		}
	}
	for site, want := range map[string]int{
		"cross-site":  http.StatusForbidden,
		"same-site":   http.StatusForbidden,
		"same-origin": http.StatusOK,
		"none":        http.StatusOK,
	} {
		r := doWith(func(req *http.Request) { req.Header.Set("Sec-Fetch-Site", site) })
		if r.status != want {
			t.Errorf("Sec-Fetch-Site %q: status %d, want %d", site, r.status, want)
		}
	}

	// Static content also rejects a foreign Host (DNS rebinding against the UI).
	r := doWith(func(req *http.Request) { req.URL.Path = "/"; req.Host = "evil.example:" + port })
	if r.status != http.StatusForbidden {
		t.Errorf("index with foreign Host: status %d, want 403", r.status)
	}

	// --lang=en is reflected in state; tokens differ between sessions.
	srvEN, tsEN := startTestGUI(t, "en")
	if srvEN.token == token {
		t.Fatalf("two GUI sessions generated the same token")
	}
	stENResp := guiTestGet(t, tsEN.URL+"/api/state", srvEN.token, nil)
	var stEN guiStateResult
	if err := json.Unmarshal(stENResp.body, &stEN); err != nil || !stEN.OK || stEN.Lang != "en" {
		t.Fatalf("en state: err=%v state=%+v", err, stEN)
	}

	// The in-memory net/http error sink never contains the session token.
	if logText := srv.logSink.String(); strings.Contains(logText, token) {
		t.Fatalf("token leaked into server log sink")
	}
}

// ----------------------------------------------------------------- browse API

func TestGUIBrowseEndpoints(t *testing.T) {
	srv, ts := startTestGUI(t, "zh")
	base, token := ts.URL, srv.token
	root := t.TempDir()
	for _, d := range []string{"alpha", "Beta", filepath.Join("alpha", "inner-dir")} {
		if err := os.MkdirAll(filepath.Join(root, d), 0700); err != nil {
			t.Fatal(err)
		}
	}
	writeTreeFile(t, root, "notes.txt", []byte("hello"))
	writeTreeFile(t, root, filepath.Join("alpha", "inner.txt"), []byte("inner"))

	browse := func(path, mode string) (guiTestResponse, guiBrowseResult) {
		t.Helper()
		q := url.Values{}
		q.Set("mode", mode)
		if path != "" {
			q.Set("path", path)
		}
		r := guiTestGet(t, base+"/api/browse?"+q.Encode(), token, nil)
		var res guiBrowseResult
		if err := json.Unmarshal(r.body, &res); err != nil {
			t.Fatalf("browse JSON: %v (status %d): %s", err, r.status, r.body)
		}
		return r, res
	}
	find := func(res guiBrowseResult, name string) *guiBrowseEntry {
		for i := range res.Entries {
			if res.Entries[i].Name == name {
				return &res.Entries[i]
			}
		}
		return nil
	}

	r, anyRes := browse(root, "any")
	if r.status != http.StatusOK || !anyRes.OK || anyRes.Code != 0 {
		t.Fatalf("browse any: status %d res %+v body %s", r.status, anyRes, r.body)
	}
	if anyRes.Path != filepath.Clean(root) {
		t.Errorf("browse path = %q, want %q", anyRes.Path, filepath.Clean(root))
	}
	if anyRes.Parent != filepath.Dir(filepath.Clean(root)) {
		t.Errorf("browse parent = %q, want %q", anyRes.Parent, filepath.Dir(filepath.Clean(root)))
	}
	if len(anyRes.Roots) == 0 {
		t.Errorf("browse roots empty")
	}
	// Directories first, then files, case-insensitive by name.
	var names []string
	for _, e := range anyRes.Entries {
		names = append(names, e.Name)
	}
	wantOrder := []string{"alpha", "Beta", "notes.txt"}
	if fmt.Sprint(names) != fmt.Sprint(wantOrder) {
		t.Errorf("browse any order = %v, want %v", names, wantOrder)
	}
	alpha, beta, notes := find(anyRes, "alpha"), find(anyRes, "Beta"), find(anyRes, "notes.txt")
	if alpha == nil || beta == nil || notes == nil {
		t.Fatalf("browse any missing expected entries: %v", names)
	}
	if !alpha.IsDir || alpha.IsFile || alpha.Size != 0 || alpha.Path != filepath.Join(filepath.Clean(root), "alpha") {
		t.Errorf("bad dir entry alpha: %+v", *alpha)
	}
	if !notes.IsFile || notes.IsDir || notes.Size != 5 || notes.Path != filepath.Join(filepath.Clean(root), "notes.txt") {
		t.Errorf("bad file entry notes: %+v", *notes)
	}
	guiTestNoSecret(t, "browse", r, token)

	// mode=dir lists only directories; mode=file lists directories + files.
	_, dirRes := browse(root, "dir")
	for _, e := range dirRes.Entries {
		if !e.IsDir || e.IsFile {
			t.Errorf("mode=dir returned non-directory %+v", e)
		}
	}
	if find(dirRes, "notes.txt") != nil {
		t.Errorf("mode=dir must not list files")
	}
	_, fileRes := browse(root, "file")
	for _, want := range []string{"alpha", "Beta", "notes.txt"} {
		if find(fileRes, want) == nil {
			t.Errorf("mode=file missing %q", want)
		}
	}
	// Navigating into a subdirectory works and reports its parent.
	_, subRes := browse(filepath.Join(root, "alpha"), "any")
	if subRes.Path != filepath.Join(filepath.Clean(root), "alpha") || subRes.Parent != filepath.Clean(root) {
		t.Errorf("subdir path/parent = %q/%q", subRes.Path, subRes.Parent)
	}
	if find(subRes, "inner.txt") == nil || find(subRes, "inner-dir") == nil {
		t.Errorf("subdir listing missing expected entries")
	}
	// Empty path starts at cwd.
	r, cwdRes := browse("", "any")
	cwd, _ := os.Getwd()
	if r.status != http.StatusOK || cwdRes.Path != filepath.Clean(cwd) {
		t.Errorf("empty path browse: status %d path %q want cwd %q", r.status, cwdRes.Path, cwd)
	}

	// Token is required for browse.
	if r := guiTestGet(t, base+"/api/browse?mode=any&path="+url.QueryEscape(root), "", nil); r.status != http.StatusUnauthorized {
		t.Errorf("browse without token: status %d, want 401", r.status)
	}

	// Invalid inputs are rejected with structured 400 JSON (no filesystem walk).
	badQueries := []struct {
		name, path, mode string
		wantCode         int
	}{
		{"bad mode", root, "everything", exitUsage},
		{"relative path", "relative/path", "any", exitUsage},
		{"parent traversal", root + string(filepath.Separator) + ".." + string(filepath.Separator) + "elsewhere", "any", exitUsage},
		{"backslash traversal", root + `\..\elsewhere`, "any", exitUsage},
		{"bare dotdot", "..", "dir", exitUsage},
		{"nul byte", root + "\x00x", "any", exitUsage},
		{"newline", root + "\n", "any", exitUsage},
		{"too long", root + string(filepath.Separator) + strings.Repeat("a", guiMaxPathBytes+10), "any", exitUsage},
		{"nonexistent", filepath.Join(root, "does-not-exist"), "any", exitIO},
		{"path is a file", filepath.Join(root, "notes.txt"), "any", exitIO},
	}
	for _, tc := range badQueries {
		q := url.Values{}
		q.Set("mode", tc.mode)
		q.Set("path", tc.path)
		r := guiTestGet(t, base+"/api/browse?"+q.Encode(), token, nil)
		if r.status != http.StatusBadRequest {
			t.Errorf("%s: status %d, want 400 (body %s)", tc.name, r.status, r.body)
			continue
		}
		m := guiTestJSONMap(t, r)
		if m["ok"] != false || m["code"] != float64(tc.wantCode) || m["message"] == "" {
			t.Errorf("%s: unexpected error body %v", tc.name, m)
		}
	}

	// guiCleanBrowsePath directly rejects a traversal segment even when it also
	// names an existing directory, while accepting a clean absolute path.
	if _, err := guiCleanBrowsePath(root + string(filepath.Separator) + "alpha" + string(filepath.Separator) + ".." + string(filepath.Separator) + "Beta"); err == nil {
		t.Errorf("guiCleanBrowsePath accepted a .. segment")
	}
	if clean, err := guiCleanBrowsePath(filepath.Join(root, "alpha") + string(filepath.Separator)); err != nil || clean != filepath.Join(filepath.Clean(root), "alpha") {
		t.Errorf("guiCleanBrowsePath clean path = %q, %v", clean, err)
	}
	if logText := srv.logSink.String(); strings.Contains(logText, token) {
		t.Fatalf("token leaked into server log sink during browse tests")
	}
}

// ----------------------------------------------------------------- request validation + busy gate

func TestGUIRunValidationAndBusyGate(t *testing.T) {
	srv, ts := startTestGUI(t, "zh")
	base, token := ts.URL, srv.token
	dir := t.TempDir()
	out := filepath.Join(dir, "never-created.ctar")

	checkError := func(name string, r guiTestResponse, wantStatus, wantCode int) guiRunResult {
		t.Helper()
		if r.status != wantStatus {
			t.Errorf("%s: status %d, want %d (body %s)", name, r.status, wantStatus, r.body)
		}
		var res guiRunResult
		if err := json.Unmarshal(r.body, &res); err != nil {
			t.Errorf("%s: invalid JSON %v: %s", name, err, r.body)
			return res
		}
		if res.OK || res.Code != wantCode || res.Key != "" || res.Revealed {
			t.Errorf("%s: unexpected result %+v", name, res)
		}
		if r.header.Get("Cache-Control") != "no-store" || !strings.HasPrefix(r.header.Get("Content-Type"), "application/json") {
			t.Errorf("%s: missing JSON/no-store headers", name)
		}
		guiTestNoSecret(t, name, r, token)
		return res
	}

	checkError("unknown action", guiTestPost(t, base+"/api/run", token, map[string]interface{}{"action": "delete_everything"}), http.StatusBadRequest, exitUsage)
	checkError("missing action", guiTestPost(t, base+"/api/run", token, map[string]interface{}{}), http.StatusBadRequest, exitUsage)
	// Unknown fields (notably any attempt to smuggle argv/command) are rejected.
	checkError("unknown field argv", guiTestPost(t, base+"/api/run", token, map[string]interface{}{"action": "pack", "argv": []string{"pack"}, "input_dir": dir, "to": []string{"x"}, "out": out}), http.StatusBadRequest, exitUsage)
	checkError("unknown field command", guiTestPost(t, base+"/api/run", token, map[string]interface{}{"action": "pack", "command": "calc.exe", "input_dir": dir, "to": []string{"x"}, "out": out}), http.StatusBadRequest, exitUsage)
	checkError("no token", guiTestPost(t, base+"/api/run", "", map[string]interface{}{"action": "pack"}), http.StatusUnauthorized, exitAuth)
	checkError("wrong token", guiTestPost(t, base+"/api/run", "nope", map[string]interface{}{"action": "pack"}), http.StatusForbidden, exitAuth)
	checkError("trailing JSON", guiTestPostRaw(t, base+"/api/run", token, "application/json", []byte(`{"action":"pack"} {"action":"extract"}`)), http.StatusBadRequest, exitUsage)
	checkError("wrong content type", guiTestPostRaw(t, base+"/api/run", token, "text/plain", []byte(`{"action":"pack"}`)), http.StatusUnsupportedMediaType, exitUsage)
	checkError("oversize body", guiTestPostRaw(t, base+"/api/run", token, "application/json", bytes.Repeat([]byte(" "), guiMaxRequestBytes+32)), http.StatusBadRequest, exitUsage)
	checkError("invalid profile", guiTestPost(t, base+"/api/run", token, map[string]interface{}{"action": "pack", "input_dir": dir, "to": []string{"x"}, "out": out, "profile": "ultra"}), http.StatusBadRequest, exitUsage)
	checkError("pack missing recipients", guiTestPost(t, base+"/api/run", token, map[string]interface{}{"action": "pack", "input_dir": dir, "to": []string{}, "out": out}), http.StatusBadRequest, exitUsage)
	checkError("pack bad extension", guiTestPost(t, base+"/api/run", token, map[string]interface{}{"action": "pack", "input_dir": dir, "to": []string{"x"}, "out": filepath.Join(dir, "x.zip")}), http.StatusBadRequest, exitUsage)
	checkError("pack newline in path", guiTestPost(t, base+"/api/run", token, map[string]interface{}{"action": "pack", "input_dir": dir + "\n", "to": []string{"x"}, "out": out}), http.StatusBadRequest, exitUsage)
	checkError("extract neither path", guiTestPost(t, base+"/api/run", token, map[string]interface{}{"action": "extract"}), http.StatusBadRequest, exitUsage)
	checkError("export both inputs", guiTestPost(t, base+"/api/run", token, map[string]interface{}{"action": "export_portable", "input_dir": dir, "input_ctar": dir, "to": []string{"x"}, "out_zip": filepath.Join(dir, "x.zip")}), http.StatusBadRequest, exitUsage)
	checkError("export neither input", guiTestPost(t, base+"/api/run", token, map[string]interface{}{"action": "export_portable", "to": []string{"x"}, "out_zip": filepath.Join(dir, "x.zip")}), http.StatusBadRequest, exitUsage)
	checkError("export ctar without passphrase", guiTestPost(t, base+"/api/run", token, map[string]interface{}{"action": "export_portable", "input_ctar": filepath.Join(dir, "a.ctar"), "to": []string{"x"}, "out_zip": filepath.Join(dir, "x.zip"), "vault": "v.avlt"}), http.StatusBadRequest, exitUsage)
	checkError("unlock without passphrase", guiTestPost(t, base+"/api/run", token, map[string]interface{}{"action": "unlock", "ctkey": "k.ctkey", "vault": "v.avlt"}), http.StatusBadRequest, exitUsage)

	// GUI never lets the CLI fall back to an invisible terminal prompt: using a
	// Vault requires passphrase_file, and the error names that rule.
	for _, payload := range []map[string]interface{}{
		{"action": "extract", "archive": "a.ctar", "out": "out-dir", "vault": "v.avlt"},
		{"action": "export_portable", "input_ctar": "a.ctar", "to": []string{"r.json"}, "out_zip": "out.zip", "vault": "v.avlt"},
		{"action": "unlock", "ctkey": "k.ctkey", "vault": "v.avlt"},
	} {
		r := guiTestPost(t, base+"/api/run", token, payload)
		res := checkError("passphrase required", r, http.StatusBadRequest, exitUsage)
		if res.ErrorKey != "passphrase.required" {
			t.Errorf("passphrase required error_key = %q, want passphrase.required", res.ErrorKey)
		}
	}
	recRes := checkError("recipients required", guiTestPost(t, base+"/api/run", token, map[string]interface{}{"action": "pack", "input_dir": dir, "to": []string{"  ", ""}, "out": out}), http.StatusBadRequest, exitUsage)
	if recRes.ErrorKey != "recipients.required" {
		t.Errorf("recipients error_key = %q", recRes.ErrorKey)
	}

	// A recipient path that looks like an option is passed as one --to=<value>
	// argument and treated as a (missing) file, never as help text or a flag.
	rOpt := guiTestPost(t, base+"/api/run", token, map[string]interface{}{"action": "pack", "input_dir": dir, "to": []string{"--help"}, "out": out})
	var optRes guiRunResult
	if err := json.Unmarshal(rOpt.body, &optRes); err != nil {
		t.Fatalf("option-looking recipient JSON: %v", err)
	}
	if rOpt.status != http.StatusOK || optRes.OK || optRes.Code != exitIO || strings.Contains(optRes.Message, "用法") || optRes.Key != "" {
		t.Errorf("option-looking recipient: want runtime IO failure (code 5), got status %d %+v", rOpt.status, optRes)
	}

	// ---- single-flight gate: a second heavy action is refused with busy=true.
	srv.opMu.Lock()
	busyPayload := map[string]interface{}{"action": "pack", "input_dir": dir, "to": []string{"x"}, "out": out, "profile": "fast"}
	r := guiTestPost(t, base+"/api/run", token, busyPayload)
	srv.opMu.Unlock()
	var busyRes guiRunResult
	if err := json.Unmarshal(r.body, &busyRes); err != nil {
		t.Fatalf("busy JSON: %v", err)
	}
	if r.status != http.StatusConflict || busyRes.OK || !busyRes.Busy || busyRes.Code != exitResource || busyRes.ErrorKey != "status.busy" {
		t.Errorf("busy gate response: status %d res %+v", r.status, busyRes)
	}
	if _, err := os.Stat(out); !os.IsNotExist(err) {
		t.Errorf("busy request must not execute the action (out exists: %v)", err)
	}
	guiTestNoSecret(t, "busy", r, token)
}

// ----------------------------------------------------------------- full API e2e

func TestGUIArchiveAndPortableEndToEnd(t *testing.T) {
	env := newTestEnv(t, t.TempDir(), testPassphrase)
	src := filepath.Join(env.dir, "source")
	makeSourceTree(t, src)
	srv, ts := startTestGUI(t, "zh")
	base, token := ts.URL, srv.token

	rule := regexp.MustCompile(`(^|[^0-9a-f])[0-9a-f]{64}([^0-9a-f]|$)`)
	ctar := filepath.Join(env.dir, "native.ctar")

	// ---- pack
	packBody := map[string]interface{}{"action": "pack", "input_dir": src, "to": []string{env.recipient}, "out": ctar, "profile": "fast"}
	r, res := guiTestRun(t, base, token, packBody)
	if r.status != http.StatusOK || !res.OK || res.Code != 0 || res.Action != "pack" || res.Out != ctar {
		t.Fatalf("pack failed: status %d res %+v body %s", r.status, res, r.body)
	}
	if _, err := os.Stat(ctar); err != nil {
		t.Fatalf("pack did not create archive: %v", err)
	}
	guiTestNoSecret(t, "pack", r, token)

	// No overwrite: the same action again is a policy failure (exit 6) and the
	// archive is unchanged.
	before, _ := os.ReadFile(ctar)
	r, res = guiTestRun(t, base, token, packBody)
	if res.OK || res.Code != exitPolicy || r.status != http.StatusOK || res.Message == "" {
		t.Fatalf("second pack: want ok=false code=6, got status %d %+v", r.status, res)
	}
	after, _ := os.ReadFile(ctar)
	if !bytes.Equal(before, after) {
		t.Fatalf("existing archive was modified by a refused pack")
	}
	guiTestNoSecret(t, "pack-existing", r, token)

	// JSON error preserves the original exit code and never reveals a key.
	r, res = guiTestRun(t, base, token, map[string]interface{}{"action": "pack", "input_dir": src, "to": []string{env.recipient}, "out": ctar, "profile": "nonsense"})
	if r.status != http.StatusBadRequest || res.OK || res.Code != exitUsage {
		t.Fatalf("bad profile: want HTTP 400 / code 2, got status %d %+v", r.status, res)
	}

	// ---- extract native .ctar through the shared extract entry
	out1 := filepath.Join(env.dir, "extract-one")
	r, res = guiTestRun(t, base, token, map[string]interface{}{
		"action": "extract", "archive": ctar, "out": out1,
		"vault": env.vault, "passphrase_file": env.passFile,
	})
	if r.status != http.StatusOK || !res.OK || res.Code != 0 || res.Out != out1 {
		t.Fatalf("native extract failed: status %d res %+v body %s", r.status, res, r.body)
	}
	requireSameTree(t, src, out1)
	guiTestNoSecret(t, "extract", r, token)

	// Existing output directory is refused with exit 6, content intact.
	r, res = guiTestRun(t, base, token, map[string]interface{}{
		"action": "extract", "archive": ctar, "out": out1,
		"vault": env.vault, "passphrase_file": env.passFile,
	})
	if res.OK || res.Code != exitPolicy {
		t.Fatalf("extract into existing folder: want ok=false code=6, got %+v", res)
	}

	// Wrong Vault passphrase is authentication failure (exit 3); no partial out.
	wrongPass := filepath.Join(env.dir, "wrong-pass-gui.txt")
	if err := os.WriteFile(wrongPass, []byte("definitely not the right passphrase\n"), 0600); err != nil {
		t.Fatal(err)
	}
	wrongOut := filepath.Join(env.dir, "extract-wrong-pass")
	r, res = guiTestRun(t, base, token, map[string]interface{}{
		"action": "extract", "archive": ctar, "out": wrongOut,
		"vault": env.vault, "passphrase_file": wrongPass,
	})
	if res.OK || res.Code != exitAuth || r.status != http.StatusOK {
		t.Fatalf("extract wrong passphrase: want ok=false code=3, got status %d %+v", r.status, res)
	}
	if _, err := os.Stat(wrongOut); !os.IsNotExist(err) {
		t.Fatalf("failed extract must not create the output folder (stat err=%v)", err)
	}
	guiTestNoSecret(t, "extract-wrong-pass", r, token)
	requireNoStaging(t, env.dir)

	// ---- export portable from a directory
	zip1 := filepath.Join(env.dir, "bridge.portable.zip")
	key1 := zip1[:len(zip1)-len(".zip")] + ".ctkey"
	r, res = guiTestRun(t, base, token, map[string]interface{}{
		"action": "export_portable", "input_dir": src, "to": []string{env.recipient}, "out_zip": zip1,
	})
	if r.status != http.StatusOK || !res.OK || res.Code != 0 || res.Out != zip1 || res.Ctkey != key1 {
		t.Fatalf("export_portable dir failed: status %d res %+v body %s", r.status, res, r.body)
	}
	for _, p := range []string{zip1, key1} {
		if fi, err := os.Stat(p); err != nil || fi.Size() == 0 {
			t.Fatalf("export output %s missing or empty: %v", p, err)
		}
	}
	guiTestNoSecret(t, "export-dir", r, token)

	// ---- unlock: verify-only must never return a key
	unlockVerify := map[string]interface{}{
		"action": "unlock", "ctkey": key1, "portable": zip1,
		"vault": env.vault, "passphrase_file": env.passFile,
	}
	r, res = guiTestRun(t, base, token, unlockVerify)
	if r.status != http.StatusOK || !res.OK || res.Code != 0 || res.Revealed || res.Key != "" {
		t.Fatalf("unlock verify failed or leaked: status %d res %+v body %s", r.status, res, r.body)
	}
	if !strings.Contains(res.Output, "CTK1 OK") {
		t.Errorf("verify output missing CTK1 OK summary: %q", res.Output)
	}
	verifyMap := guiTestJSONMap(t, r)
	if _, has := verifyMap["key"]; has {
		t.Fatalf("verify-only JSON must not contain a key field: %s", r.body)
	}
	guiTestNoSecret(t, "unlock-verify", r, token)
	verifyHex := rule.FindAllString(string(r.body), -1)
	if len(verifyHex) != 0 {
		t.Fatalf("verify-only response contains 64-hex material: %v", verifyHex)
	}

	// ---- unlock: explicit reveal=true returns exactly the 64-hex key
	unlockReveal := map[string]interface{}{
		"action": "unlock", "ctkey": key1, "portable": zip1,
		"vault": env.vault, "passphrase_file": env.passFile, "reveal": true,
	}
	r, res = guiTestRun(t, base, token, unlockReveal)
	if r.status != http.StatusOK || !res.OK || res.Code != 0 || !res.Revealed || !guiKeyPattern.MatchString(res.Key) {
		t.Fatalf("unlock reveal failed: status %d res %+v body %s", r.status, res, r.body)
	}
	bridgeKey := res.Key
	if bridgeKey == strings.Repeat("0", 64) {
		t.Fatalf("revealed key is all zero")
	}
	if strings.Contains(res.Output, bridgeKey) {
		t.Fatalf("reveal output must be withheld from the output field; only key carries it")
	}
	if strings.Count(string(r.body), bridgeKey) != 1 {
		t.Fatalf("revealed key should appear exactly once in the JSON response")
	}
	// Earlier/verify/error responses must not contain the now-known key.
	guiTestNoSecret(t, "unlock-verify-after-reveal", guiTestPost(t, base+"/api/run", token, unlockVerify), token, bridgeKey)

	// Reveal again yields the same key; omitting reveal on the same payload
	// yields no key.
	_, res2 := guiTestRun(t, base, token, unlockReveal)
	if !res2.OK || res2.Key != bridgeKey {
		t.Fatalf("second reveal returned a different key or failed: %+v", res2)
	}
	if r := guiTestPost(t, base+"/api/run", token, map[string]interface{}{
		"action": "unlock", "ctkey": key1, "portable": zip1,
		"vault": env.vault, "passphrase_file": env.passFile,
	}); strings.Contains(string(r.body), bridgeKey) {
		t.Fatalf("default (non-reveal) unlock leaked the Bridge Key")
	}

	// Wrong Vault passphrase on unlock is exit 3 and never includes the key.
	r, res = guiTestRun(t, base, token, map[string]interface{}{
		"action": "unlock", "ctkey": key1, "portable": zip1,
		"vault": env.vault, "passphrase_file": wrongPass, "reveal": true,
	})
	if res.OK || res.Code != exitAuth || res.Key != "" || res.Revealed {
		t.Fatalf("unlock wrong passphrase: want ok=false code=3 without key, got %+v", res)
	}
	guiTestNoSecret(t, "unlock-wrong-pass", r, token, bridgeKey)

	// ---- export portable from a native .ctar (Vault path) + verify-only
	zip2 := filepath.Join(env.dir, "from-ctar.portable.zip")
	key2 := zip2[:len(zip2)-len(".zip")] + ".ctkey"
	r, res = guiTestRun(t, base, token, map[string]interface{}{
		"action": "export_portable", "input_ctar": ctar, "to": []string{env.recipient}, "out_zip": zip2,
		"vault": env.vault, "passphrase_file": env.passFile,
	})
	if r.status != http.StatusOK || !res.OK || res.Code != 0 || res.Out != zip2 || res.Ctkey != key2 {
		t.Fatalf("export_portable from .ctar failed: status %d res %+v body %s", r.status, res, r.body)
	}
	guiTestNoSecret(t, "export-ctar", r, token, bridgeKey)
	_, res = guiTestRun(t, base, token, map[string]interface{}{
		"action": "unlock", "ctkey": key2, "vault": env.vault, "passphrase_file": env.passFile,
	})
	if !res.OK || res.Revealed || res.Key != "" || !strings.Contains(res.Output, "CTK1 OK") {
		t.Fatalf("unlock verify for .ctar export: %+v", res)
	}
	_, res = guiTestRun(t, base, token, map[string]interface{}{
		"action": "unlock", "ctkey": key2, "vault": env.vault, "passphrase_file": env.passFile, "reveal": true,
	})
	if !res.OK || !res.Revealed || !guiKeyPattern.MatchString(res.Key) || res.Key == bridgeKey {
		t.Fatalf("second export should use a fresh Bridge Key: %+v", res)
	}
	bridgeKey2 := res.Key

	// ---- secrets must not reach the in-memory net/http log sink or leftovers
	if logText := srv.logSink.String(); strings.Contains(logText, token) || strings.Contains(logText, bridgeKey) || strings.Contains(logText, bridgeKey2) {
		t.Fatalf("token or Bridge Key leaked into the server log sink")
	}
	requireNoStaging(t, env.dir)
}

// ----------------------------------------------------------------- language assets / static hygiene

func TestGUILanguageResourcesAndStaticHygiene(t *testing.T) {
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
	if _, err := guiAssets.ReadFile("gui_assets/favicon.svg"); err != nil {
		t.Fatal(err)
	}
	jsText := string(js)
	indexText := string(index)
	cssText := string(css)

	// Every data-i18n / placeholder / aria-label key in the HTML must exist in
	// BOTH language dictionaries (each quoted key appears twice in app.js).
	attrRe := regexp.MustCompile(`data-i18n(?:-placeholder|-aria-label)?="([^"]+)"`)
	keys := map[string]int{}
	for _, m := range attrRe.FindAllStringSubmatch(indexText, -1) {
		keys[m[1]]++
	}
	if len(keys) < 100 {
		t.Fatalf("only %d i18n keys discovered in index.html; regex/HTML likely broken", len(keys))
	}
	for key := range keys {
		if n := strings.Count(jsText, "'"+key+"':"); n < 2 {
			t.Errorf("i18n key %q appears %d time(s) as a dictionary entry, want >=2 (zh+en)", key, n)
		}
	}
	// Keys used only from JS also need both languages.
	for _, key := range []string{
		"browse.title.file", "browse.title.dir", "browse.title.save", "browse.title.any",
		"browse.rootsLabel", "browse.dirTag", "browse.fileTag", "browse.loading", "browse.error",
		"status.working", "status.success", "status.failed", "status.exitCode", "status.busy",
		"status.unauthorized", "status.badResponse", "status.badRequest", "status.required",
		"status.disconnected", "recipients.required", "passphrase.required",
		"result.pack", "result.extract", "result.export", "result.exportKey", "result.verify",
		"result.reveal", "result.keyCleared", "result.details",
		"exit.0", "exit.2", "exit.3", "exit.4", "exit.5", "exit.6", "exit.7", "exit.8", "exit.unknown",
		"copy.done", "copy.failed", "confirm.reveal",
		"bridge.input.dir.label", "bridge.input.ctar.label", "bridge.input.placeholder.dir", "bridge.input.placeholder.ctar",
	} {
		if n := strings.Count(jsText, "'"+key+"':"); n < 2 {
			t.Errorf("JS i18n key %q appears %d time(s) as dictionary entry, want 2", key, n)
		}
	}
	// Required bilingual content: core labels, safety warnings, status prefixes.
	for _, want := range []string{
		"'create.heading': '创建安全归档'", "'action.create': '创建 .ctar'",
		"'extract.heading': '打开并解压归档'", "'action.verify': '仅验证'", "'action.reveal': '显示 Bridge Key…'",
		"'status.exitCode': '退出码'", "'status.working': '处理中…'",
		"'bridge.warn.title': '这是独立的降级副本，不是与 .ctar 同等安全的存档。'",
		"'footer.proto': '实验原型：未经外部安全审计，未在 UOS 真机上完成测试。界面仅通过本机回环地址提供服务，关闭服务请在此终端按 Ctrl+C。'",
	} {
		if !strings.Contains(jsText, want) {
			t.Errorf("app.js missing zh string %q", want)
		}
	}
	for _, want := range []string{
		"'create.heading': 'Create a secure archive'", "'action.create': 'Create .ctar'",
		"'extract.heading': 'Open and extract an archive'", "'action.verify': 'Verify only'", "'action.reveal': 'Reveal key…'",
		"'status.exitCode': 'Exit code'", "'status.working': 'Working…'",
		"'bridge.warn.title': 'This is a separate downgraded copy, not an archive with the same protection as .ctar.'",
		"'bridge.warn.body': 'The portable ZIP uses WinZip AES-256 AE-2: 80-bit authentication tags per file and PBKDF2-HMAC-SHA1 with 1000 rounds.",
		"'footer.proto': 'Experimental prototype: not externally security-audited and not tested on real UOS hardware. The UI is served on the loopback interface only; press Ctrl+C in the terminal to stop it.'",
	} {
		if !strings.Contains(jsText, want) {
			t.Errorf("app.js missing en string %q", want)
		}
	}

	// No inline script/style or event-handler attributes in the HTML (CSP would
	// block them anyway; keeping them out makes the policy real, not decorative).
	if strings.Contains(indexText, "<style") || regexp.MustCompile(`\sstyle\s*=`).MatchString(indexText) {
		t.Errorf("index.html contains inline style")
	}
	if regexp.MustCompile(`(?i)\son[a-z]+\s*=`).MatchString(indexText) {
		t.Errorf("index.html contains an inline event-handler attribute")
	}
	scripts := regexp.MustCompile(`(?i)<script\b[^>]*>`).FindAllString(indexText, -1)
	if len(scripts) != 1 || !strings.Contains(scripts[0], `src="/app.js"`) {
		t.Errorf("index.html should reference exactly one local script; got %v", scripts)
	}
	links := regexp.MustCompile(`(?i)<link\b[^>]*>`).FindAllString(indexText, -1)
	for _, l := range links {
		if !strings.Contains(l, `href="/`) {
			t.Errorf("non-local <link> found: %s", l)
		}
	}
	// No external resources or CDN references in any asset (the SVG namespace
	// is an XML identifier, not a fetched resource).
	for name, body := range map[string]string{"index.html": indexText, "app.js": jsText, "app.css": cssText} {
		for _, needle := range []string{"http://", "https://", "//cdn", "@import", "fonts.googleapis", "unpkg", "jsdelivr"} {
			if strings.Contains(body, needle) {
				t.Errorf("%s references external-looking content %q", name, needle)
			}
		}
	}
	if strings.Contains(cssText, "url(") {
		t.Errorf("app.css contains url() (unexpected external/embedded asset)")
	}
	// The script must avoid HTML sinks/logging and keep secrets out of storage/URLs.
	for _, forbidden := range []string{"innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "console.", "eval(", "new Function("} {
		if strings.Contains(jsText, forbidden) {
			t.Errorf("app.js contains forbidden pattern %q", forbidden)
		}
	}
	for _, required := range []string{
		"'X-CTZIP-Token'", "history.replaceState", "window.confirm", "clearKey(", "beforeunload",
		"navigator.clipboard", "'ctzip.lang'", "/api/state", "/api/browse", "/api/run",
		"'data-i18n'", "document.documentElement.lang",
	} {
		if !strings.Contains(jsText, required) {
			t.Errorf("app.js missing expected mechanism %q", required)
		}
	}
	// Token must never be placed in a URL/query or persistent client storage.
	for _, forbidden := range []string{"sessionStorage", "document.cookie", "'token='", "\"token=\""} {
		if strings.Contains(jsText, forbidden) {
			t.Errorf("app.js contains secret-handling anti-pattern %q", forbidden)
		}
	}
	// The only localStorage use is the non-secret language preference.
	if strings.Count(jsText, "localStorage.") != 2 {
		t.Errorf("expected exactly two localStorage uses (load/save language), found %d", strings.Count(jsText, "localStorage."))
	}
	if !strings.Contains(jsText, "localStorage.setItem('ctzip.lang', lang)") || !strings.Contains(jsText, "localStorage.getItem('ctzip.lang')") {
		t.Errorf("localStorage use is not limited to the language preference")
	}
	// The static page is Chinese by default and pulls in only local assets.
	if !strings.Contains(indexText, `lang="zh-CN"`) || !strings.Contains(indexText, `href="/app.css"`) || !strings.Contains(indexText, `href="/favicon.svg"`) {
		t.Errorf("index.html is missing Chinese default or local asset links")
	}
	// CSP value is exactly the requested policy.
	wantCSP := "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
	if guiCSP != wantCSP {
		t.Errorf("guiCSP = %q, want %q", guiCSP, wantCSP)
	}
}
