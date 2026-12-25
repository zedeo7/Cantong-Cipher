package main

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
)

func TestParseDesktopArgs(t *testing.T) {
	opts, err := parseDesktopArgs(nil)
	if err != nil {
		t.Fatal(err)
	}
	if opts.listen != "127.0.0.1:0" || opts.lang != "zh" || opts.help || opts.version {
		t.Fatalf("unexpected defaults: %+v", opts)
	}
	opts, err = parseDesktopArgs([]string{"--lang=en", "--listen", "127.0.0.1:8080"})
	if err != nil {
		t.Fatal(err)
	}
	if opts.lang != "en" || opts.listen != "127.0.0.1:8080" {
		t.Fatalf("unexpected parsed options: %+v", opts)
	}
	if opts, err = parseDesktopArgs([]string{"--help"}); err != nil || !opts.help {
		t.Fatalf("--help: opts=%+v err=%v", opts, err)
	}
	if opts, err = parseDesktopArgs([]string{"--version"}); err != nil || !opts.version {
		t.Fatalf("--version: opts=%+v err=%v", opts, err)
	}
	for _, bad := range [][]string{
		{"--lang", "fr"},
		{"--no-open"},
		{"pack"},
		{"--listen"},
	} {
		if _, err := parseDesktopArgs(bad); err == nil {
			t.Errorf("parseDesktopArgs(%q) unexpectedly succeeded", bad)
		}
	}
}

func TestDesktopListenRejectsNonLoopback(t *testing.T) {
	for _, addr := range []string{"0.0.0.0:0", "192.168.1.10:8080", "[::]:0", "example.com:8080", "127.0.0.1:70000"} {
		if _, err := normalizeGUIListen(addr); err == nil {
			t.Errorf("normalizeGUIListen(%q) unexpectedly succeeded", addr)
		}
	}
	opts, err := parseDesktopArgs([]string{"--listen", "0.0.0.0:8081"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := normalizeGUIListen(opts.listen); err == nil {
		t.Fatal("non-loopback desktop --listen must be rejected")
	}
}

func TestDesktopSessionURLAndStaticQuery(t *testing.T) {
	srv, err := newGUIServer("en")
	if err != nil {
		t.Fatal(err)
	}
	srv.port = "43210"
	raw := desktopSessionURL(srv, "127.0.0.1")
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	if u.Scheme != "http" || u.Host != "127.0.0.1:43210" || u.Path != "/" || u.Query().Get("desktop") != "1" {
		t.Fatalf("unexpected desktop URL %q", raw)
	}
	if u.Fragment != "token="+srv.token || !regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`).MatchString(srv.token) {
		t.Fatalf("desktop URL did not preserve the fragment token")
	}
	if strings.Contains(srv.sessionURL("127.0.0.1"), "desktop=") {
		t.Fatal("CLI sessionURL changed")
	}
	raw6 := desktopSessionURL(srv, "::1")
	if !strings.HasPrefix(raw6, "http://[::1]:43210/?desktop=1#token=") {
		t.Fatalf("unexpected IPv6 desktop URL %q", raw6)
	}

	for _, target := range []string{
		"http://127.0.0.1:43210/?desktop=1",
		"http://127.0.0.1:43210/?desktop=1&x=y",
	} {
		req := httptest.NewRequest(http.MethodGet, target, nil)
		rec := httptest.NewRecorder()
		srv.handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s = %d, want 200", target, rec.Code)
		}
		if rec.Header().Get("Content-Security-Policy") != guiCSP {
			t.Fatal("CSP changed for desktop query")
		}
		if !strings.Contains(rec.Body.String(), `src="/app.js"`) {
			t.Fatal("desktop query did not return the embedded index")
		}
	}
	// The token is never needed to load the static page and the query alone
	// must not authorize an API call.
	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:43210/api/state?desktop=1&token="+srv.token, nil)
	rec := httptest.NewRecorder()
	srv.handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("/api/state with token only in query = %d, want 401", rec.Code)
	}
}

func TestDesktopBrowserAppArgs(t *testing.T) {
	raw := "http://127.0.0.1:43210/?desktop=1#token=abc"
	profile := `C:\Temp\ctzip-desktop-123`
	args := desktopBrowserAppArgs(raw, profile)
	joined := strings.Join(args, "\n")
	for _, want := range []string{
		"--app=" + raw,
		"--user-data-dir=" + profile,
		"--window-size=1320,960",
		"--no-first-run",
		"--no-default-browser-check",
		"--disable-background-mode",
		"--disable-background-networking",
		"--disable-component-update",
		"--disable-sync",
		"--disable-default-apps",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("browser args missing %q: %q", want, args)
		}
	}
	for _, forbidden := range []string{"disable-features=...", "disable-web-security", "disable-site-isolation", "disable-extensions"} {
		if strings.Contains(joined, forbidden) {
			t.Errorf("browser args unexpectedly contain %q", forbidden)
		}
	}
}

func TestDesktopModeCopyIsLocalizedAndCLIKeepsCtrlC(t *testing.T) {
	index, err := guiAssets.ReadFile("gui_assets/index.html")
	if err != nil {
		t.Fatal(err)
	}
	js, err := guiAssets.ReadFile("gui_assets/app.js")
	if err != nil {
		t.Fatal(err)
	}
	jsText, indexText := string(js), string(index)
	if strings.Count(jsText, "'footer.protoDesktop':") != 2 {
		t.Fatal("desktop footer key must exist in both language dictionaries")
	}
	if !strings.Contains(jsText, "关闭窗口即退出。") || !strings.Contains(jsText, "close this window to exit.") {
		t.Fatal("desktop footer copy is missing a localized exit instruction")
	}
	if !strings.Contains(jsText, "关闭服务请在此终端按 Ctrl+C。") {
		t.Fatal("CLI/browser-mode Ctrl+C footer copy was removed")
	}
	if !strings.Contains(jsText, "get('desktop')") || !strings.Contains(jsText, "footer.protoDesktop") {
		t.Fatal("frontend does not detect ?desktop=1 and select the desktop footer")
	}
	if !strings.Contains(indexText, `data-i18n="footer.proto"`) {
		t.Fatal("footer no longer carries the marker overwritten in desktop mode")
	}
}

func TestDesktopVersionAndUsage(t *testing.T) {
	if ctzipVersion != "0.3.0-desktop" {
		t.Fatalf("unexpected version %q", ctzipVersion)
	}
	if !strings.Contains(desktopUsageText, "CTZIP.exe") || !strings.Contains(desktopUsageText, "--lang zh|en") {
		t.Fatal("desktop usage text is incomplete")
	}
}
