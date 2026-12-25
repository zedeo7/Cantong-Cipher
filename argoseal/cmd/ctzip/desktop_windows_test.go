//go:build windows && ctzip_desktop

package main

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

type fakeDesktopProcess struct {
	done    chan struct{}
	waitErr error
	once    sync.Once
	killed  atomic.Bool
}

func newFakeDesktopProcess(waitErr error) *fakeDesktopProcess {
	return &fakeDesktopProcess{done: make(chan struct{}), waitErr: waitErr}
}

func (p *fakeDesktopProcess) finish() { p.once.Do(func() { close(p.done) }) }

func (p *fakeDesktopProcess) Wait() error {
	<-p.done
	return p.waitErr
}

func (p *fakeDesktopProcess) Kill() error {
	p.killed.Store(true)
	p.finish()
	return nil
}

type desktopEventLog struct {
	mu     sync.Mutex
	events []string
}

func (l *desktopEventLog) add(event string) {
	l.mu.Lock()
	l.events = append(l.events, event)
	l.mu.Unlock()
}

func (l *desktopEventLog) joined() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return strings.Join(l.events, ",")
}

func TestDesktopUIRunsAppWindowAndExitsWithBrowser(t *testing.T) {
	events := &desktopEventLog{}
	profile := filepath.Join(t.TempDir(), "ctzip-desktop-fake")
	proc := newFakeDesktopProcess(nil)
	started := make(chan []string, 1)
	var shutdownCount atomic.Int32
	rt := desktopRuntime{
		findBrowser: func() (string, error) { return `C:\Fake\msedge.exe`, nil },
		startApp: func(exe string, args []string) (desktopAppProcess, error) {
			events.add("start:" + exe)
			started <- append([]string(nil), args...)
			return proc, nil
		},
		openDefault:        func(string) error { events.add("open-default"); return nil },
		showFallbackNotice: func() { events.add("notice") },
		makeProfile: func() (string, error) {
			if err := os.MkdirAll(profile, 0700); err != nil {
				return "", err
			}
			return profile, nil
		},
		removeProfile: func(dir string) error { events.add("remove"); return os.RemoveAll(dir) },
		shutdown: func() {
			events.add("shutdown")
			shutdownCount.Add(1)
		},
	}
	result := make(chan struct {
		stopped bool
		err     error
	}, 1)
	serveDone := make(chan error)
	go func() {
		stopped, err := runDesktopUI("http://127.0.0.1:43210/?desktop=1#token=abc", serveDone, rt)
		result <- struct {
			stopped bool
			err     error
		}{stopped, err}
	}()
	var args []string
	select {
	case args = <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("fake browser did not start")
	}
	joined := strings.Join(args, "\n")
	if !strings.Contains(joined, "--app=http://127.0.0.1:43210/?desktop=1#token=abc") ||
		!strings.Contains(joined, "--user-data-dir="+profile) {
		t.Fatalf("unexpected app args: %q", args)
	}
	select {
	case got := <-result:
		t.Fatalf("runDesktopUI returned before the browser window closed: %+v", got)
	case <-time.After(30 * time.Millisecond):
	}
	if shutdownCount.Load() != 0 {
		t.Fatal("server was shut down while the browser window was still open")
	}
	proc.finish()
	var got struct {
		stopped bool
		err     error
	}
	select {
	case got = <-result:
	case <-time.After(3 * time.Second):
		t.Fatal("runDesktopUI did not return after the browser exited")
	}
	if got.stopped || got.err != nil {
		t.Fatalf("runDesktopUI = stopped:%v err:%v", got.stopped, got.err)
	}
	if shutdownCount.Load() != 1 {
		t.Fatalf("shutdown count = %d, want 1", shutdownCount.Load())
	}
	if _, err := os.Stat(profile); !os.IsNotExist(err) {
		t.Fatalf("temporary profile still exists: %v", err)
	}
	if got := events.joined(); !strings.Contains(got, "shutdown,remove") {
		t.Fatalf("expected shutdown before profile cleanup, events=%q", got)
	}
	if strings.Contains(events.joined(), "open-default") || strings.Contains(events.joined(), "notice") {
		t.Fatalf("fallback unexpectedly used, events=%q", events.joined())
	}
}

func TestDesktopUIFallsBackToDefaultBrowser(t *testing.T) {
	for _, findErr := range []bool{true, false} {
		name := "not-found"
		if !findErr {
			name = "app-start-failed"
		}
		t.Run(name, func(t *testing.T) {
			events := &desktopEventLog{}
			profile := filepath.Join(t.TempDir(), "profile")
			rt := desktopRuntime{
				findBrowser: func() (string, error) {
					if findErr {
						return "", errors.New("no browser")
					}
					return `C:\Fake\chrome.exe`, nil
				},
				startApp: func(string, []string) (desktopAppProcess, error) {
					events.add("start")
					return nil, errors.New("start failed")
				},
				openDefault: func(raw string) error {
					if raw != "http://127.0.0.1:43210/?desktop=1#token=abc" {
						t.Errorf("fallback URL = %q", raw)
					}
					events.add("open-default")
					return nil
				},
				showFallbackNotice: func() { events.add("notice") },
				makeProfile: func() (string, error) {
					if err := os.MkdirAll(profile, 0700); err != nil {
						return "", err
					}
					return profile, nil
				},
				removeProfile: func(dir string) error { events.add("remove"); return os.RemoveAll(dir) },
				shutdown:      func() { events.add("shutdown") },
			}
			stopped, err := runDesktopUI("http://127.0.0.1:43210/?desktop=1#token=abc", make(chan error), rt)
			if err != nil || stopped {
				t.Fatalf("runDesktopUI = stopped:%v err:%v", stopped, err)
			}
			want := "open-default,notice,shutdown,remove"
			if !findErr {
				want = "start," + want
			}
			if got := events.joined(); got != want {
				t.Fatalf("fallback order = %q, want %q", got, want)
			}
			if _, err := os.Stat(profile); !os.IsNotExist(err) {
				t.Fatalf("temporary profile still exists: %v", err)
			}
		})
	}
}

func TestDesktopUIHandlesServerFailureByKillingBrowser(t *testing.T) {
	events := &desktopEventLog{}
	profile := filepath.Join(t.TempDir(), "profile")
	proc := newFakeDesktopProcess(nil)
	started := make(chan struct{}, 1)
	rt := desktopRuntime{
		findBrowser: func() (string, error) { return `C:\Fake\msedge.exe`, nil },
		startApp: func(string, []string) (desktopAppProcess, error) {
			started <- struct{}{}
			return proc, nil
		},
		openDefault:        func(string) error { events.add("open-default"); return nil },
		showFallbackNotice: func() { events.add("notice") },
		makeProfile: func() (string, error) {
			if err := os.MkdirAll(profile, 0700); err != nil {
				return "", err
			}
			return profile, nil
		},
		removeProfile: func(dir string) error { events.add("remove"); return os.RemoveAll(dir) },
		shutdown:      func() { events.add("shutdown") },
	}
	serveDone := make(chan error, 1)
	type result struct {
		stopped bool
		err     error
	}
	resultCh := make(chan result, 1)
	go func() {
		stopped, err := runDesktopUI("http://127.0.0.1:43210/?desktop=1#token=abc", serveDone, rt)
		resultCh <- result{stopped, err}
	}()
	<-started
	serveDone <- errors.New("listener failed")
	select {
	case got := <-resultCh:
		if !got.stopped || got.err == nil || !strings.Contains(got.err.Error(), "listener failed") {
			t.Fatalf("unexpected server-failure result: %+v", got)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("server failure did not end runDesktopUI")
	}
	if !proc.killed.Load() {
		t.Fatal("browser process was not killed after the server failed")
	}
	if got := events.joined(); !strings.Contains(got, "shutdown") || !strings.Contains(got, "remove") {
		t.Fatalf("cleanup missing after server failure: %q", got)
	}
	if _, err := os.Stat(profile); !os.IsNotExist(err) {
		t.Fatalf("temporary profile still exists: %v", err)
	}
}

func TestDesktopUIErrorsCleanUpWithoutOrphaning(t *testing.T) {
	t.Run("profile creation", func(t *testing.T) {
		var shutdown atomic.Int32
		rt := desktopRuntime{
			findBrowser: func() (string, error) { t.Fatal("browser lookup must not run"); return "", nil },
			makeProfile: func() (string, error) { return "", errors.New("no temp dir") },
			shutdown:    func() { shutdown.Add(1) },
		}
		if _, err := runDesktopUI("http://127.0.0.1:1/", make(chan error), rt); err == nil {
			t.Fatal("profile creation failure was not reported")
		}
		if shutdown.Load() != 1 {
			t.Fatalf("shutdown count = %d, want 1", shutdown.Load())
		}
	})
	t.Run("default browser failure", func(t *testing.T) {
		var shutdown, removed atomic.Int32
		rt := desktopRuntime{
			findBrowser:        func() (string, error) { return "", errors.New("not found") },
			openDefault:        func(string) error { return errors.New("open failed") },
			showFallbackNotice: func() { t.Fatal("notice must not be shown when fallback fails") },
			makeProfile:        func() (string, error) { return "fake-profile", nil },
			removeProfile:      func(string) error { removed.Add(1); return nil },
			shutdown:           func() { shutdown.Add(1) },
		}
		if _, err := runDesktopUI("http://127.0.0.1:1/", make(chan error), rt); err == nil {
			t.Fatal("fallback failure was not reported")
		}
		if shutdown.Load() != 1 || removed.Load() != 1 {
			t.Fatalf("shutdown=%d removed=%d, want 1/1", shutdown.Load(), removed.Load())
		}
	})
	t.Run("browser exits immediately with error falls back", func(t *testing.T) {
		events := &desktopEventLog{}
		var shutdown, removed atomic.Int32
		proc := newFakeDesktopProcess(errors.New("exit status 1"))
		proc.finish()
		rt := desktopRuntime{
			findBrowser:        func() (string, error) { return `C:\Fake\msedge.exe`, nil },
			startApp:           func(string, []string) (desktopAppProcess, error) { return proc, nil },
			openDefault:        func(string) error { events.add("open-default"); return nil },
			showFallbackNotice: func() { events.add("notice") },
			makeProfile:        func() (string, error) { return "fake-profile", nil },
			removeProfile:      func(string) error { events.add("remove"); removed.Add(1); return nil },
			shutdown:           func() { events.add("shutdown"); shutdown.Add(1) },
		}
		stopped, err := runDesktopUI("http://127.0.0.1:1/", make(chan error), rt)
		if err != nil || stopped {
			t.Fatalf("runDesktopUI = stopped:%v err:%v", stopped, err)
		}
		if shutdown.Load() != 1 || removed.Load() != 1 {
			t.Fatalf("shutdown=%d removed=%d, want 1/1", shutdown.Load(), removed.Load())
		}
		if got := events.joined(); got != "open-default,notice,shutdown,remove" {
			t.Fatalf("early-exit fallback order = %q", got)
		}
	})
}

// TestDesktopRealServerLifecycleWithFakeBrowser connects the launcher core to
// a real loopback http.Server and real embedded UI, but uses a fake browser
// process so tests never open a desktop window. It proves the session URL
// serves the desktop page and API, then stops serving when the fake app exits.
func TestDesktopRealServerLifecycleWithFakeBrowser(t *testing.T) {
	srv, err := newGUIServer("en")
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	host, port, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		_ = ln.Close()
		t.Fatal(err)
	}
	srv.port = port
	rawURL := desktopSessionURL(srv, host)
	httpSrv := &http.Server{Handler: srv.handler(), ReadHeaderTimeout: 3 * time.Second}
	serveDone := make(chan error, 1)
	go func() {
		err := httpSrv.Serve(ln)
		if errors.Is(err, http.ErrServerClosed) {
			err = nil
		}
		serveDone <- err
	}()
	defer func() {
		_ = httpSrv.Close()
		_ = ln.Close()
	}()

	proc := newFakeDesktopProcess(nil)
	defer proc.finish()
	started := make(chan []string, 1)
	profile, err := os.MkdirTemp(t.TempDir(), "ctzip-profile-")
	if err != nil {
		t.Fatal(err)
	}
	var shutdownOnce sync.Once
	shutdown := func() {
		shutdownOnce.Do(func() {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			_ = httpSrv.Shutdown(ctx)
		})
	}
	rt := desktopRuntime{
		findBrowser: func() (string, error) { return `C:\Fake\msedge.exe`, nil },
		startApp: func(string, []string) (desktopAppProcess, error) {
			started <- desktopBrowserAppArgs(rawURL, profile)
			return proc, nil
		},
		openDefault:        func(string) error { t.Error("unexpected default-browser fallback"); return nil },
		showFallbackNotice: func() { t.Error("unexpected fallback notice") },
		makeProfile:        func() (string, error) { return profile, nil },
		removeProfile:      os.RemoveAll,
		shutdown:           shutdown,
	}
	type result struct {
		stopped bool
		err     error
	}
	resultCh := make(chan result, 1)
	go func() {
		stopped, err := runDesktopUI(rawURL, serveDone, rt)
		resultCh <- result{stopped, err}
	}()
	select {
	case args := <-started:
		if len(args) == 0 || args[0] != "--app="+rawURL {
			t.Fatalf("--app URL mismatch: %q", args)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("fake browser did not start")
	}

	pageURL, err := url.Parse(rawURL)
	if err != nil {
		t.Fatal(err)
	}
	pageURL.Fragment = ""
	client := &http.Client{Timeout: 3 * time.Second}
	res, err := client.Get(pageURL.String())
	if err != nil {
		t.Fatalf("GET desktop page: %v", err)
	}
	body, _ := io.ReadAll(res.Body)
	_ = res.Body.Close()
	if res.StatusCode != 200 || !strings.Contains(string(body), `src="/app.js"`) {
		t.Fatalf("desktop page status=%d body missing app.js", res.StatusCode)
	}
	req, _ := http.NewRequest(http.MethodGet, "http://"+res.Request.URL.Host+"/api/state", nil)
	req.Header.Set("X-CTZIP-Token", srv.token)
	res, err = client.Do(req)
	if err != nil {
		t.Fatalf("GET /api/state: %v", err)
	}
	body, _ = io.ReadAll(res.Body)
	_ = res.Body.Close()
	if res.StatusCode != 200 || !strings.Contains(string(body), `"version":"0.3.0-desktop"`) || !strings.Contains(string(body), `"lang":"en"`) {
		t.Fatalf("unexpected /api/state status=%d body", res.StatusCode)
	}

	proc.finish()
	select {
	case got := <-resultCh:
		if got.stopped || got.err != nil {
			t.Fatalf("runDesktopUI = %+v", got)
		}
	case <-time.After(4 * time.Second):
		t.Fatal("runDesktopUI did not return after fake browser exit")
	}
	select {
	case err := <-serveDone:
		if err != nil {
			t.Fatalf("http.Server.Serve returned %v", err)
		}
	case <-time.After(4 * time.Second):
		t.Fatal("http.Server did not stop after browser exit")
	}
	client.CloseIdleConnections()
	if res, err := client.Get(pageURL.String()); err == nil {
		_ = res.Body.Close()
		t.Fatalf("server still answered after browser exit: status %d", res.StatusCode)
	}
	if _, err := os.Stat(profile); !os.IsNotExist(err) {
		t.Fatalf("profile was not removed after shutdown: %v", err)
	}
}

func TestFindDesktopBrowserWithInjectedEnvironment(t *testing.T) {
	const (
		edgeReg   = `C:\Registered\Edge\msedge.exe`
		chromeReg = `C:\Registered\Chrome\chrome.exe`
		edgePF    = `C:\Program Files\Microsoft\Edge\Application\msedge.exe`
		chromePF  = `C:\Program Files\Google\Chrome\Application\chrome.exe`
		chromeLP  = `D:\Tools\Chrome\chrome.exe`
	)
	noPath := func(string) (string, error) { return "", errors.New("not on PATH") }
	noReg := func(syscall.Handle, string) (string, bool) { return "", false }
	emptyEnv := func(string) string { return "" }
	none := func(string) bool { return false }

	t.Run("registry edge wins", func(t *testing.T) {
		lookup := func(root syscall.Handle, exe string) (string, bool) {
			if exe == "msedge.exe" && root == syscall.HKEY_LOCAL_MACHINE {
				return edgeReg, true
			}
			return chromeReg, exe == "chrome.exe"
		}
		got, err := findDesktopBrowserWith(lookup, func(string) string { t.Fatal("env must not be consulted"); return "" }, none, noPath)
		if err != nil || got != edgeReg {
			t.Fatalf("got %q err %v", got, err)
		}
	})
	t.Run("common edge path", func(t *testing.T) {
		env := func(key string) string {
			if key == "ProgramFiles" {
				return `C:\Program Files`
			}
			return ""
		}
		got, err := findDesktopBrowserWith(noReg, env, func(p string) bool { return p == edgePF }, noPath)
		if err != nil || got != edgePF {
			t.Fatalf("got %q err %v", got, err)
		}
	})
	t.Run("common chrome path", func(t *testing.T) {
		env := func(key string) string {
			if key == "ProgramFiles" {
				return `C:\Program Files`
			}
			return ""
		}
		got, err := findDesktopBrowserWith(noReg, env, func(p string) bool { return p == chromePF }, noPath)
		if err != nil || got != chromePF {
			t.Fatalf("got %q err %v", got, err)
		}
	})
	t.Run("lookpath chrome", func(t *testing.T) {
		lookup := func(exe string) (string, error) {
			if exe == "chrome.exe" {
				return chromeLP, nil
			}
			return "", errors.New("missing")
		}
		got, err := findDesktopBrowserWith(noReg, emptyEnv, func(p string) bool { return p == chromeLP }, lookup)
		if err != nil || got != chromeLP {
			t.Fatalf("got %q err %v", got, err)
		}
	})
	t.Run("none", func(t *testing.T) {
		if got, err := findDesktopBrowserWith(noReg, emptyEnv, none, noPath); err == nil || got != "" {
			t.Fatalf("got %q err %v", got, err)
		}
	})
}
