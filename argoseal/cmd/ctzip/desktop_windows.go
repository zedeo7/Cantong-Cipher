//go:build windows && ctzip_desktop

package main

import (
	"context"
	"errors"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"argoseal/internal/cantong"
)

const (
	desktopMBOK              = 0x00000000
	desktopMBIconError       = 0x00000010
	desktopMBIconInformation = 0x00000040
)

var (
	desktopUser32         = syscall.NewLazyDLL("user32.dll")
	desktopMessageBoxProc = desktopUser32.NewProc("MessageBoxW")
)

func main() { os.Exit(runDesktopProcess(os.Args[1:])) }

func runDesktopProcess(args []string) int {
	opts, err := parseDesktopArgs(args)
	if err != nil {
		showDesktopError(err)
		return desktopExitCode(err)
	}
	if opts.help {
		desktopMessageBox("CTZIP", desktopUsageText, desktopMBOK|desktopMBIconInformation)
		return exitOK
	}
	if opts.version {
		desktopMessageBox("CTZIP", "CTZIP "+ctzipVersion, desktopMBOK|desktopMBIconInformation)
		return exitOK
	}
	if err := runDesktop(opts); err != nil {
		showDesktopError(err)
		return desktopExitCode(err)
	}
	return exitOK
}

func desktopMessageBox(title, text string, flags uint32) {
	titlePtr, err := syscall.UTF16PtrFromString(title)
	if err != nil {
		return
	}
	textPtr, err := syscall.UTF16PtrFromString(text)
	if err != nil {
		return
	}
	// The process is built with -H=windowsgui: user32 is the only UI surface.
	_, _, _ = desktopMessageBoxProc.Call(
		0,
		uintptr(unsafe.Pointer(textPtr)),
		uintptr(unsafe.Pointer(titlePtr)),
		uintptr(flags),
	)
}

func showDesktopError(err error) {
	msg := cantong.SanitizeMessage(err.Error())
	desktopMessageBox("CTZIP", desktopErrorMessage(errors.New(msg)), desktopMBOK|desktopMBIconError)
}

func runDesktop(opts desktopOptions) error {
	listen, err := normalizeGUIListen(opts.listen)
	if err != nil {
		return err
	}
	srv, err := newGUIServer(opts.lang)
	if err != nil {
		return ioErr("无法生成桌面会话令牌: %v", err)
	}
	ln, err := net.Listen("tcp", listen)
	if err != nil {
		return ioErr("无法启动桌面界面监听: %v", err)
	}
	host, port, err := net.SplitHostPort(ln.Addr().String())
	if err != nil || port == "" {
		_ = ln.Close()
		return ioErr("无法确定桌面界面监听地址")
	}
	srv.port = port
	rawURL := desktopSessionURL(srv, host)
	httpSrv := &http.Server{
		Handler:           srv.handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    64 << 10,
		ErrorLog:          log.New(&srv.logSink, "", 0),
	}
	serveDone := make(chan error, 1)
	go func() {
		err := httpSrv.Serve(ln)
		if errors.Is(err, http.ErrServerClosed) {
			err = nil
		}
		serveDone <- err
	}()

	var shutdownOnce sync.Once
	shutdown := func() {
		shutdownOnce.Do(func() {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			if err := httpSrv.Shutdown(ctx); err != nil {
				_ = httpSrv.Close()
			}
		})
	}

	// If Serve failed immediately, report it without starting a browser.
	select {
	case serveErr := <-serveDone:
		_ = ln.Close()
		if serveErr != nil {
			return ioErr("桌面界面服务异常退出: %v", serveErr)
		}
		return nil
	default:
	}

	serverStopped, uiErr := runDesktopUI(rawURL, serveDone, defaultDesktopRuntime(shutdown))
	shutdown()
	if serverStopped {
		// runDesktopUI consumed serveDone in this case.
		_ = ln.Close()
		return uiErr
	}
	select {
	case serveErr := <-serveDone:
		_ = ln.Close()
		if serveErr != nil && uiErr == nil {
			return ioErr("桌面界面服务异常退出: %v", serveErr)
		}
	case <-time.After(5 * time.Second):
		_ = httpSrv.Close()
		_ = ln.Close()
	}
	return uiErr
}

type desktopAppProcess interface {
	Wait() error
	Kill() error
}

type desktopRuntime struct {
	findBrowser        func() (string, error)
	startApp           func(exe string, args []string) (desktopAppProcess, error)
	openDefault        func(rawURL string) error
	showFallbackNotice func()
	makeProfile        func() (string, error)
	removeProfile      func(dir string) error
	shutdown           func()
}

// runDesktopUI is the testable launcher/lifecycle core. It either waits for
// the dedicated browser process and then shuts the server down, or falls back
// to the system default browser and a blocking notice. serverStopped reports
// that serveDone was consumed because Serve ended before the browser exited.
func runDesktopUI(rawURL string, serveDone <-chan error, rt desktopRuntime) (serverStopped bool, err error) {
	profileDir, err := rt.makeProfile()
	if err != nil {
		rt.shutdown()
		return false, ioErr("无法创建桌面模式临时浏览器配置目录: %v", err)
	}
	cleanup := func() { cleanupDesktopProfile(rt.removeProfile, profileDir) }

	var proc desktopAppProcess
	browser, findErr := rt.findBrowser()
	if findErr == nil {
		proc, err = rt.startApp(browser, desktopBrowserAppArgs(rawURL, profileDir))
		if err != nil {
			proc = nil
		}
	}
	if proc == nil {
		// No Edge/Chrome or the --app process could not be started. The session
		// URL is only handed to the system URL handler as one argv element.
		return false, desktopFallback(rawURL, rt, cleanup)
	}

	started := time.Now()
	waitCh := make(chan error, 1)
	go func() { waitCh <- proc.Wait() }()
	select {
	case waitErr := <-waitCh:
		if waitErr != nil && time.Since(started) < 10*time.Second {
			// Starting the executable is not enough: an immediately failing
			// --app process (crash, policy block, broken install) is also a
			// launch failure, so use the same default-browser fallback.
			if fbErr := desktopFallback(rawURL, rt, cleanup); fbErr != nil {
				return false, ioErr("Edge/Chrome 独立窗口启动后很快退出 (%v)，且无法打开系统默认浏览器: %v", waitErr, fbErr)
			}
			return false, nil
		}
		rt.shutdown()
		cleanup()
		return false, nil
	case serveErr := <-serveDone:
		// The local server died while the browser was open: do not leave an
		// orphaned window pointing at a dead service.
		_ = proc.Kill()
		select {
		case <-waitCh:
		case <-time.After(5 * time.Second):
		}
		cleanup()
		rt.shutdown()
		if serveErr != nil {
			return true, ioErr("桌面界面服务异常退出: %v", serveErr)
		}
		return true, nil
	}
}

func desktopFallback(rawURL string, rt desktopRuntime, cleanup func()) error {
	if openErr := rt.openDefault(rawURL); openErr != nil {
		cleanup()
		rt.shutdown()
		return ioErr("无法启动 Edge/Chrome 独立窗口或系统默认浏览器: %v", openErr)
	}
	rt.showFallbackNotice()
	rt.shutdown()
	cleanup()
	return nil
}

func cleanupDesktopProfile(remove func(string) error, dir string) {
	for i := 0; i < 5; i++ {
		err := remove(dir)
		if err == nil || errors.Is(err, os.ErrNotExist) {
			return
		}
		if i < 4 {
			time.Sleep(100 * time.Millisecond)
		}
	}
}

func defaultDesktopRuntime(shutdown func()) desktopRuntime {
	return desktopRuntime{
		findBrowser: findDesktopBrowser,
		startApp:    startDesktopBrowser,
		openDefault: openDesktopDefaultBrowser,
		showFallbackNotice: func() {
			desktopMessageBox("CTZIP", desktopFallbackNoticeText(), desktopMBOK|desktopMBIconInformation)
		},
		makeProfile:   func() (string, error) { return os.MkdirTemp("", "ctzip-desktop-*") },
		removeProfile: os.RemoveAll,
		shutdown:      shutdown,
	}
}

// ------------------------------------------------------------ browser discovery

func desktopFileExists(path string) bool {
	if path == "" {
		return false
	}
	info, err := os.Stat(path)
	return err == nil && !info.IsDir()
}

func registryAppPath(root syscall.Handle, exe string) (string, bool) {
	subkey, err := syscall.UTF16PtrFromString(`Software\Microsoft\Windows\CurrentVersion\App Paths\` + exe)
	if err != nil {
		return "", false
	}
	for _, view := range []uint32{syscall.KEY_WOW64_64KEY, syscall.KEY_WOW64_32KEY, 0} {
		var key syscall.Handle
		err := syscall.RegOpenKeyEx(root, subkey, 0, syscall.KEY_READ|view, &key)
		if err != nil {
			continue
		}
		var valueType, size uint32
		buf := make([]uint16, 4096)
		size = uint32(len(buf) * 2)
		err = syscall.RegQueryValueEx(key, nil, nil, &valueType, (*byte)(unsafe.Pointer(&buf[0])), &size)
		_ = syscall.RegCloseKey(key)
		if err != nil || (valueType != syscall.REG_SZ && valueType != syscall.REG_EXPAND_SZ) {
			continue
		}
		n := int(size / 2)
		if n > len(buf) {
			n = len(buf)
		}
		path := strings.Trim(strings.TrimSpace(syscall.UTF16ToString(buf[:n])), `"`)
		if valueType == syscall.REG_EXPAND_SZ {
			path = os.ExpandEnv(path)
		}
		if desktopFileExists(path) {
			return path, true
		}
	}
	return "", false
}

func findDesktopBrowser() (string, error) {
	return findDesktopBrowserWith(registryAppPath, os.Getenv, desktopFileExists, exec.LookPath)
}

func findDesktopBrowserWith(
	registryPath func(syscall.Handle, string) (string, bool),
	getenv func(string) string,
	exists func(string) bool,
	lookPath func(string) (string, error),
) (string, error) {
	exes := []string{"msedge.exe", "chrome.exe"}
	for _, exe := range exes {
		for _, root := range []syscall.Handle{syscall.HKEY_CURRENT_USER, syscall.HKEY_LOCAL_MACHINE} {
			if path, ok := registryPath(root, exe); ok {
				return path, nil
			}
		}
	}
	var roots []string
	for _, env := range []string{"ProgramFiles(x86)", "ProgramFiles", "ProgramW6432", "LOCALAPPDATA"} {
		if dir := getenv(env); dir != "" {
			roots = append(roots, dir)
		}
	}
	for _, exe := range exes {
		for _, root := range roots {
			if root == "" {
				continue
			}
			candidate := filepath.Join(root, "Microsoft", "Edge", "Application", exe)
			if exe == "chrome.exe" {
				candidate = filepath.Join(root, "Google", "Chrome", "Application", exe)
			}
			if exists(candidate) {
				return candidate, nil
			}
		}
	}
	for _, exe := range exes {
		if path, err := lookPath(exe); err == nil && exists(path) {
			return path, nil
		}
	}
	return "", errors.New("未找到 Microsoft Edge 或 Google Chrome")
}

// --------------------------------------------------------- browser process lifecycle

type desktopBrowserProcess struct {
	cmd *exec.Cmd
	mu  sync.Mutex
	job windows.Handle
}

func (p *desktopBrowserProcess) Wait() error {
	err := p.cmd.Wait()
	p.mu.Lock()
	job := p.job
	p.job = 0
	p.mu.Unlock()
	if job != 0 {
		// KILL_ON_JOB_CLOSE also removes renderer/GPU child processes that might
		// outlive the browser main process after its window has been closed.
		_ = windows.CloseHandle(job)
	}
	return err
}

func (p *desktopBrowserProcess) Kill() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.job != 0 {
		_ = windows.TerminateJobObject(p.job, 1)
	}
	if p.cmd.Process != nil {
		return p.cmd.Process.Kill()
	}
	return nil
}

func startDesktopBrowser(exe string, args []string) (desktopAppProcess, error) {
	cmd := exec.Command(exe, args...)
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	p := &desktopBrowserProcess{cmd: cmd}
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return p, nil
	}
	info := windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION{}
	info.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	_, err = windows.SetInformationJobObject(job, windows.JobObjectExtendedLimitInformation, uintptr(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info)))
	if err == nil {
		procHandle, openErr := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE, false, uint32(cmd.Process.Pid))
		if openErr == nil {
			err = windows.AssignProcessToJobObject(job, procHandle)
			_ = windows.CloseHandle(procHandle)
		}
	}
	if err != nil {
		_ = windows.CloseHandle(job)
		return p, nil
	}
	p.job = job
	return p, nil
}

func openDesktopDefaultBrowser(rawURL string) error {
	cmd := exec.Command("rundll32.exe", "url.dll,FileProtocolHandler", rawURL)
	return cmd.Start()
}
