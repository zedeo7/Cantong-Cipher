package main

// CTZIP's optional local GUI: a loopback-only HTTP server with embedded static
// assets. It adds no cryptography and no archive logic of its own: every action
// is translated from a small, typed JSON request into argv-style arguments for
// the existing run() entry point. No shell is involved after process start.

import (
	"bytes"
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"mime"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

//go:embed gui_assets/*
var guiAssets embed.FS

const (
	guiCSP = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"

	guiTokenBytes        = 32 // CSPRNG session token, before base64url encoding
	guiMaxRequestBytes   = 128 << 10
	guiMaxResponseOutput = 64 << 10
	// Literature Lens results are naturally much larger than the short
	// diagnostics of the other actions. These limits bound only what the HTTP
	// response retains; the CLI still builds its full result in memory first.
	guiMaxLensStdout     = 4 << 20
	guiMaxLensStderr     = 1 << 20
	guiLensMaxHitsLimit  = 1000000
	guiMaxBrowseEntries  = 2000
	guiMaxPathBytes      = 4096
	guiMaxRecipients     = 256
	guiMaxMiniFieldBytes = 128
	guiMaxLogBytes       = 4096
)

var guiKeyPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

// guiOpenBrowser is a variable so tests can stub the system browser launch.
// Launch failures are never fatal: the URL has already been printed.
var guiOpenBrowser = func(rawURL string) error {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		// No shell: rawURL is built only from a loopback IP, a numeric port and
		// base64url token characters. rundll32 avoids cmd.exe quoting rules.
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", rawURL)
	case "darwin":
		cmd = exec.Command("open", rawURL)
	default:
		cmd = exec.Command("xdg-open", rawURL)
	}
	return cmd.Start()
}

type guiOptions struct {
	listen string
	noOpen bool
	lang   string
	help   bool
}

func parseGUIArgs(args []string) (guiOptions, error) {
	opts := guiOptions{listen: "127.0.0.1:0", lang: "zh"}
	p, err := parseFlags(args, map[string]flagSpec{
		"listen": {}, "no-open": {boolean: true}, "lang": {},
	})
	if err != nil {
		return opts, err
	}
	opts.help = p.help
	if p.help {
		return opts, nil
	}
	if len(p.positionals) != 0 {
		return opts, usageErr("gui 不接受位置参数（运行 ctzip gui --help 查看用法）")
	}
	if v, ok := p.one("listen"); ok {
		opts.listen = v
	}
	opts.noOpen = p.bools["no-open"]
	if v, ok := p.one("lang"); ok {
		if v != "zh" && v != "en" {
			return opts, usageErr("无效 --lang %q（可选 zh 或 en）", v)
		}
		opts.lang = v
	}
	return opts, nil
}

// normalizeGUIListen accepts only explicit loopback IP literals (and the
// localhost alias, mapped to IPv4 loopback). It never resolves arbitrary names.
func normalizeGUIListen(addr string) (string, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil || host == "" || port == "" {
		return "", usageErr("--listen 需要 HOST:PORT，且 HOST 必须是回环地址（例如 127.0.0.1:0）")
	}
	if !guiDigits(port) {
		return "", usageErr("无效 --listen 端口 %q（需要 0..65535）", port)
	}
	n := 0
	for i := 0; i < len(port); i++ {
		n = n*10 + int(port[i]-'0')
		if n > 65535 {
			return "", usageErr("无效 --listen 端口 %q（需要 0..65535）", port)
		}
	}
	if len(port) > 1 && port[0] == '0' {
		return "", usageErr("无效 --listen 端口 %q（不要前导零）", port)
	}
	if strings.EqualFold(host, "localhost") {
		host = "127.0.0.1"
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return "", usageErr("--listen 只允许回环地址（例如 127.0.0.1:0 或 [::1]:0），拒绝 %q", host)
	}
	return net.JoinHostPort(ip.String(), port), nil
}

func guiDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func cmdGUI(args []string, stdout, stderr io.Writer) error {
	opts, err := parseGUIArgs(args)
	if err != nil {
		return err
	}
	if opts.help {
		fmt.Fprint(stdout, commandHelp["gui"])
		return nil
	}
	listen, err := normalizeGUIListen(opts.listen)
	if err != nil {
		return err
	}
	srv, err := newGUIServer(opts.lang)
	if err != nil {
		return ioErr("无法生成 GUI 会话令牌")
	}
	ln, err := net.Listen("tcp", listen)
	if err != nil {
		return ioErr("无法启动图形界面监听: %v", err)
	}
	defer ln.Close()
	host, port, err := net.SplitHostPort(ln.Addr().String())
	if err != nil || port == "" {
		return ioErr("无法确定图形界面监听地址")
	}
	srv.port = port
	sessionURL := srv.sessionURL(host)
	// The token-bearing URL is printed only to this interactive stdout. It is
	// never written to a log file and the #token fragment is never sent to the
	// HTTP server in a request line or Referer header.
	fmt.Fprintf(stdout, "CTZIP GUI: %s\n", sessionURL)
	fmt.Fprintln(stdout, "请在浏览器打开以上完整地址。地址中的 #token 是本次会话的访问令牌，仅显示在此本地终端，不会写入日志；在页面加载后它也会从地址栏移除。按 Ctrl+C 结束服务。")
	if !opts.noOpen {
		if err := guiOpenBrowser(sessionURL); err != nil {
			fmt.Fprintln(stderr, "无法自动打开浏览器；请手动复制上面的完整地址到浏览器。")
		}
	}
	httpSrv := &http.Server{
		Handler:           srv.handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    64 << 10,
		ErrorLog:          log.New(&srv.logSink, "", 0),
	}
	err = httpSrv.Serve(ln)
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	if err != nil {
		return ioErr("图形界面服务异常退出: %v", err)
	}
	return nil
}

// guiLogSink is an in-memory, size-capped destination for net/http's internal
// error logger. Nothing is printed to stdout/stderr or written to disk.
type guiLogSink struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (l *guiLogSink) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if room := guiMaxLogBytes - l.buf.Len(); room > 0 {
		if len(p) > room {
			p = p[:room]
		}
		_, _ = l.buf.Write(p)
	}
	return len(p), nil
}

func (l *guiLogSink) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.String()
}

type guiServer struct {
	lang  string
	token string
	port  string // numeric listening port, set before Serve
	opMu  sync.Mutex
	//
	logSink guiLogSink
}

func newGUIServer(lang string) (*guiServer, error) {
	if lang != "en" {
		lang = "zh"
	}
	var tok [guiTokenBytes]byte
	if _, err := io.ReadFull(rand.Reader, tok[:]); err != nil {
		return nil, err
	}
	return &guiServer{lang: lang, token: base64.RawURLEncoding.EncodeToString(tok[:])}, nil
}

func (s *guiServer) sessionURL(host string) string {
	return "http://" + net.JoinHostPort(host, s.port) + "/#token=" + s.token
}

func (s *guiServer) handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if rec := recover(); rec != nil {
				// Never log the panic value or request data: it could contain
				// user-supplied paths or (for reveal) the Bridge Key.
				http.Error(w, "internal error", http.StatusInternalServerError)
			}
		}()
		s.serveHTTP(w, r)
	})
}

func (s *guiServer) serveHTTP(w http.ResponseWriter, r *http.Request) {
	setGUISecurityHeaders(w)
	if !s.validHostAndOrigin(r) {
		http.Error(w, "forbidden host or origin", http.StatusForbidden)
		return
	}
	if strings.HasPrefix(r.URL.Path, "/api/") {
		// API responses are never cacheable.
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Pragma", "no-cache")
		if !s.tokenOK(r) {
			if r.Header.Get("X-CTZIP-Token") == "" {
				writeGUIAuthError(w, http.StatusUnauthorized)
			} else {
				writeGUIAuthError(w, http.StatusForbidden)
			}
			return
		}
		s.routeAPI(w, r)
		return
	}
	s.serveStatic(w, r)
}

func setGUISecurityHeaders(w http.ResponseWriter) {
	h := w.Header()
	h.Set("Content-Security-Policy", guiCSP)
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Cross-Origin-Opener-Policy", "same-origin")
	h.Set("Cross-Origin-Resource-Policy", "same-origin")
	h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
}

func guiLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// guiSplitHostPort accepts the usual host:port form and also the implicit
// port-80 form a browser sends when the UI was explicitly bound to port 80.
func (s *guiServer) guiSplitHostPort(hostport string) (string, string, bool) {
	if h, p, err := net.SplitHostPort(hostport); err == nil {
		return h, p, true
	}
	if s.port == "80" && !strings.Contains(hostport, ":") && hostport != "" {
		return hostport, "80", true
	}
	return "", "", false
}

func (s *guiServer) validHostAndOrigin(r *http.Request) bool {
	if s.port == "" {
		return false
	}
	host, port, ok := s.guiSplitHostPort(r.Host)
	if !ok || port != s.port || !guiLoopbackHost(host) {
		return false
	}
	if origin := r.Header.Get("Origin"); origin != "" {
		u, err := url.Parse(origin)
		if err != nil || u.Scheme != "http" || u.User != nil || u.Host == "" ||
			(u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
			return false
		}
		oh, op, ok := s.guiSplitHostPort(u.Host)
		if !ok || op != s.port || !guiLoopbackHost(oh) {
			return false
		}
	}
	// Browsers send Sec-Fetch-Site on modern releases. Refuse cross-site
	// requests outright when the header is present; absent means non-browser.
	switch v := r.Header.Get("Sec-Fetch-Site"); v {
	case "", "same-origin", "none":
	default:
		return false
	}
	return true
}

func (s *guiServer) tokenOK(r *http.Request) bool {
	got := r.Header.Get("X-CTZIP-Token")
	if got == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(got), []byte(s.token)) == 1
}

func writeGUIAuthError(w http.ResponseWriter, status int) {
	writeGUIJSON(w, status, guiErrorResult{
		OK: false, Code: exitAuth, ErrorKey: "status.unauthorized",
		Message: "会话令牌缺失或无效；请使用终端打印的完整地址重新打开界面",
	})
}

func writeGUIJSON(w http.ResponseWriter, status int, v interface{}) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(true)
	_ = enc.Encode(v)
}

func writeGUIError(w http.ResponseWriter, status, code int, key, msg string) {
	writeGUIJSON(w, status, guiErrorResult{OK: false, Code: code, ErrorKey: key, Message: msg})
}

func guiMethodNotAllowed(w http.ResponseWriter, allow string) {
	w.Header().Set("Allow", allow)
	writeGUIError(w, http.StatusMethodNotAllowed, exitUsage, "", "不支持的 HTTP 方法")
}

func (s *guiServer) routeAPI(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/api/state":
		if r.Method != http.MethodGet {
			guiMethodNotAllowed(w, "GET")
			return
		}
		s.handleState(w)
	case "/api/browse":
		if r.Method != http.MethodGet {
			guiMethodNotAllowed(w, "GET")
			return
		}
		s.handleBrowse(w, r)
	case "/api/run":
		if r.Method != http.MethodPost {
			guiMethodNotAllowed(w, "POST")
			return
		}
		s.handleRun(w, r)
	default:
		writeGUIError(w, http.StatusNotFound, exitUsage, "", "未知的 API 端点")
	}
}

type guiErrorResult struct {
	OK       bool   `json:"ok"`
	Code     int    `json:"code"`
	Message  string `json:"message"`
	ErrorKey string `json:"error_key,omitempty"`
	Busy     bool   `json:"busy,omitempty"`
}

// ---------------------------------------------------------------- static files

type guiStaticFile struct {
	embedded string
	ctype    string
}

var guiStaticFiles = map[string]guiStaticFile{
	"/":            {"gui_assets/index.html", "text/html; charset=utf-8"},
	"/index.html":  {"gui_assets/index.html", "text/html; charset=utf-8"},
	"/app.css":     {"gui_assets/app.css", "text/css; charset=utf-8"},
	"/app.js":      {"gui_assets/app.js", "text/javascript; charset=utf-8"},
	"/favicon.svg": {"gui_assets/favicon.svg", "image/svg+xml"},
}

func (s *guiServer) serveStatic(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	f, ok := guiStaticFiles[r.URL.Path]
	if !ok {
		http.NotFound(w, r)
		return
	}
	data, err := guiAssets.ReadFile(f.embedded)
	if err != nil {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", f.ctype)
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodGet {
		_, _ = w.Write(data)
	}
}

// ---------------------------------------------------------------- /api/state

type guiStateResult struct {
	OK               bool   `json:"ok"`
	Code             int    `json:"code"`
	Lang             string `json:"lang"`
	Version          string `json:"version"`
	CWD              string `json:"cwd"`
	Home             string `json:"home"`
	Separator        string `json:"separator"`
	MaxRecipients    int    `json:"max_recipients"`
	MaxOutputDefault string `json:"max_output_default"`
}

func (s *guiServer) handleState(w http.ResponseWriter) {
	cwd, _ := os.Getwd()
	home, _ := os.UserHomeDir()
	if home == "" {
		home = cwd
	}
	writeGUIJSON(w, http.StatusOK, guiStateResult{
		OK: true, Code: 0, Lang: s.lang, Version: ctzipVersion,
		CWD: cwd, Home: home, Separator: string(filepath.Separator),
		MaxRecipients: guiMaxRecipients, MaxOutputDefault: "8GiB",
	})
}

// ---------------------------------------------------------------- /api/browse

type guiBrowseEntry struct {
	Name   string `json:"name"`
	Path   string `json:"path"`
	IsDir  bool   `json:"is_dir"`
	IsFile bool   `json:"is_file"`
	Size   int64  `json:"size"`
}

type guiBrowseResult struct {
	OK        bool             `json:"ok"`
	Code      int              `json:"code"`
	Message   string           `json:"message,omitempty"`
	ErrorKey  string           `json:"error_key,omitempty"`
	Path      string           `json:"path,omitempty"`
	Parent    string           `json:"parent,omitempty"`
	Roots     []string         `json:"roots,omitempty"`
	Entries   []guiBrowseEntry `json:"entries,omitempty"`
	Truncated bool             `json:"truncated,omitempty"`
}

// guiCleanBrowsePath rejects traversal segments before cleaning, so a path that
// "happens to resolve" inside the filesystem is still refused. This is a basic
// input boundary, not a sandbox: the server already runs as the local user and
// is meant to browse files that user can access.
func guiCleanBrowsePath(raw string) (string, error) {
	if raw == "" {
		return "", usageErr("缺少目录路径")
	}
	if len(raw) > guiMaxPathBytes {
		return "", usageErr("目录路径过长")
	}
	if !utf8.ValidString(raw) {
		return "", usageErr("目录路径不是有效的 UTF-8")
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] < 0x20 || raw[i] == 0x7f {
			return "", usageErr("目录路径包含控制字符")
		}
	}
	for _, seg := range strings.FieldsFunc(raw, func(r rune) bool { return r == '/' || r == '\\' }) {
		if seg == ".." {
			return "", usageErr("目录路径不允许包含 .. 段")
		}
	}
	if !filepath.IsAbs(raw) {
		return "", usageErr("请输入绝对路径")
	}
	clean := filepath.Clean(raw)
	if len(clean) > guiMaxPathBytes {
		return "", usageErr("目录路径过长")
	}
	return clean, nil
}

func guiRoots(cwd string) []string {
	if runtime.GOOS != "windows" {
		return []string{"/"}
	}
	roots := make([]string, 0, 8)
	for c := 'A'; c <= 'Z'; c++ {
		root := string(c) + `:\`
		if fi, err := os.Stat(root); err == nil && fi.IsDir() {
			roots = append(roots, root)
		}
	}
	if len(roots) == 0 {
		if vol := filepath.VolumeName(cwd); vol != "" {
			roots = append(roots, vol+`\`)
		}
	}
	return roots
}

func (s *guiServer) handleBrowse(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	mode := q.Get("mode")
	if mode == "" {
		mode = "any"
	}
	if mode != "dir" && mode != "file" && mode != "any" {
		writeGUIError(w, http.StatusBadRequest, exitUsage, "", "mode 只能是 dir、file 或 any")
		return
	}
	raw := q.Get("path")
	if raw == "" {
		cwd, err := os.Getwd()
		if err != nil {
			writeGUIError(w, http.StatusBadRequest, exitIO, "", "无法确定当前目录")
			return
		}
		raw = cwd
	}
	dir, err := guiCleanBrowsePath(raw)
	if err != nil {
		writeGUIError(w, http.StatusBadRequest, exitUsage, "", err.Error())
		return
	}
	des, err := os.ReadDir(dir)
	if err != nil {
		msg := "无法读取目录（不存在或没有权限）"
		if errors.Is(err, os.ErrNotExist) {
			msg = "目录不存在"
		}
		writeGUIError(w, http.StatusBadRequest, exitIO, "", msg)
		return
	}
	all := make([]guiBrowseEntry, 0, len(des))
	for _, de := range des {
		info, ierr := de.Info()
		if ierr != nil {
			continue
		}
		// Never list symlinks, devices, sockets or other special files. This
		// keeps the picker predictable; it is not a privilege boundary.
		if info.Mode()&os.ModeSymlink != 0 {
			continue
		}
		isDir := info.IsDir()
		isFile := info.Mode().IsRegular()
		if !isDir && !isFile {
			continue
		}
		if isFile && mode == "dir" {
			continue
		}
		e := guiBrowseEntry{Name: info.Name(), Path: filepath.Join(dir, info.Name()), IsDir: isDir, IsFile: isFile}
		if isFile {
			e.Size = info.Size()
		}
		all = append(all, e)
	}
	sort.Slice(all, func(i, j int) bool {
		if all[i].IsDir != all[j].IsDir {
			return all[i].IsDir
		}
		li, lj := strings.ToLower(all[i].Name), strings.ToLower(all[j].Name)
		if li != lj {
			return li < lj
		}
		return all[i].Name < all[j].Name
	})
	truncated := false
	if len(all) > guiMaxBrowseEntries {
		all = all[:guiMaxBrowseEntries]
		truncated = true
	}
	parent := filepath.Dir(dir)
	if parent == dir {
		parent = ""
	}
	writeGUIJSON(w, http.StatusOK, guiBrowseResult{
		OK: true, Code: 0, Path: dir, Parent: parent,
		Roots: guiRoots(dir), Entries: all, Truncated: truncated,
	})
}

// ---------------------------------------------------------------- /api/run

type guiRunRequest struct {
	Action         string         `json:"action"`
	InputDir       string         `json:"input_dir"`
	InputCtar      string         `json:"input_ctar"`
	To             []string       `json:"to"`
	Out            string         `json:"out"`
	Profile        string         `json:"profile"`
	Archive        string         `json:"archive"`
	Vault          string         `json:"vault"`
	PassphraseFile string         `json:"passphrase_file"`
	PasswordFile   string         `json:"password_file"`
	MaxOutput      string         `json:"max_output"`
	OutZip         string         `json:"out_zip"`
	Ctkey          string         `json:"ctkey"`
	Portable       string         `json:"portable"`
	Reveal         bool           `json:"reveal"`
	LensMode       string         `json:"lens_mode"`
	Query          string         `json:"query"`
	LensPath       string         `json:"lens_path"`
	Regex          bool           `json:"regex"`
	CaseSensitive  bool           `json:"case_sensitive"`
	MaxHits        guiLensMaxHits `json:"max_hits"`
}

// guiLensOnlyFields are accepted only by action=lens. The shared archive,
// vault and passphrase_file fields keep their existing meaning for the other
// actions, but none of these Lens-specific fields may be smuggled into them.
var guiLensOnlyFields = []string{"lens_mode", "query", "lens_path", "regex", "case_sensitive", "max_hits"}

// guiLensMaxHits accepts a JSON string ("1000") or a JSON integer literal
// (1000). The literal is range-checked together with the rest of the request;
// non-integers are rejected there, not coerced.
type guiLensMaxHits string

func (m *guiLensMaxHits) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return fmt.Errorf("max_hits 不能为空")
	}
	if trimmed[0] == '"' {
		var s string
		if err := json.Unmarshal(trimmed, &s); err != nil {
			return err
		}
		*m = guiLensMaxHits(s)
		return nil
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	var v interface{}
	if err := dec.Decode(&v); err != nil {
		return err
	}
	n, ok := v.(json.Number)
	if !ok {
		return fmt.Errorf("max_hits 必须是字符串或整数")
	}
	*m = guiLensMaxHits(n.String())
	return nil
}

type guiRunResult struct {
	OK              bool   `json:"ok"`
	Code            int    `json:"code"`
	Action          string `json:"action,omitempty"`
	Message         string `json:"message,omitempty"`
	ErrorKey        string `json:"error_key,omitempty"`
	Busy            bool   `json:"busy,omitempty"`
	Output          string `json:"output,omitempty"`
	OutputTruncated bool   `json:"output_truncated,omitempty"`
	Out             string `json:"out,omitempty"`
	Ctkey           string `json:"ctkey,omitempty"`
	Key             string `json:"key,omitempty"`
	Revealed        bool   `json:"revealed,omitempty"`
}

type guiValidationError struct {
	code int
	key  string
	msg  string
}

func guiInvalid(key, format string, a ...interface{}) *guiValidationError {
	return &guiValidationError{code: exitUsage, key: key, msg: fmt.Sprintf(format, a...)}
}

func guiCheckTextField(what, value string, required bool) *guiValidationError {
	if value == "" {
		if required {
			return guiInvalid("", "缺少%s", what)
		}
		return nil
	}
	if len(value) > guiMaxPathBytes {
		return guiInvalid("", "%s过长", what)
	}
	if !utf8.ValidString(value) {
		return guiInvalid("", "%s不是有效的 UTF-8", what)
	}
	for i := 0; i < len(value); i++ {
		if value[i] < 0x20 || value[i] == 0x7f {
			return guiInvalid("", "%s包含控制字符（不能是空字符、换行等）", what)
		}
	}
	return nil
}

func guiValidateRecipients(to []string) *guiValidationError {
	if len(to) == 0 {
		return guiInvalid("recipients.required", "至少需要一个收件人公钥文件")
	}
	if len(to) > guiMaxRecipients {
		return guiInvalid("", "收件人公钥文件最多 %d 个", guiMaxRecipients)
	}
	for _, p := range to {
		if strings.TrimSpace(p) == "" {
			return guiInvalid("recipients.required", "至少需要一个收件人公钥文件")
		}
		if verr := guiCheckTextField("收件人公钥文件", p, true); verr != nil {
			return verr
		}
	}
	return nil
}

func validateGUIRunRequest(req *guiRunRequest) *guiValidationError {
	switch req.Action {
	case "pack":
		for _, f := range []struct{ what, value string }{
			{"源目录", req.InputDir}, {"输出 .ctar 路径", req.Out},
		} {
			if verr := guiCheckTextField(f.what, f.value, true); verr != nil {
				return verr
			}
		}
		if !strings.HasSuffix(strings.ToLower(req.Out), ".ctar") {
			return guiInvalid("", "输出路径必须以 .ctar 结尾")
		}
		if verr := guiValidateRecipients(req.To); verr != nil {
			return verr
		}
		if req.Profile == "" {
			req.Profile = "balanced"
		}
		switch req.Profile {
		case "fast", "balanced", "max":
		default:
			return guiInvalid("", "无效 profile %q（可选 fast、balanced、max）", req.Profile)
		}
	case "extract":
		for _, f := range []struct{ what, value string }{
			{"归档文件", req.Archive}, {"输出文件夹", req.Out},
		} {
			if verr := guiCheckTextField(f.what, f.value, true); verr != nil {
				return verr
			}
		}
		for _, f := range []struct{ what, value string }{
			{"Vault 文件", req.Vault}, {"Vault 口令文件", req.PassphraseFile},
			{"归档密码文件", req.PasswordFile},
		} {
			if verr := guiCheckTextField(f.what, f.value, false); verr != nil {
				return verr
			}
		}
		if verr := guiCheckTextField("最大解压量", req.MaxOutput, false); verr != nil {
			return verr
		}
		if len(req.MaxOutput) > guiMaxMiniFieldBytes {
			return guiInvalid("", "最大解压量取值过长")
		}
		// This is a GUI-specific safety rule, not a CLI rule. Without a
		// passphrase file the shared CLI entry points may open the controlling
		// terminal and wait for input; the HTTP handler must never block on an
		// invisible terminal prompt.
		if req.Vault != "" && req.PassphraseFile == "" {
			return guiInvalid("passphrase.required", "使用 Vault 时必须提供 Vault 口令文件（图形界面不会在终端提示口令）")
		}
	case "export_portable":
		if (req.InputDir == "") == (req.InputCtar == "") {
			return guiInvalid("", "input_dir 与 input_ctar 必须且只能提供一个")
		}
		if verr := guiCheckTextField("输入目录", req.InputDir, false); verr != nil {
			return verr
		}
		if verr := guiCheckTextField(".ctar 输入", req.InputCtar, false); verr != nil {
			return verr
		}
		if verr := guiCheckTextField("输出 .portable.zip 路径", req.OutZip, true); verr != nil {
			return verr
		}
		if !strings.HasSuffix(strings.ToLower(req.OutZip), ".zip") {
			return guiInvalid("", "输出路径必须以 .zip 结尾")
		}
		if verr := guiValidateRecipients(req.To); verr != nil {
			return verr
		}
		for _, f := range []struct{ what, value string }{
			{"Vault 文件", req.Vault}, {"Vault 口令文件", req.PassphraseFile},
		} {
			if verr := guiCheckTextField(f.what, f.value, false); verr != nil {
				return verr
			}
		}
		if req.InputCtar != "" {
			if req.Vault == "" {
				return guiInvalid("", "从 .ctar 导出便携副本必须提供 Vault 文件")
			}
			if req.PassphraseFile == "" {
				return guiInvalid("passphrase.required", "使用 Vault 时必须提供 Vault 口令文件（图形界面不会在终端提示口令）")
			}
		}
	case "unlock":
		for _, f := range []struct{ what, value string }{
			{".ctkey 胶囊文件", req.Ctkey}, {"Vault 文件", req.Vault},
		} {
			if verr := guiCheckTextField(f.what, f.value, true); verr != nil {
				return verr
			}
		}
		for _, f := range []struct{ what, value string }{
			{"配套 .portable.zip", req.Portable}, {"Vault 口令文件", req.PassphraseFile},
		} {
			if verr := guiCheckTextField(f.what, f.value, false); verr != nil {
				return verr
			}
		}
		if req.PassphraseFile == "" {
			return guiInvalid("passphrase.required", "使用 Vault 时必须提供 Vault 口令文件（图形界面不会在终端提示口令）")
		}
	case "lens":
		if req.Archive == "" {
			return guiInvalid("lens.archive.required", "缺少 .ctar 归档文件")
		}
		if verr := guiCheckTextField(".ctar 归档文件", req.Archive, true); verr != nil {
			return verr
		}
		if !strings.HasSuffix(strings.ToLower(req.Archive), ".ctar") {
			return guiInvalid("lens.archive.ext", "Lens 只接受 .ctar 归档文件（路径必须以 .ctar 结尾）")
		}
		if req.Vault == "" {
			return guiInvalid("lens.vault.required", "Lens 必须提供 Vault 文件")
		}
		if verr := guiCheckTextField("Vault 文件", req.Vault, true); verr != nil {
			return verr
		}
		if req.PassphraseFile == "" {
			return guiInvalid("passphrase.required", "使用 Vault 时必须提供 Vault 口令文件（图形界面不会在终端提示口令）")
		}
		if verr := guiCheckTextField("Vault 口令文件", req.PassphraseFile, true); verr != nil {
			return verr
		}
		// lens_mode defaults to "search" when omitted. An explicit value must be
		// one of the three supported modes.
		if req.LensMode == "" {
			req.LensMode = "search"
		}
		switch req.LensMode {
		case "search":
			if strings.TrimSpace(req.Query) == "" {
				return guiInvalid("lens.query.required", "全文检索必须提供非空的查询文本")
			}
			if verr := guiCheckTextField("查询文本", req.Query, true); verr != nil {
				return verr
			}
			if req.LensPath != "" {
				return guiInvalid("lens.field.mode", "search 模式不接受 lens_path")
			}
			if req.MaxHits != "" {
				n, aerr := strconv.Atoi(string(req.MaxHits))
				if aerr != nil || n < 0 || n > guiLensMaxHitsLimit {
					return guiInvalid("lens.maxhits", "无效最大命中数 %q（需要 0..%d 的整数；0 表示不限制）", string(req.MaxHits), guiLensMaxHitsLimit)
				}
			}
		case "list":
			if req.Query != "" || req.LensPath != "" || req.MaxHits != "" || req.Regex || req.CaseSensitive {
				return guiInvalid("lens.field.mode", "list 模式只接受 archive、vault、passphrase_file 与 lens_mode")
			}
		case "show":
			if strings.TrimSpace(req.LensPath) == "" {
				return guiInvalid("lens.path.required", "读取文本文件必须提供归档内的文本路径")
			}
			if verr := guiCheckTextField("文本路径", req.LensPath, true); verr != nil {
				return verr
			}
			if req.Query != "" || req.MaxHits != "" || req.Regex || req.CaseSensitive {
				return guiInvalid("lens.field.mode", "show 模式只接受 archive、vault、passphrase_file、lens_mode 与 lens_path")
			}
		default:
			return guiInvalid("lens.mode", "无效 lens_mode %q（可选 search、list、show）", req.LensMode)
		}
	default:
		return guiInvalid("", "不允许的操作 %q（仅支持 pack、extract、export_portable、unlock、lens）", req.Action)
	}
	return nil
}

// guiRunArgs maps the typed request to the existing CLI entry point. Every
// value is passed as one argv element; none is interpreted by a shell. Path or
// free-text values always use the --flag=value form (or follow "--") so a value
// such as "--profile=max" can never be reinterpreted as another flag.
func guiRunArgs(req guiRunRequest) []string {
	switch req.Action {
	case "pack":
		args := []string{"pack"}
		for _, to := range req.To {
			args = append(args, "--to="+to)
		}
		args = append(args, "--output="+req.Out, "--profile="+req.Profile, "--", req.InputDir)
		return args
	case "extract":
		args := []string{"extract", "--input=" + req.Archive, "--output=" + req.Out}
		if req.Vault != "" {
			args = append(args, "--vault="+req.Vault)
		}
		if req.PassphraseFile != "" {
			args = append(args, "--passphrase-file="+req.PassphraseFile)
		}
		if req.PasswordFile != "" {
			args = append(args, "--password-file="+req.PasswordFile)
		}
		if req.MaxOutput != "" {
			args = append(args, "--max-output="+req.MaxOutput)
		}
		return args
	case "export_portable":
		args := []string{"export-portable"}
		if req.InputCtar != "" {
			args = append(args, "--input="+req.InputCtar)
		}
		args = append(args, "--output="+req.OutZip)
		for _, to := range req.To {
			args = append(args, "--to="+to)
		}
		if req.Vault != "" {
			args = append(args, "--vault="+req.Vault)
		}
		if req.PassphraseFile != "" {
			args = append(args, "--passphrase-file="+req.PassphraseFile)
		}
		if req.InputDir != "" {
			args = append(args, "--", req.InputDir)
		}
		return args
	case "unlock":
		args := []string{"key-unlock", "--input=" + req.Ctkey, "--vault=" + req.Vault}
		if req.Portable != "" {
			args = append(args, "--portable="+req.Portable)
		}
		if req.PassphraseFile != "" {
			args = append(args, "--passphrase-file="+req.PassphraseFile)
		}
		if req.Reveal {
			args = append(args, "--reveal")
		} else {
			args = append(args, "--verify-only")
		}
		return args
	case "lens":
		// Only the fields of the selected mode are appended, even if a caller
		// populated the others. All free-text values stay attached with "=" and
		// the archive is always the single positional argument after "--".
		args := []string{"lens", "--vault=" + req.Vault, "--passphrase-file=" + req.PassphraseFile}
		switch req.LensMode {
		case "", "search":
			args = append(args, "--query="+req.Query)
			if req.Regex {
				args = append(args, "--regex")
			}
			if req.CaseSensitive {
				args = append(args, "--case-sensitive")
			}
			if req.MaxHits != "" {
				args = append(args, "--max-hits="+string(req.MaxHits))
			}
		case "list":
			args = append(args, "--list")
		case "show":
			args = append(args, "--show="+req.LensPath)
		default:
			return nil
		}
		args = append(args, "--", req.Archive)
		return args
	}
	return nil
}

func guiCombineOutput(stdout, stderr string) string {
	out := strings.TrimSpace(stdout)
	errOut := strings.TrimSpace(stderr)
	var joined string
	switch {
	case out == "":
		joined = errOut
	case errOut == "":
		joined = out
	default:
		joined = out + "\n" + errOut
	}
	if len(joined) > guiMaxResponseOutput {
		joined = joined[:guiMaxResponseOutput] + "\n…"
	}
	return joined
}

// guiHasLensOnlyFields reports whether the raw JSON object carries a field
// that belongs exclusively to action=lens. Typed decoding has already checked
// JSON syntax and rejected unknown names; this keeps the Lens-specific fields
// out of the older actions (the shared archive/vault/passphrase_file fields
// keep their existing semantics there).
func guiHasLensOnlyFields(body []byte) bool {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(body, &raw); err != nil {
		return false
	}
	for _, name := range guiLensOnlyFields {
		if _, ok := raw[name]; ok {
			return true
		}
	}
	return false
}

// guiCappedBuffer is an io.Writer that keeps only the first limit bytes. It
// always reports the full length as written, so callers such as fmt.Fprint
// never see a short write and never turn display truncation into an I/O error.
// Bytes beyond the limit are counted in dropped and discarded.
type guiCappedBuffer struct {
	buf     bytes.Buffer
	limit   int
	dropped int64
}

func (c *guiCappedBuffer) Write(p []byte) (int, error) {
	n := len(p)
	if room := c.limit - c.buf.Len(); room > 0 {
		if n <= room {
			_, _ = c.buf.Write(p)
		} else {
			_, _ = c.buf.Write(p[:room])
			c.dropped += int64(n - room)
		}
	} else {
		c.dropped += int64(n)
	}
	return n, nil
}

// guiCappedOutput returns the trimmed retained text plus an explicit,
// language-neutral marker when the stream hit its retention limit.
func guiCappedOutput(c *guiCappedBuffer, stream string) string {
	out := strings.TrimSpace(c.buf.String())
	if c.dropped > 0 {
		marker := fmt.Sprintf("…[GUI %s truncated: kept the first %d bytes; %d further bytes discarded]", stream, c.limit, c.dropped)
		if out != "" {
			out += "\n"
		}
		out += marker
	}
	return out
}

// guiCappedOutputRaw preserves the retained stdout bytes exactly. In
// particular, Lens --show must keep leading/trailing whitespace and line
// endings of the selected text file; only stderr diagnostics are trimmed.
func guiCappedOutputRaw(c *guiCappedBuffer, stream string) string {
	out := c.buf.String()
	if c.dropped > 0 {
		marker := fmt.Sprintf("…[GUI %s truncated: kept the first %d bytes; %d further bytes discarded]", stream, c.limit, c.dropped)
		if out != "" {
			out += "\n"
		}
		out += marker
	}
	return out
}

// guiLensOutputText mirrors guiCombineOutput for the Lens action, using the
// larger retention limits and reporting whether either stream was capped.
func guiLensOutputText(stdout, stderr *guiCappedBuffer) (string, bool) {
	out := guiCappedOutputRaw(stdout, "stdout")
	errOut := guiCappedOutput(stderr, "stderr")
	truncated := stdout.dropped > 0 || stderr.dropped > 0
	var joined string
	switch {
	case out == "":
		joined = errOut
	case errOut == "":
		joined = out
	default:
		joined = out
		if !strings.HasSuffix(joined, "\n") {
			joined += "\n"
		}
		joined += errOut
	}
	return joined, truncated
}

func (s *guiServer) handleRun(w http.ResponseWriter, r *http.Request) {
	mt, _, mterr := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if mterr != nil || mt != "application/json" {
		writeGUIError(w, http.StatusUnsupportedMediaType, exitUsage, "", "Content-Type 必须为 application/json")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, guiMaxRequestBytes)
	body, berr := io.ReadAll(r.Body)
	if berr != nil {
		writeGUIError(w, http.StatusBadRequest, exitUsage, "status.badRequest", "请求 JSON 无效、包含未知字段或超过大小上限")
		return
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	var req guiRunRequest
	if err := dec.Decode(&req); err != nil {
		writeGUIError(w, http.StatusBadRequest, exitUsage, "status.badRequest", "请求 JSON 无效、包含未知字段或超过大小上限")
		return
	}
	var trailing interface{}
	if err := dec.Decode(&trailing); err != io.EOF {
		writeGUIError(w, http.StatusBadRequest, exitUsage, "status.badRequest", "请求 JSON 后存在多余数据")
		return
	}
	if req.Action != "lens" && guiHasLensOnlyFields(body) {
		writeGUIError(w, http.StatusBadRequest, exitUsage, "lens.field.mode", "lens_mode、query、lens_path、regex、case_sensitive、max_hits 仅在 action=lens 时有效")
		return
	}
	if verr := validateGUIRunRequest(&req); verr != nil {
		writeGUIJSON(w, http.StatusBadRequest, guiErrorResult{OK: false, Code: verr.code, ErrorKey: verr.key, Message: verr.msg})
		return
	}
	// One heavy action at a time. Concurrent requests are rejected rather than
	// queued, so a second tab gets a clear busy result instead of silently
	// starting another compression/decryption job.
	if !s.opMu.TryLock() {
		writeGUIJSON(w, http.StatusConflict, guiErrorResult{
			OK: false, Code: exitResource, Busy: true, ErrorKey: "status.busy",
			Message: "另一个操作正在进行，请稍后重试",
		})
		return
	}
	defer s.opMu.Unlock()

	args := guiRunArgs(req)
	var stdout, stderr bytes.Buffer
	var lensStdout, lensStderr *guiCappedBuffer
	var code int
	if req.Action == "lens" {
		// run() may produce a large result; only the first 4 MiB of stdout and
		// 1 MiB of stderr are retained for the HTTP response. The writer never
		// returns an error for discarded bytes.
		lensStdout = &guiCappedBuffer{limit: guiMaxLensStdout}
		lensStderr = &guiCappedBuffer{limit: guiMaxLensStderr}
		code = run(args, lensStdout, lensStderr)
	} else {
		code = run(args, &stdout, &stderr)
	}
	if code != 0 {
		msg := ""
		if req.Action == "lens" {
			msg = guiCappedOutput(lensStderr, "stderr")
		} else {
			msg = strings.TrimSpace(stderr.String())
			if len(msg) > guiMaxResponseOutput {
				msg = msg[:guiMaxResponseOutput] + "\n…"
			}
		}
		if msg == "" {
			msg = fmt.Sprintf("ctzip 以退出码 %d 结束（无诊断输出）", code)
		}
		writeGUIJSON(w, http.StatusOK, guiRunResult{
			OK: false, Code: code, Action: req.Action, Message: msg,
		})
		return
	}
	res := guiRunResult{OK: true, Code: 0, Action: req.Action}
	switch req.Action {
	case "lens":
		// stdout carries hits/listing/content; stderr may carry the max-hits
		// notice. The full result is shown only in the read-only result area.
		res.Output, res.OutputTruncated = guiLensOutputText(lensStdout, lensStderr)
	case "pack", "extract":
		res.Out = req.Out
		res.Output = guiCombineOutput(stdout.String(), stderr.String())
	case "export_portable":
		res.Out = req.OutZip
		res.Ctkey = req.OutZip[:len(req.OutZip)-len(".zip")] + ".ctkey"
		res.Output = guiCombineOutput(stdout.String(), stderr.String())
	case "unlock":
		if req.Reveal {
			key := strings.TrimSpace(stdout.String())
			if !guiKeyPattern.MatchString(key) {
				// Never echo stdout here: on this path it would contain the key.
				writeGUIJSON(w, http.StatusOK, guiRunResult{
					OK: false, Code: exitInternal, Action: req.Action,
					Message: "解锁成功但密钥输出格式异常，已拒绝向界面返回",
				})
				return
			}
			res.Key, res.Revealed = key, true
			// stdout is exactly the key and is intentionally withheld; only the
			// dedicated key field carries it. Any stderr diagnostics are safe.
			res.Output = guiCombineOutput("", stderr.String())
		} else {
			res.Output = guiCombineOutput(stdout.String(), stderr.String())
		}
	}
	writeGUIJSON(w, http.StatusOK, res)
}
