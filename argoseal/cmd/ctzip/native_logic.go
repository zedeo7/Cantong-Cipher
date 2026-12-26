package main

// Pure helpers behind the native Win32 UI. They deliberately contain no Walk
// or syscall imports so the normal untagged test suite can verify argument
// construction, validation, result handling and Bridge Key state lifetime.

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
)

const (
	nativeActionPack     = "pack"
	nativeActionExtract  = "extract"
	nativeActionExport   = "export_portable"
	nativeActionUnlock   = "unlock"
	nativeActionLens     = "lens"
	nativeBridgeModeDir  = 0
	nativeBridgeModeCtar = 1

	// nativeLensMode* are the three Lens modes offered by the native UI. They
	// map to --query/--list/--show respectively; mode-specific flags are only
	// emitted for the mode that uses them.
	nativeLensModeSearch = 0
	nativeLensModeList   = 1
	nativeLensModeRead   = 2

	// Lens output is read straight into memory for the result TextEdit. The
	// writers below keep that bounded independently of how much the CLI emits;
	// bytes beyond the limit are counted, discarded, and reported as a warning.
	nativeLensOutputLimit = 4 << 20
	nativeLensErrorLimit  = 1 << 20

	nativeLensDefaultMaxHits = "1000"
	// 0 means "no limit" in `ctzip lens --max-hits`; the UI still bounds the
	// captured result with nativeLensOutputLimit.
	nativeLensMaxHitsMin = 0
	nativeLensMaxHitsMax = 1000000
)

type nativeOptions struct {
	lang    string
	help    bool
	version bool
}

const nativeUsageText = "CTZIP " + ctzipVersion + " — 原生 Windows 桌面版\n\n" +
	"用法: CTZIP.exe [--lang zh|en]\n\n" +
	"双击 CTZIP.exe 即打开 Win32 原生窗口；它不启动浏览器、不创建临时配置目录，也不监听 HTTP 端口。\n" +
	"界面内可随时切换 中文 / English；语言选择不持久化保存。\n\n" +
	"Usage: CTZIP.exe [--lang zh|en]\n" +
	"Double-click CTZIP.exe for the native Win32 window. It starts no browser, creates no temporary profile\n" +
	"and listens on no HTTP port. Switch 中文 / English inside the window; the choice is not persisted.\n\n" +
	"命令行请使用 ctzip.exe --help / Use ctzip.exe --help for the command-line tool."

func parseNativeArgs(args []string) (nativeOptions, error) {
	opts := nativeOptions{lang: "zh"}
	p, err := parseFlags(args, map[string]flagSpec{"lang": {}, "version": {boolean: true}})
	if err != nil {
		return opts, err
	}
	opts.help = p.help
	opts.version = p.bools["version"]
	if opts.help || opts.version {
		return opts, nil
	}
	if len(p.positionals) != 0 {
		return opts, usageErr("CTZIP.exe 不接受位置参数（用法: CTZIP.exe [--lang zh|en]）")
	}
	if v, ok := p.one("lang"); ok {
		if v != "zh" && v != "en" {
			return opts, usageErr("无效 --lang %q（可选 zh 或 en）", v)
		}
		opts.lang = v
	}
	return opts, nil
}

type nativePackForm struct {
	SourceDir     string
	RecipientsRaw string
	Out           string
	ProfileIndex  int
}

type nativeExtractForm struct {
	Archive        string
	Out            string
	Vault          string
	PassphraseFile string
	PasswordFile   string
	MaxOutput      string
}

type nativeBridgeForm struct {
	InputMode      int
	SourceDir      string
	InputCtar      string
	RecipientsRaw  string
	Vault          string
	PassphraseFile string
	OutZip         string
}

type nativeUnlockForm struct {
	Ctkey          string
	Portable       string
	Vault          string
	PassphraseFile string
	Reveal         bool
}

// nativeLensForm is the complete input to `ctzip lens`. It deliberately has
// no free-form argv field: the query is the only user-controlled text and is
// always passed as the value of --query=, never as an executable option.
type nativeLensForm struct {
	Archive        string
	Vault          string
	PassphraseFile string
	Mode           int
	Query          string
	Path           string
	Regex          bool
	CaseSensitive  bool
	MaxHits        string
}

func nativeLensMaxHitsValid(raw string) bool {
	if raw == "" || len(raw) > 7 {
		return false
	}
	n := 0
	for _, r := range raw {
		if r < '0' || r > '9' {
			return false
		}
		n = n*10 + int(r-'0')
	}
	return n >= nativeLensMaxHitsMin && n <= nativeLensMaxHitsMax
}

// nativeLensArgs builds the argv for `ctzip lens` for the chosen mode.
// Irrelevant mode fields are ignored (and therefore never reach argv), the
// archive is the single positional argument after "--", and option values
// that can begin with "-" are attached with "=" rather than passed as a
// separate argv element.
func nativeLensArgs(f nativeLensForm) ([]string, string) {
	if strings.TrimSpace(f.Archive) == "" {
		return nil, "err.lens.archive.required"
	}
	if !strings.HasSuffix(strings.ToLower(strings.TrimSpace(f.Archive)), ".ctar") {
		return nil, "err.lens.archive.ext"
	}
	if strings.TrimSpace(f.Vault) == "" {
		return nil, "err.lens.vault.required"
	}
	if strings.TrimSpace(f.PassphraseFile) == "" {
		return nil, "err.lens.pass.required"
	}
	args := []string{"lens", "--vault=" + f.Vault, "--passphrase-file=" + f.PassphraseFile}
	switch f.Mode {
	case nativeLensModeSearch:
		if strings.TrimSpace(f.Query) == "" {
			return nil, "err.lens.query.required"
		}
		if f.MaxHits != "" && !nativeLensMaxHitsValid(f.MaxHits) {
			return nil, "err.lens.maxhits"
		}
		args = append(args, "--query="+f.Query)
		if f.Regex {
			args = append(args, "--regex")
		}
		if f.CaseSensitive {
			args = append(args, "--case-sensitive")
		}
		if f.MaxHits != "" {
			args = append(args, "--max-hits="+f.MaxHits)
		}
	case nativeLensModeList:
		args = append(args, "--list")
	case nativeLensModeRead:
		if strings.TrimSpace(f.Path) == "" {
			return nil, "err.lens.path.required"
		}
		args = append(args, "--show="+f.Path)
	default:
		return nil, "err.lens.mode"
	}
	args = append(args, "--", f.Archive)
	return args, ""
}

func nativeRecipients(raw string) []string {
	lines := strings.FieldsFunc(raw, func(r rune) bool { return r == '\n' || r == '\r' })
	out := make([]string, 0, len(lines))
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line != "" {
			out = append(out, line)
		}
	}
	return out
}

func nativeProfileName(index int) string {
	switch index {
	case 0:
		return "fast"
	case 2:
		return "max"
	default:
		return "balanced"
	}
}

func nativePackArgs(f nativePackForm) ([]string, string) {
	if f.SourceDir == "" {
		return nil, "err.pack.src.required"
	}
	to := nativeRecipients(f.RecipientsRaw)
	if len(to) == 0 {
		return nil, "err.pack.recipients"
	}
	if len(to) > guiMaxRecipients {
		return nil, "err.too.many.recipients"
	}
	if f.Out == "" {
		return nil, "err.pack.out.required"
	}
	if !strings.HasSuffix(strings.ToLower(f.Out), ".ctar") {
		return nil, "err.pack.out.ext"
	}
	args := []string{"pack"}
	for _, path := range to {
		args = append(args, "--to="+path)
	}
	args = append(args, "--output="+f.Out, "--profile="+nativeProfileName(f.ProfileIndex), "--", f.SourceDir)
	return args, ""
}

func nativeExtractArgs(f nativeExtractForm) ([]string, string) {
	if f.Archive == "" {
		return nil, "err.extract.archive.required"
	}
	if f.Out == "" {
		return nil, "err.extract.out.required"
	}
	if strings.HasSuffix(strings.ToLower(f.Archive), ".ctar") {
		if f.Vault == "" {
			return nil, "err.extract.vault.required"
		}
		if f.PassphraseFile == "" {
			return nil, "err.extract.passphrase.required"
		}
	} else if f.Vault != "" && f.PassphraseFile == "" {
		return nil, "err.extract.passphrase.required"
	}
	args := []string{"extract", "--input=" + f.Archive, "--output=" + f.Out}
	if f.Vault != "" {
		args = append(args, "--vault="+f.Vault)
	}
	if f.PassphraseFile != "" {
		args = append(args, "--passphrase-file="+f.PassphraseFile)
	}
	if f.PasswordFile != "" {
		args = append(args, "--password-file="+f.PasswordFile)
	}
	if f.MaxOutput != "" {
		args = append(args, "--max-output="+f.MaxOutput)
	}
	return args, ""
}

func nativeBridgeArgs(f nativeBridgeForm) ([]string, string) {
	if f.OutZip == "" {
		return nil, "err.bridge.out.required"
	}
	if !strings.HasSuffix(strings.ToLower(f.OutZip), ".zip") {
		return nil, "err.bridge.out.zip"
	}
	to := nativeRecipients(f.RecipientsRaw)
	if len(to) == 0 {
		return nil, "err.bridge.recipients"
	}
	if len(to) > guiMaxRecipients {
		return nil, "err.too.many.recipients"
	}
	args := []string{"export-portable"}
	if f.InputMode == nativeBridgeModeCtar {
		if f.InputCtar == "" {
			return nil, "err.bridge.ctar.required"
		}
		if f.Vault == "" {
			return nil, "err.bridge.vault.required"
		}
		if f.PassphraseFile == "" {
			return nil, "err.bridge.passphrase.required"
		}
		args = append(args, "--input="+f.InputCtar)
	} else if f.SourceDir == "" {
		return nil, "err.bridge.source.required"
	}
	args = append(args, "--output="+f.OutZip)
	for _, path := range to {
		args = append(args, "--to="+path)
	}
	if f.InputMode == nativeBridgeModeCtar {
		args = append(args, "--vault="+f.Vault, "--passphrase-file="+f.PassphraseFile)
	} else {
		args = append(args, "--", f.SourceDir)
	}
	return args, ""
}

func nativeUnlockArgs(f nativeUnlockForm) ([]string, string) {
	if f.Ctkey == "" {
		return nil, "err.key.ctkey.required"
	}
	if f.Vault == "" {
		return nil, "err.key.vault.required"
	}
	if f.PassphraseFile == "" {
		return nil, "err.key.pass.required"
	}
	args := []string{"key-unlock", "--input=" + f.Ctkey, "--vault=" + f.Vault}
	if f.Portable != "" {
		args = append(args, "--portable="+f.Portable)
	}
	args = append(args, "--passphrase-file="+f.PassphraseFile)
	if f.Reveal {
		args = append(args, "--reveal")
	} else {
		args = append(args, "--verify-only")
	}
	return args, ""
}

func nativeValidBridgeKey(s string) bool {
	return guiKeyPattern.MatchString(s)
}

type nativeResult struct {
	OK       bool
	Code     int
	Action   string
	Message  string
	Output   string
	Key      string
	Revealed bool
	ErrorKey string
}

// nativeBuildResult maps run()'s stdout/stderr/exit code into UI-facing data.
// On unlock --reveal, stdout is ONLY accepted when it is exactly one valid
// 64-character lowercase hex key; it is never copied into Output. Anything
// malformed is withheld rather than echoed.
func nativeBuildResult(action string, code int, stdout, stderr string, reveal bool) nativeResult {
	res := nativeResult{Code: code, Action: action}
	if code != 0 {
		msg := strings.TrimSpace(stderr)
		if msg == "" {
			res.ErrorKey = "status.noOutputFmt"
			return res
		}
		res.Message = guiCombineOutput("", msg)
		res.Output = res.Message
		return res
	}
	res.OK = true
	switch action {
	case nativeActionPack, nativeActionExtract, nativeActionExport:
		res.Output = guiCombineOutput(stdout, stderr)
	case nativeActionUnlock:
		if reveal {
			key := strings.TrimSpace(stdout)
			if !nativeValidBridgeKey(key) {
				res.OK = false
				res.Code = exitInternal
				res.ErrorKey = "err.key.format"
				return res
			}
			res.Key = key
			res.Revealed = true
			res.Output = guiCombineOutput("", stderr)
		} else {
			res.Output = guiCombineOutput(stdout, stderr)
		}
	}
	return res
}

// nativeCappedBuffer is an io.Writer that retains at most limit bytes and
// silently counts/discards everything past the limit. It always reports the
// full write as accepted so run()/fmt.Fprint never sees a short write (which
// could turn a successfully truncated result into an I/O failure).
type nativeCappedBuffer struct {
	buf     bytes.Buffer
	limit   int
	dropped int64
}

func newNativeCappedBuffer(limit int) *nativeCappedBuffer {
	if limit < 0 {
		limit = 0
	}
	return &nativeCappedBuffer{limit: limit}
}

func (b *nativeCappedBuffer) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	room := b.limit - b.buf.Len()
	if room <= 0 {
		b.dropped += int64(len(p))
		return len(p), nil
	}
	if len(p) <= room {
		_, _ = b.buf.Write(p)
		return len(p), nil
	}
	_, _ = b.buf.Write(p[:room])
	b.dropped += int64(len(p) - room)
	return len(p), nil
}

func (b *nativeCappedBuffer) String() string  { return b.buf.String() }
func (b *nativeCappedBuffer) Truncated() bool { return b.dropped > 0 }
func (b *nativeCappedBuffer) Dropped() int64  { return b.dropped }

func nativeFormatByteCount(n int64) string {
	switch {
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MiB", float64(n)/float64(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%.1f KiB", float64(n)/float64(1<<10))
	default:
		return fmt.Sprintf("%d B", n)
	}
}

func nativeLensTruncationNotice(stdoutDropped, stderrDropped int64, lang string) string {
	text := nativeStrings(lang)
	var parts []string
	if stdoutDropped > 0 {
		parts = append(parts, fmt.Sprintf(text["lens.truncatedStdoutFmt"], nativeFormatByteCount(nativeLensOutputLimit), stdoutDropped))
	}
	if stderrDropped > 0 {
		parts = append(parts, fmt.Sprintf(text["lens.truncatedStderrFmt"], nativeFormatByteCount(nativeLensErrorLimit), stderrDropped))
	}
	return strings.Join(parts, "\r\n")
}

// nativeLensBuildResult turns the captured Lens streams into the text shown
// in the result box. Success shows stdout (plus any stderr diagnostics);
// failure shows the exit code and stderr. Truncation is always surfaced.
// Only the command output is used: the passphrase file contents are never
// read, copied, or echoed here.
func nativeLensBuildResult(code int, stdout, stderr string, stdoutDropped, stderrDropped int64, lang string) nativeResult {
	text := nativeStrings(lang)
	res := nativeResult{Code: code, Action: nativeActionLens}
	warning := nativeLensTruncationNotice(stdoutDropped, stderrDropped, lang)
	if code != 0 {
		msg := strings.TrimSpace(stderr)
		if msg == "" {
			msg = fmt.Sprintf(text["lens.noDiagFmt"], code)
		}
		body := fmt.Sprintf(text["lens.failureFmt"], code, msg)
		if out := strings.TrimSpace(stdout); out != "" {
			body += "\n\n" + out
		}
		if warning != "" {
			body += "\n\n" + warning
		}
		res.Message = body
		res.Output = body
		return res
	}
	res.OK = true
	body := strings.TrimSpace(stdout)
	if e := strings.TrimSpace(stderr); e != "" {
		if body != "" {
			body += "\n" + e
		} else {
			body = e
		}
	}
	if body == "" {
		body = text["lens.empty"]
	}
	if warning != "" {
		body += "\n\n" + warning
	}
	res.Output = body
	return res
}

// nativeKeyState models the Bridge Key lifetime separately from widgets so
// tests can prove that tab switches/edits/clear invalidate pending results.
type nativeKeyState struct {
	value string
	epoch uint64
}

func (k *nativeKeyState) Clear() {
	k.value = ""
	k.epoch++
}

func (k *nativeKeyState) Epoch() uint64 { return k.epoch }

func (k *nativeKeyState) Accept(epoch uint64, candidate string, reveal, onKeyTab bool) bool {
	if !reveal || !onKeyTab || epoch != k.epoch || !nativeValidBridgeKey(candidate) {
		return false
	}
	k.value = candidate
	return true
}

func nativeEnsureExtension(path, ext string) string {
	if path == "" {
		return path
	}
	lower := strings.ToLower(path)
	if strings.HasSuffix(lower, strings.ToLower(ext)) {
		return path
	}
	return path + ext
}

// nativeEscapeMenuText escapes '&' for Win32 static/tab/button captions, where
// a single ampersand marks an accelerator and is not displayed.
func nativeEscapeMenuText(s string) string {
	return strings.ReplaceAll(s, "&", "&&")
}

func nativeEnsurePortableZip(path string) string {
	if path == "" {
		return path
	}
	if strings.HasSuffix(strings.ToLower(path), ".zip") {
		return path
	}
	return path + ".portable.zip"
}

func nativeFileFilter(lang, kind string) string {
	en := lang == "en"
	var caption string
	var patterns string
	switch kind {
	case "archive":
		patterns = "*.ctar;*.zip;*.tar;*.7z;*.rar"
		if en {
			caption = "Archives"
		} else {
			caption = "归档文件"
		}
	case "ctar":
		patterns = "*.ctar"
		if en {
			caption = "CTZIP archives"
		} else {
			caption = "CTZIP 归档"
		}
	case "zip":
		patterns = "*.zip"
		if en {
			caption = "ZIP archives"
		} else {
			caption = "ZIP 归档"
		}
	case "ctkey":
		patterns = "*.ctkey"
		if en {
			caption = "Bridge Key capsules"
		} else {
			caption = "Bridge Key 胶囊"
		}
	case "key":
		patterns = "*.json"
		if en {
			caption = "Public key files"
		} else {
			caption = "收件人公钥文件"
		}
	default:
		patterns = "*.*"
		if en {
			caption = "All files"
		} else {
			caption = "所有文件"
		}
	}
	allFiles := "All files (*.*)|*.*"
	if !en {
		allFiles = "所有文件 (*.*)|*.*"
	}
	return caption + " (" + patterns + ")|" + patterns + "|" + allFiles
}

func nativeNoOutputMessage(code int) string {
	return fmt.Sprintf("ctzip 以退出码 %d 结束（无诊断输出）", code)
}

func nativeExitCode(err error) int {
	var ce *cliError
	if errors.As(err, &ce) {
		return ce.code
	}
	return exitInternal
}
