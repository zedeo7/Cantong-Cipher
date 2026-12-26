package main

// ctzip lens reads text from an encrypted native .ctar without extracting it.
//
// The pipeline is entirely in memory:
//
//	archive -> argoseal.A2Open -> io.Pipe -> CTP1 -> budgetReader -> xz (SingleStream)
//	        -> tar.Reader -> line decoder -> in-memory results
//
// No archive member is ever written to disk, no extraction directory exists and
// no external program is invoked. Results are held in memory and are written to
// stdout only after the tar end marker, the xz SingleStream end and the A2
// Footer/EOF have all been verified.

import (
	"archive/tar"
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"

	"argoseal"
	"argoseal/internal/cantong"

	"golang.org/x/text/cases"
	"golang.org/x/text/encoding/simplifiedchinese"
	"golang.org/x/text/unicode/norm"
)

const (
	lensDefaultMaxHits      = 1000
	lensMaxHitsLimit        = 1000000
	lensDefaultMaxLineBytes = 1 << 20
	lensMaxLineBytesLimit   = 64 << 20
	lensDefaultMaxShowBytes = 8 << 20
	lensMaxShowBytesLimit   = 1 << 30
	lensLineTruncatedMarker = " …[line truncated]"
)

// lensDefaultExtensions is the exact default text-extension set. Matching is
// ASCII case-insensitive on the final suffix of the archive member name.
var lensDefaultExtensions = []string{
	".txt", ".text", ".md", ".markdown", ".rst", ".adoc", ".org", ".tex",
	".bib", ".ris", ".nbib", ".csv", ".tsv", ".json", ".jsonl", ".yaml",
	".yml", ".xml", ".html", ".htm", ".log", ".ini", ".toml",
}

type lensOptions struct {
	archive       string
	vault         string
	passFile      string
	passGiven     bool
	mode          string // query | list | show
	query         string
	regex         bool
	caseSensitive bool

	exts    map[string]bool
	allText bool

	encoding string // auto | utf-8 | gb18030

	maxHits      int
	maxLineBytes int
	maxShowBytes int64
	maxOutput    uint64
	showRaw      string
	showTarget   string
	json         bool
}

type lensHit struct {
	Path          string `json:"path"`
	Line          int    `json:"line"`
	Text          string `json:"text"`
	LineTruncated bool   `json:"line_truncated"`
}

type lensListed struct {
	Path string `json:"path"`
	Size int64  `json:"size"`
}

type lensResult struct {
	filesScanned    int
	textFiles       int
	filesMatched    int
	hits            []lensHit
	hitsTruncated   bool
	anyLineTruncate bool
	files           []lensListed

	showFound   bool
	showPath    string
	showContent []byte
}

// Separate structs per mode keep every field present and predictable: empty
// hit/list arrays encode as [] and show content may legitimately be "".
type lensQueryJSON struct {
	Archive       string    `json:"archive"`
	Mode          string    `json:"mode"`
	Query         string    `json:"query"`
	Regex         bool      `json:"regex"`
	CaseSensitive bool      `json:"case_sensitive"`
	Encoding      string    `json:"encoding"`
	FilesScanned  int       `json:"files_scanned"`
	TextFiles     int       `json:"text_files"`
	FilesMatched  int       `json:"files_matched"`
	Hits          []lensHit `json:"hits"`
	HitsTruncated bool      `json:"hits_truncated"`
	Truncated     bool      `json:"truncated"`
}

type lensListJSON struct {
	Archive      string       `json:"archive"`
	Mode         string       `json:"mode"`
	Encoding     string       `json:"encoding"`
	FilesScanned int          `json:"files_scanned"`
	TextFiles    int          `json:"text_files"`
	Files        []lensListed `json:"files"`
}

type lensShowJSON struct {
	Archive  string `json:"archive"`
	Mode     string `json:"mode"`
	Path     string `json:"path"`
	Size     int    `json:"size"`
	Encoding string `json:"encoding"`
	Content  string `json:"content"`
}

func cmdLens(args []string, stdout, stderr io.Writer) error {
	var re *regexp.Regexp
	var foldedQuery string
	opt, err := lensParseArgs(args, stdout, &re, &foldedQuery)
	if err != nil || opt == nil {
		return err
	}

	if err := cantong.CheckRegularSource(opt.archive, "输入归档"); err != nil {
		return err
	}
	if err := cantong.CheckRegularSource(opt.vault, "Vault"); err != nil {
		return err
	}
	src, err := os.Open(opt.archive)
	if err != nil {
		return ioErr("无法打开输入归档")
	}
	defer src.Close()

	// Inspect parses only the unauthenticated A2 Header. It rejects non-native
	// structures, A2-X (suite 5) and payload_kind != 1 before spending an
	// Argon2id unlock or decoding anything. A2Open below authenticates all data.
	hdr, err := argoseal.A2Inspect(src, nil)
	if err != nil {
		return err
	}
	if hdr.Suite != argoseal.A2SuiteStable || hdr.PayloadKind != 1 || hdr.TransformID != 0 || hdr.Version != argoseal.A2Version {
		return wrappedUnsupported("ctzip lens 仅接受 A2-S (suite=4, transform=0) 的 payload_kind=1 原生 .ctar；此归档 suite=%d payload_kind=%d transform=%d",
			hdr.Suite, hdr.PayloadKind, hdr.TransformID)
	}
	if _, err := src.Seek(0, io.SeekStart); err != nil {
		return ioErr("无法重新定位输入归档")
	}

	vault, err := cantong.OpenVaultFile(opt.vault, opt.passFile, opt.passGiven, stderr)
	if err != nil {
		return err
	}
	defer vault.Close()

	res, err := lensDecodeArchive(src, vault, opt, re, foldedQuery)
	if err != nil {
		return err
	}
	return lensWriteOutput(stdout, stderr, opt, res)
}

// lensParseArgs validates all syntax and option combinations before any file
// or credential is touched. Returning (nil, nil) means help was printed.
func lensParseArgs(args []string, stdout io.Writer, reOut **regexp.Regexp, foldedOut *string) (*lensOptions, error) {
	p, err := parseFlags(args, map[string]flagSpec{
		"input": {}, "vault": {}, "passphrase-file": {},
		"query": {}, "regex": {boolean: true}, "case-sensitive": {boolean: true},
		"list": {boolean: true}, "show": {}, "json": {boolean: true},
		"extensions": {}, "ext": {}, "all-text": {boolean: true},
		"encoding": {}, "max-hits": {}, "max-line-bytes": {},
		"max-show-bytes": {}, "max-output": {},
	})
	if err != nil {
		return nil, err
	}
	if p.help {
		fmt.Fprint(stdout, commandHelp["lens"])
		return nil, nil
	}

	archive, err := oneInput(p, "输入归档路径")
	if err != nil {
		return nil, err
	}
	vault, hasVault := p.one("vault")
	if !hasVault {
		return nil, usageErr("ctzip lens 必须提供 --vault VAULT")
	}
	passFile, passGiven := p.one("passphrase-file")

	query, hasQuery := p.one("query")
	showRaw, hasShow := p.one("show")
	list := p.bools["list"]
	modes := 0
	if hasQuery {
		modes++
	}
	if list {
		modes++
	}
	if hasShow {
		modes++
	}
	if modes != 1 {
		return nil, usageErr("lens 必须且只能选择一种模式：--query TEXT、--list 或 --show PATH")
	}
	mode := "query"
	if list {
		mode = "list"
	} else if hasShow {
		mode = "show"
	}
	if p.bools["regex"] && mode != "query" {
		return nil, usageErr("--regex 只能与 --query 一起使用")
	}
	if p.bools["case-sensitive"] && mode != "query" {
		return nil, usageErr("--case-sensitive 只能与 --query 一起使用")
	}
	_, hasMaxHits := p.one("max-hits")
	if hasMaxHits && mode != "query" {
		return nil, usageErr("--max-hits 只能与 --query 一起使用")
	}
	_, hasMaxShow := p.one("max-show-bytes")
	if hasMaxShow && mode != "show" {
		return nil, usageErr("--max-show-bytes 只能与 --show 一起使用")
	}

	opt := &lensOptions{
		archive: archive, vault: vault, passFile: passFile, passGiven: passGiven,
		mode: mode, query: query, regex: p.bools["regex"], caseSensitive: p.bools["case-sensitive"],
		allText: p.bools["all-text"], encoding: "auto", json: p.bools["json"],
		maxHits: lensDefaultMaxHits, maxLineBytes: lensDefaultMaxLineBytes,
		maxShowBytes: lensDefaultMaxShowBytes, showRaw: showRaw,
	}

	if s, ok := p.one("encoding"); ok {
		switch strings.ToLower(s) {
		case "auto":
			opt.encoding = "auto"
		case "utf-8":
			opt.encoding = "utf-8"
		case "gb18030":
			opt.encoding = "gb18030"
		default:
			return nil, usageErr("无效 --encoding %q（可选 auto/utf-8/gb18030）", s)
		}
	}
	_, hasExt := p.one("extensions")
	_, hasExtShort := p.one("ext")
	if hasExt && hasExtShort {
		return nil, usageErr("--extensions 与 --ext 是同一选项的别名，不能同时使用")
	}
	if opt.allText && (hasExt || hasExtShort) {
		return nil, usageErr("--all-text 不能与 --extensions/--ext 同时使用")
	}
	exts, err := lensParseExtensions(p)
	if err != nil {
		return nil, err
	}
	if exts != nil {
		opt.exts = exts
	} else {
		opt.exts = make(map[string]bool, len(lensDefaultExtensions))
		for _, e := range lensDefaultExtensions {
			opt.exts[e] = true
		}
	}

	if s, ok := p.one("max-hits"); ok {
		n, aerr := strconv.Atoi(s)
		if aerr != nil || n < 0 || n > lensMaxHitsLimit {
			return nil, usageErr("无效 --max-hits %q（需要 0..%d；0 表示不限制）", s, lensMaxHitsLimit)
		}
		opt.maxHits = n
	}
	lineBytes, err := lensParseByteLimit(p, "max-line-bytes", lensDefaultMaxLineBytes, lensMaxLineBytesLimit)
	if err != nil {
		return nil, err
	}
	opt.maxLineBytes = int(lineBytes)
	showBytes, err := lensParseByteLimit(p, "max-show-bytes", lensDefaultMaxShowBytes, lensMaxShowBytesLimit)
	if err != nil {
		return nil, err
	}
	opt.maxShowBytes = int64(showBytes)
	maxOutput, err := parseMaxOutput(p)
	if err != nil {
		return nil, err
	}
	opt.maxOutput = maxOutput

	if opt.mode == "query" && opt.regex {
		pattern := opt.query
		if !opt.caseSensitive {
			pattern = "(?i)" + pattern
		}
		re, cerr := regexp.Compile(pattern)
		if cerr != nil {
			return nil, usageErr("无效的 --query 正则表达式: %v", cerr)
		}
		*reOut = re
	}
	if opt.mode == "query" && !opt.regex && !opt.caseSensitive {
		*foldedOut = cases.Fold().String(opt.query)
	}
	if opt.mode == "show" {
		opt.showTarget = lensNormalizeShowPath(opt.showRaw)
	}
	return opt, nil
}

func lensParseByteLimit(p *parsedArgs, name string, def, max uint64) (uint64, error) {
	s, ok := p.one(name)
	if !ok {
		return def, nil
	}
	n, err := cantong.ParseByteSize(s)
	if err != nil {
		return 0, usageErr("无效 --%s %q（需要正的字节数，可带 K/M/G/T 后缀）", name, s)
	}
	if n > max {
		return 0, usageErr("--%s 最大为 %d 字节", name, max)
	}
	return n, nil
}

func lensParseExtensions(p *parsedArgs) (map[string]bool, error) {
	s, ok := p.one("extensions")
	if !ok {
		s, ok = p.one("ext")
	}
	if !ok {
		return nil, nil
	}
	exts := make(map[string]bool)
	for _, part := range strings.Split(s, ",") {
		e := strings.ToLower(strings.TrimSpace(part))
		if e == "" {
			return nil, usageErr("--extensions 含空扩展名")
		}
		if strings.ContainsAny(e, "*?/\\\x00") {
			return nil, usageErr("--extensions 含无效通配符、路径分隔符或 NUL: %q", part)
		}
		if !strings.HasPrefix(e, ".") {
			e = "." + e
		}
		if len(e) < 2 || e == "." || len(e) > 64 {
			return nil, usageErr("--extensions 含无效扩展名 %q", part)
		}
		exts[e] = true
	}
	if len(exts) == 0 {
		return nil, usageErr("--extensions 至少需要一个扩展名")
	}
	return exts, nil
}

// lensNormalizeShowPath turns a user-supplied member selector into the archive
// namespace spelling. It is never passed to os.Open or any filesystem call.
func lensNormalizeShowPath(s string) string {
	s = strings.ReplaceAll(s, "\\", "/")
	s = norm.NFC.String(s)
	return path.Clean(s)
}

func lensIsTextCandidate(name string, opt *lensOptions) bool {
	if opt.allText {
		return true
	}
	return opt.exts[strings.ToLower(path.Ext(name))]
}

func lensLineMatches(text string, opt *lensOptions, re *regexp.Regexp, foldedQuery string) bool {
	if opt.regex {
		return re.MatchString(text)
	}
	if opt.caseSensitive {
		return strings.Contains(text, opt.query)
	}
	return strings.Contains(cases.Fold().String(text), foldedQuery)
}

func lensDecodeArchive(src io.Reader, vault *argoseal.Vault, opt *lensOptions, re *regexp.Regexp, foldedQuery string) (*lensResult, error) {
	pr, pw := io.Pipe()
	decDone := make(chan error, 1)
	go func() {
		// The opaque A2 payload is the CTP1 header plus the xz/raw tar bytes.
		// Its independent limit mirrors unpackStream. The decompressed tar
		// budget is enforced on the read side by cantong.OpenLensStream.
		a2Limit := opt.maxOutput
		if a2Limit > ^uint64(0)-uint64(10) {
			a2Limit = ^uint64(0)
		} else {
			a2Limit += uint64(10)
		}
		_, derr := argoseal.A2Open(pw, src, vault, &argoseal.A2OpenOptions{MaxOutputBytes: a2Limit})
		if derr != nil {
			_ = pw.CloseWithError(derr)
		} else {
			_ = pw.Close()
		}
		decDone <- derr
	}()

	res, streamErr := lensScanTar(pr, opt, re, foldedQuery)
	if streamErr != nil {
		// Never close the read side early: A2Open's io.Copy error path drops
		// the Close/Footer authentication error. Draining lets A2Open finish
		// its normal Footer validation path so authentication failures win.
		_, _ = io.Copy(io.Discard, pr)
	}
	_ = pr.Close()
	decErr := <-decDone
	if err := lensCombineErrors(streamErr, decErr); err != nil {
		return nil, err
	}
	if res == nil {
		return nil, &cliError{code: exitInternal, kind: "内部错误", msg: "lens 扫描没有返回结果"}
	}
	return res, nil
}

// lensCombineErrors mirrors combineUnpackErrors: a Footer/tag authentication
// failure always wins over an inner xz/tar symptom, policy rejections remain
// primary, and otherwise a non-nil A2Open result wins.
func lensCombineErrors(streamErr, decErr error) error {
	if errors.Is(decErr, argoseal.ErrAuthentication) {
		return decErr
	}
	if streamErr != nil {
		if errors.Is(streamErr, argoseal.ErrUnsafeArchive) ||
			errors.Is(streamErr, argoseal.ErrArchiveCollision) ||
			errors.Is(streamErr, argoseal.ErrDestinationExists) {
			return streamErr
		}
		var ce *cliError
		if errors.As(streamErr, &ce) {
			return streamErr
		}
	}
	if decErr != nil {
		return decErr
	}
	return streamErr
}

func lensScanTar(r io.Reader, opt *lensOptions, re *regexp.Regexp, foldedQuery string) (*lensResult, error) {
	stream, err := cantong.OpenLensStream(r, opt.maxOutput)
	if err != nil {
		return nil, err
	}
	tr := tar.NewReader(stream)
	tracker := cantong.NewLensNameTracker()
	res := &lensResult{hits: []lensHit{}, files: []lensListed{}}
	var entries uint64

	for {
		th, nerr := tr.Next()
		if nerr == io.EOF {
			break
		}
		if nerr != nil {
			return nil, cantong.LensClassifyTarReadError(nerr)
		}
		entries++
		if entries > cantong.LensMaxTarEntries {
			return nil, fmt.Errorf("%w: tar 条目数超过上限 %d", argoseal.ErrResourceLimit, cantong.LensMaxTarEntries)
		}
		isDir, herr := cantong.LensTarEntryKind(th)
		if herr != nil {
			return nil, herr
		}
		name, aerr := tracker.Add(th.Name, isDir)
		if aerr != nil {
			return nil, aerr
		}
		if isDir {
			continue
		}

		if opt.mode == "show" {
			if name != opt.showTarget || !lensIsTextCandidate(name, opt) {
				if derr := lensDrainEntry(tr, th.Size, name); derr != nil {
					return nil, derr
				}
				continue
			}
			if th.Size > opt.maxShowBytes {
				return nil, resourceErr("文本成员 %s 超过 --max-show-bytes %d 字节（已读取 %d 字节声明大小）", name, opt.maxShowBytes, th.Size)
			}
			var content []byte
			accepted, serr := lensScanLines(tr, th.Size, opt.encoding, int(opt.maxShowBytes), func(ln lensLine) error {
				content = append(content, ln.Text...)
				if ln.CRLF {
					content = append(content, '\r', '\n')
				} else if ln.LF {
					content = append(content, '\n')
				}
				if int64(len(content)) > opt.maxShowBytes {
					return resourceErr("文本成员 %s 解码后的 UTF-8 内容超过 --max-show-bytes %d 字节", name, opt.maxShowBytes)
				}
				return nil
			})
			if serr != nil {
				return nil, serr
			}
			if !accepted {
				// Not a decodable text member; keep scanning so the archive is
				// still fully authenticated before the not-found error.
				continue
			}
			res.showFound = true
			res.showPath = name
			res.showContent = content
			res.filesScanned = 1
			res.textFiles = 1
			continue
		}

		if !lensIsTextCandidate(name, opt) {
			if derr := lensDrainEntry(tr, th.Size, name); derr != nil {
				return nil, derr
			}
			continue
		}

		res.filesScanned++
		fileHitStart := len(res.hits)
		prevHitsTruncated := res.hitsTruncated
		prevAnyLineTruncated := res.anyLineTruncate
		fileMatched := false
		accepted, serr := lensScanLines(tr, th.Size, opt.encoding, opt.maxLineBytes, func(ln lensLine) error {
			if opt.mode != "query" {
				return nil
			}
			// Hits are single physical lines: remove CR (CRLF's trailing CR
			// is already gone; any remaining CR is not shown as a separator).
			text := string(bytes.ReplaceAll(ln.Text, []byte("\r"), nil))
			if !lensLineMatches(text, opt, re, foldedQuery) {
				return nil
			}
			fileMatched = true
			if opt.maxHits == 0 || len(res.hits) < opt.maxHits {
				res.hits = append(res.hits, lensHit{Path: name, Line: ln.Number, Text: text, LineTruncated: ln.Truncated})
				if ln.Truncated {
					res.anyLineTruncate = true
				}
			} else {
				// The limit is reached, but continue scanning and validating
				// the whole archive; only the retained output is truncated.
				res.hitsTruncated = true
			}
			return nil
		})
		if serr != nil {
			return nil, serr
		}
		if !accepted {
			// A file that later proves binary/non-decodable is skipped as a
			// whole; none of its provisional hits or list entries survive.
			res.hits = res.hits[:fileHitStart]
			res.hitsTruncated = prevHitsTruncated
			res.anyLineTruncate = prevAnyLineTruncated
			continue
		}
		res.textFiles++
		if opt.mode == "query" {
			if fileMatched {
				res.filesMatched++
			}
		} else {
			res.files = append(res.files, lensListed{Path: name, Size: th.Size})
		}
	}

	// tar.Reader has seen the end-of-archive marker. Finish drains the decoder
	// to EOF: xz footer/CRC64 + SingleStream (or raw-tar exact end).
	if ferr := stream.Finish(); ferr != nil {
		return nil, ferr
	}
	if opt.mode == "show" && !res.showFound {
		return nil, formatErr("归档中未找到可读文本成员 %s", opt.showRaw)
	}
	return res, nil
}

func lensDrainEntry(tr io.Reader, size int64, name string) error {
	if size == 0 {
		return nil
	}
	n, err := io.CopyN(io.Discard, tr, size)
	if err != nil {
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return formatErr("tar 条目 %s 短于其声明大小", name)
		}
		return cantong.LensClassifyTarReadError(err)
	}
	if n != size {
		return formatErr("tar 条目 %s 短于其声明大小", name)
	}
	return nil
}

// lensCountReader counts bytes delivered before bufio prefetches them, so a
// short tar entry is detected even when the line scanner exits early.
type lensCountReader struct {
	r io.Reader
	n int64
}

func (c *lensCountReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

type lensLineTerm struct {
	crlf bool // the raw line ended with CRLF (CR was removed from Text)
	lf   bool // the raw line ended with LF
}

type lensLine struct {
	Number    int
	Text      []byte
	Truncated bool
	CRLF      bool
	LF        bool
}

// lensScanLines consumes exactly size bytes through br and calls fn for each
// decoded text line. It returns accepted=false (and nil error) when any line
// is invalid for the selected encoding or looks binary. In that case the rest
// of the entry is still drained through the same buffered reader so tar
// framing and the decompressed-byte budget stay correct.
func lensScanLines(rd io.Reader, size int64, enc string, maxLine int, fn func(lensLine) error) (bool, error) {
	cr := &lensCountReader{r: rd}
	br := bufio.NewReaderSize(cr, 64<<10)
	first := true
	lineNo := 0
	// Three extra bytes let a UTF-8 BOM fit even when maxLine is tiny; the
	// BOM is stripped before the final maxLine truncation is applied.
	scanLimit := maxLine + 3

	for {
		raw, truncated, term, rerr := lensReadLine(br, scanLimit)
		if rerr == io.EOF {
			if cr.n != size {
				return false, formatErr("tar 条目数据短于其声明大小")
			}
			return true, nil
		}
		if rerr != nil {
			return false, cantong.LensClassifyTarReadError(rerr)
		}
		if first {
			first = false
			if (enc == "auto" || enc == "utf-8") && bytes.HasPrefix(raw, []byte{0xEF, 0xBB, 0xBF}) {
				raw = raw[3:]
			}
		}
		if len(raw) > maxLine {
			raw = raw[:maxLine]
			truncated = true
		}
		if truncated && (enc == "auto" || enc == "utf-8") && !utf8.Valid(raw) {
			// Truncation is byte-based. Avoid turning a long valid UTF-8 line
			// into invalid UTF-8 (and then into a spurious GB18030 fallback or
			// a skipped file) merely because a multi-byte rune straddled the
			// limit: drop at most one incomplete trailing rune.
			for k := 1; k <= 3 && k < len(raw); k++ {
				if utf8.Valid(raw[:len(raw)-k]) {
					raw = raw[:len(raw)-k]
					break
				}
			}
		}
		text, ok := lensDecodeLine(raw, enc)
		if !ok || lensHasBinaryControl(text) {
			if _, derr := io.Copy(io.Discard, br); derr != nil {
				return false, cantong.LensClassifyTarReadError(derr)
			}
			if cr.n != size {
				return false, formatErr("tar 条目数据短于其声明大小")
			}
			return false, nil
		}
		lineNo++
		if fn != nil {
			if ferr := fn(lensLine{Number: lineNo, Text: text, Truncated: truncated, CRLF: term.crlf, LF: term.lf}); ferr != nil {
				return false, ferr
			}
		}
	}
}

// lensReadLine returns one LF-delimited line, bounded to limit+1 bytes in
// memory. A line longer than limit is consumed to its end but only its first
// limit bytes are kept and truncated is true. CR is treated as part of CRLF
// only when the line actually ends with LF (and was not truncated).
func lensReadLine(br *bufio.Reader, limit int) ([]byte, bool, lensLineTerm, error) {
	var term lensLineTerm
	keep := limit + 1
	buf := make([]byte, 0, 512)
	extra := false
	for {
		frag, rerr := br.ReadSlice('\n')
		content := frag
		newline := false
		if len(content) > 0 && content[len(content)-1] == '\n' {
			newline = true
			content = content[:len(content)-1]
		}
		if len(content) > 0 {
			if len(buf) < keep {
				room := keep - len(buf)
				take := len(content)
				if take > room {
					take = room
				}
				buf = append(buf, content[:take]...)
				if take < len(content) {
					extra = true
				}
			} else {
				extra = true
			}
		}
		if newline {
			term.lf = true
			break
		}
		if rerr == nil {
			// ReadSlice only returns nil when it found '\n'; defensive only.
			return nil, false, term, fmt.Errorf("%w: 行扫描器未找到换行", argoseal.ErrFormat)
		}
		if errors.Is(rerr, bufio.ErrBufferFull) {
			continue
		}
		if errors.Is(rerr, io.EOF) {
			if len(buf) == 0 && !extra {
				return nil, false, term, io.EOF
			}
			break
		}
		return nil, false, term, rerr
	}
	if extra {
		return buf[:limit], true, term, nil
	}
	if term.lf && len(buf) > 0 && buf[len(buf)-1] == '\r' {
		buf = buf[:len(buf)-1]
		term.crlf = true
	}
	if len(buf) > limit {
		return buf[:limit], true, term, nil
	}
	return buf, false, term, nil
}

// lensDecodeLine decodes one raw line to UTF-8. auto uses per-line detection:
// a line that is valid UTF-8 stays UTF-8; otherwise GB18030 is tried. The
// returned slice aliases raw for UTF-8 and is newly allocated for GB18030.
func lensDecodeLine(raw []byte, enc string) ([]byte, bool) {
	switch enc {
	case "utf-8":
		if !utf8.Valid(raw) {
			return nil, false
		}
		return raw, true
	case "gb18030":
		return lensGB18030(raw)
	case "auto":
		if utf8.Valid(raw) {
			return raw, true
		}
		return lensGB18030(raw)
	default:
		return nil, false
	}
}

func lensGB18030(raw []byte) ([]byte, bool) {
	out, err := simplifiedchinese.GB18030.NewDecoder().Bytes(raw)
	if err != nil || !utf8.Valid(out) {
		return nil, false
	}
	// x/text decoders may substitute U+FFFD for malformed byte sequences.
	// For GB18030 we treat any replacement character as invalid input rather
	// than silently presenting binary data as literature.
	if bytes.Contains(out, []byte("\uFFFD")) {
		return nil, false
	}
	return out, true
}

// lensHasBinaryControl rejects NUL, C0 controls other than tab/CR/FF/VT, DEL
// and C1 controls. Together with the strict encoding checks this keeps random
// binary members from being searched or listed as text.
func lensHasBinaryControl(text []byte) bool {
	for len(text) > 0 {
		r, sz := utf8.DecodeRune(text)
		if r == utf8.RuneError && sz == 1 {
			return true
		}
		if r == 0x00 || r == 0x7F ||
			(r < 0x20 && r != '\t' && r != '\r' && r != '\f' && r != '\v') ||
			(r >= 0x80 && r <= 0x9F) {
			return true
		}
		text = text[sz:]
	}
	return false
}

func lensWriteOutput(stdout, stderr io.Writer, opt *lensOptions, res *lensResult) error {
	var buf bytes.Buffer
	if opt.json {
		var v interface{}
		switch opt.mode {
		case "query":
			hits := res.hits
			if hits == nil {
				hits = []lensHit{}
			}
			v = lensQueryJSON{
				Archive: opt.archive, Mode: "query", Query: opt.query, Regex: opt.regex,
				CaseSensitive: opt.caseSensitive, Encoding: opt.encoding,
				FilesScanned: res.filesScanned, TextFiles: res.textFiles, FilesMatched: res.filesMatched,
				Hits: hits, HitsTruncated: res.hitsTruncated,
				Truncated: res.hitsTruncated || res.anyLineTruncate,
			}
		case "list":
			files := res.files
			if files == nil {
				files = []lensListed{}
			}
			v = lensListJSON{
				Archive: opt.archive, Mode: "list", Encoding: opt.encoding,
				FilesScanned: res.filesScanned, TextFiles: res.textFiles, Files: files,
			}
		case "show":
			v = lensShowJSON{
				Archive: opt.archive, Mode: "show", Path: res.showPath,
				Size: len(res.showContent), Encoding: opt.encoding, Content: string(res.showContent),
			}
		}
		enc := json.NewEncoder(&buf)
		enc.SetEscapeHTML(false)
		if err := enc.Encode(v); err != nil {
			return &cliError{code: exitInternal, kind: "内部错误", msg: "编码 JSON 输出失败"}
		}
	} else {
		switch opt.mode {
		case "query":
			for _, h := range res.hits {
				buf.WriteString(h.Path)
				buf.WriteByte(':')
				buf.WriteString(strconv.Itoa(h.Line))
				buf.WriteString(": ")
				buf.WriteString(h.Text)
				if h.LineTruncated {
					buf.WriteString(lensLineTruncatedMarker)
				}
				buf.WriteByte('\n')
			}
		case "list":
			for _, f := range res.files {
				buf.WriteString(f.Path)
				buf.WriteByte('\t')
				buf.WriteString(strconv.FormatInt(f.Size, 10))
				buf.WriteByte('\n')
			}
		case "show":
			buf.Write(res.showContent)
		}
	}
	if _, err := stdout.Write(buf.Bytes()); err != nil {
		return ioErr("写入标准输出失败: %v", err)
	}
	// JSON carries hits_truncated/truncated explicitly; human output keeps
	// stdout machine-readable and reports the hit cap on stderr.
	if !opt.json && opt.mode == "query" && res.hitsTruncated {
		fmt.Fprintf(stderr, "ctzip: 提示: 命中数达到 --max-hits %d，更多匹配未输出（已完整扫描并验证整个归档）\n", opt.maxHits)
	}
	return nil
}
