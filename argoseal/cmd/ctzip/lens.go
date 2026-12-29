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
	"golang.org/x/text/transform"
	"golang.org/x/text/unicode/norm"
)

const (
	lensResultBudgetBytes   = 16 << 20 // logical retained result bytes, excluding decoder and encoder scratch
	lensDefaultMaxHits      = 1000
	lensMaxHitsLimit        = 1000000
	lensDefaultMaxLineBytes = 1 << 20
	lensMaxLineBytesLimit   = 64 << 20
	lensDefaultMaxShowBytes = 8 << 20
	lensMaxShowBytesLimit   = 1 << 30
	lensLineTruncatedMarker = " …[line truncated]"
	// lensMaxQueries bounds the number of search terms in one query-mode run.
	// It bounds the matcher (trie nodes <= total query bytes + 1) without
	// bounding archive content.
	lensMaxQueries          = 256
	lensMaxQueriesFileBytes = 1 << 20
	// lensACDenseNodeLimit bounds the complete (failure-resolved) DFA table:
	// nodes*256*4 bytes. Typical query files stay far below it; larger ones
	// transparently use the sparse failure-link matcher instead.
	lensACDenseNodeLimit = 16384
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
	// queriesFile is the --queries-file input path. queriesGiven records that
	// it was supplied: such a run uses the multi-query matcher, the
	// "<query>\t" human prefix and the multi-query JSON schema, even when the
	// file contains a single term.
	queriesFile  string
	queriesGiven bool
	queries      []string
	matcher      *lensMatcher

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
	Query         string `json:"query,omitempty"` // set only in --queries-file runs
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

// lensMultiQueryJSON is the --queries-file schema. Single-query runs without
// --queries-file keep the historical lensQueryJSON shape and human output.
type lensMultiQueryJSON struct {
	Archive       string    `json:"archive"`
	Mode          string    `json:"mode"`
	Queries       []string  `json:"queries"`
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
		"query": {}, "queries-file": {}, "regex": {boolean: true}, "case-sensitive": {boolean: true},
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
	queriesFile, hasQueriesFile := p.one("queries-file")
	showRaw, hasShow := p.one("show")
	list := p.bools["list"]
	modes := 0
	// --queries-file is an additional query-mode source. It may be combined
	// with --query; either one alone selects query mode.
	if hasQuery || hasQueriesFile {
		modes++
	}
	if list {
		modes++
	}
	if hasShow {
		modes++
	}
	if modes != 1 {
		return nil, usageErr("lens 必须且只能选择一种模式：--query TEXT/--queries-file FILE、--list 或 --show PATH")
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
		queriesFile: queriesFile, queriesGiven: hasQueriesFile,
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
			return nil, usageErr("无效 --max-hits %q（需要 0..%d；0 表示不限制命中数）", s, lensMaxHitsLimit)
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

	if opt.mode == "query" {
		queries := make([]string, 0, 1+16)
		if hasQuery {
			queries = append(queries, query)
		}
		if hasQueriesFile {
			fileQueries, qerr := lensLoadQueriesFile(queriesFile)
			if qerr != nil {
				return nil, qerr
			}
			queries = append(queries, fileQueries...)
		}
		if len(queries) > lensMaxQueries {
			return nil, usageErr("一次最多 %d 个查询词（当前 %d 个）", lensMaxQueries, len(queries))
		}
		seen := make(map[string]bool, len(queries))
		for i, q := range queries {
			if q == "" {
				return nil, usageErr("第 %d 个查询词为空", i+1)
			}
			if seen[q] {
				return nil, usageErr("查询词重复（第 %d 个）: %q", i+1, q)
			}
			seen[q] = true
		}
		opt.queries = queries
	}

	// The single-query legacy path keeps its historical matcher, output and
	// JSON schema. --queries-file always selects the multi-query engine.
	if opt.mode == "query" && !opt.queriesGiven && opt.regex {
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
	if opt.mode == "query" && !opt.queriesGiven && !opt.regex && !opt.caseSensitive {
		*foldedOut = cases.Fold().String(opt.query)
	}
	if opt.mode == "query" && opt.queriesGiven {
		m, merr := lensBuildMatcher(opt.queries, opt.regex, opt.caseSensitive)
		if merr != nil {
			return nil, merr
		}
		opt.matcher = m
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

// lensLoadQueriesFile reads one UTF-8 or GB18030 query per line. Blank lines
// (zero bytes after removing an optional trailing CR) are ignored; lines that
// contain only spaces are valid queries. Each non-blank line is decoded on its
// own: valid UTF-8 stays UTF-8, otherwise GB18030 is attempted (the same
// per-line rule as --encoding auto). The file is bounded to 1 MiB and is only
// ever an input: it is never treated as archive content or as a passphrase
// file, and its text is not copied anywhere except the in-memory matcher.
func lensLoadQueriesFile(file string) ([]string, error) {
	if err := cantong.CheckRegularSource(file, "--queries-file"); err != nil {
		return nil, err
	}
	f, err := os.Open(file)
	if err != nil {
		return nil, ioErr("无法打开 --queries-file")
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, lensMaxQueriesFileBytes+1))
	if err != nil {
		return nil, ioErr("无法读取 --queries-file")
	}
	if len(data) > lensMaxQueriesFileBytes {
		return nil, usageErr("--queries-file 超过 %d 字节上限", lensMaxQueriesFileBytes)
	}
	if bytes.HasPrefix(data, []byte{0xEF, 0xBB, 0xBF}) {
		data = data[3:]
	}
	var queries []string
	rawLines := bytes.Split(data, []byte{'\n'})
	for i, raw := range rawLines {
		raw = bytes.TrimSuffix(raw, []byte{'\r'})
		if len(raw) == 0 {
			continue
		}
		if len(raw) > lensMaxQueriesFileBytes {
			return nil, usageErr("--queries-file 第 %d 行过长", i+1)
		}
		var q string
		if utf8.Valid(raw) {
			q = string(raw)
		} else {
			decoded, ok := lensGB18030(raw)
			if !ok {
				return nil, usageErr("--queries-file 第 %d 行既不是合法 UTF-8 也不是合法 GB18030", i+1)
			}
			q = string(decoded)
		}
		if strings.IndexByte(q, 0) >= 0 {
			return nil, usageErr("--queries-file 第 %d 行包含 NUL", i+1)
		}
		if len(queries) >= lensMaxQueries {
			return nil, usageErr("一次最多 %d 个查询词", lensMaxQueries)
		}
		queries = append(queries, q)
	}
	if len(queries) == 0 {
		return nil, usageErr("--queries-file 中没有非空查询词")
	}
	return queries, nil
}

// lensMatcher matches every query against one decoded line in a single pass.
// Literal queries use one Aho–Corasick scan; regex queries are matched with
// their own Go RE2 program (each query keeps single-query semantics exactly).
type lensMatcher struct {
	queries       []string
	regex         bool
	caseSensitive bool
	fold          bool
	regexps       []*regexp.Regexp
	ac            *lensAC

	// Per-run scratch, only used by the sequential archive scan.
	ids    []int32
	seen   []int32
	gen    int32
	folder *lensFolder
}

func lensBuildMatcher(queries []string, regex, caseSensitive bool) (*lensMatcher, error) {
	m := &lensMatcher{queries: queries, regex: regex, caseSensitive: caseSensitive, fold: !regex && !caseSensitive}
	if regex {
		m.regexps = make([]*regexp.Regexp, len(queries))
		for i, q := range queries {
			pattern := q
			if !caseSensitive {
				pattern = "(?i)" + pattern
			}
			re, cerr := regexp.Compile(pattern)
			if cerr != nil {
				return nil, usageErr("无效的查询正则表达式（第 %d 个）: %v", i+1, cerr)
			}
			m.regexps[i] = re
		}
		return m, nil
	}
	patterns := make([][]byte, len(queries))
	for i, q := range queries {
		if caseSensitive {
			patterns[i] = []byte(q)
		} else {
			patterns[i] = []byte(cases.Fold().String(q))
		}
	}
	m.ac = lensNewAC(patterns)
	if m.fold {
		m.folder = newLensFolder()
	}
	return m, nil
}

// lensFolder is a reusable Unicode case-folding transformer and output
// buffer. It is only used sequentially by one scan and never holds plaintext
// beyond the line currently being matched.
type lensFolder struct {
	caser cases.Caser
	buf   []byte
}

func newLensFolder() *lensFolder { return &lensFolder{caser: cases.Fold()} }

func (f *lensFolder) fold(src []byte) []byte {
	if cap(f.buf) < len(src)*3+16 {
		f.buf = make([]byte, len(src)*3+16)
	}
	for {
		dst := f.buf
		f.caser.Reset()
		nDst, _, err := f.caser.Transform(dst, src, true)
		if err == transform.ErrShortDst {
			f.buf = make([]byte, len(f.buf)*2)
			continue
		}
		if err != nil {
			// Defensive only: folding valid UTF-8 does not fail. Fall back to
			// the allocating helper rather than silently skipping a match.
			f.buf = cases.Fold().Bytes(src)
			return f.buf
		}
		return dst[:nDst]
	}
}

// match returns the ids of all queries matching view, ascending by query
// order and without duplicates. The returned slice is scratch owned by m.
func (m *lensMatcher) match(view []byte) []int32 {
	ids := m.ids[:0]
	if m.regex {
		for i, re := range m.regexps {
			if re.Match(view) {
				ids = append(ids, int32(i))
			}
		}
		m.ids = ids
		return ids
	}
	if len(m.seen) != len(m.queries) {
		m.seen = make([]int32, len(m.queries))
	}
	m.gen++
	if m.gen == 0 {
		for i := range m.seen {
			m.seen[i] = 0
		}
		m.gen = 1
	}
	emit := func(id int32) {
		if m.seen[id] != m.gen {
			m.seen[id] = m.gen
			ids = append(ids, id)
		}
	}
	if m.fold {
		// ASCII input folds byte-for-byte (A-Z -> a-z); only lines containing
		// any non-ASCII byte need the Unicode case-folding transformer, which
		// can map a non-ASCII rune (e.g. U+212A KELVIN SIGN) to ASCII "k".
		if lensIsASCII(view) {
			m.ac.matchFoldASCII(view, emit)
		} else {
			m.ac.match(m.folder.fold(view), emit)
		}
	} else {
		m.ac.match(view, emit)
	}
	// Insertion sort: the matched-id list is usually tiny (query order is the
	// required output order) and this avoids sort.Slice's reflection alloc.
	for i := 1; i < len(ids); i++ {
		for j := i; j > 0 && ids[j] < ids[j-1]; j-- {
			ids[j], ids[j-1] = ids[j-1], ids[j]
		}
	}
	m.ids = ids
	return ids
}

// lensAC is a byte-level Aho–Corasick automaton. Its trie and failure links
// are always built with sparse transition maps (nodes <= total query bytes+1);
// when the node count is small enough it additionally materialises a complete
// failure-resolved DFA table for one-array-lookup-per-byte matching. Dictionary
// links enumerate outputs on failure chains without copying suffix output
// lists into every node.
type lensAC struct {
	next  []map[byte]int32
	fail  []int32
	dict  []int32
	out   [][]int32
	dense []int32 // nodes*256 goto table; nil when the trie is too large
}

func lensNewAC(patterns [][]byte) *lensAC {
	a := &lensAC{
		next: []map[byte]int32{nil},
		fail: []int32{0},
		dict: []int32{0},
		out:  [][]int32{nil},
	}
	for id, p := range patterns {
		state := int32(0)
		for _, b := range p {
			nx := a.next[state][b]
			if nx == 0 {
				nx = int32(len(a.next))
				if a.next[state] == nil {
					a.next[state] = make(map[byte]int32)
				}
				a.next[state][b] = nx
				a.next = append(a.next, nil)
				a.fail = append(a.fail, 0)
				a.dict = append(a.dict, 0)
				a.out = append(a.out, nil)
			}
			state = nx
		}
		a.out[state] = append(a.out[state], int32(id))
	}
	queue := make([]int32, 0, len(a.next))
	for _, nx := range a.next[0] {
		queue = append(queue, nx)
	}
	for head := 0; head < len(queue); head++ {
		s := queue[head]
		for b, u := range a.next[s] {
			f := a.fail[s]
			for f != 0 && a.next[f][b] == 0 {
				f = a.fail[f]
			}
			if t := a.next[f][b]; t != 0 {
				a.fail[u] = t
			}
			fd := a.fail[u]
			if len(a.out[fd]) > 0 {
				a.dict[u] = fd
			} else {
				a.dict[u] = a.dict[fd]
			}
			queue = append(queue, u)
		}
	}
	if len(a.next) <= lensACDenseNodeLimit {
		dense := make([]int32, len(a.next)*256)
		for b, nx := range a.next[0] {
			dense[int(b)] = nx
		}
		// queue is in BFS order, so fail[s] (strictly shallower) already has
		// its complete row when s is processed.
		for _, s := range queue {
			base := int(s) << 8
			fbase := int(a.fail[s]) << 8
			for b := 0; b < 256; b++ {
				if nx := a.next[s][byte(b)]; nx != 0 {
					dense[base+b] = nx
				} else {
					dense[base+b] = dense[fbase+b]
				}
			}
		}
		a.dense = dense
	}
	return a
}

func (a *lensAC) match(text []byte, emit func(int32)) {
	if a.dense != nil {
		a.matchDense(text, false, emit)
		return
	}
	state := int32(0)
	for _, b := range text {
		for state != 0 && a.next[state][b] == 0 {
			state = a.fail[state]
		}
		if nx := a.next[state][b]; nx != 0 {
			state = nx
		}
		for u := state; u != 0; u = a.dict[u] {
			for _, id := range a.out[u] {
				emit(id)
			}
		}
	}
}

// matchFoldASCII is match for an all-ASCII line against patterns that were
// ASCII-case-folded at build time. It never allocates a folded copy.
func (a *lensAC) matchFoldASCII(text []byte, emit func(int32)) {
	if a.dense != nil {
		a.matchDense(text, true, emit)
		return
	}
	state := int32(0)
	for _, raw := range text {
		b := raw
		if b >= 'A' && b <= 'Z' {
			b += 'a' - 'A'
		}
		for state != 0 && a.next[state][b] == 0 {
			state = a.fail[state]
		}
		if nx := a.next[state][b]; nx != 0 {
			state = nx
		}
		for u := state; u != 0; u = a.dict[u] {
			for _, id := range a.out[u] {
				emit(id)
			}
		}
	}
}

// matchDense walks the complete goto table: no failure-link loop is needed.
// foldASCII applies the ASCII-only case fold to each input byte on the fly.
func (a *lensAC) matchDense(text []byte, foldASCII bool, emit func(int32)) {
	state := int32(0)
	for _, raw := range text {
		b := raw
		if foldASCII && b >= 'A' && b <= 'Z' {
			b += 'a' - 'A'
		}
		state = a.dense[int(state)<<8|int(b)]
		for u := state; u != 0; u = a.dict[u] {
			for _, id := range a.out[u] {
				emit(id)
			}
		}
	}
}

func lensIsASCII(b []byte) bool {
	for _, c := range b {
		if c >= 0x80 {
			return false
		}
	}
	return true
}

func lensIsASCIIString(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

// lensASCIIContainsFold reports whether ASCII haystack contains the already
// ASCII-case-folded (lowercase) needle, comparing byte by byte.
func lensASCIIContainsFold(haystack []byte, needle string) bool {
	n := len(needle)
	if n == 0 {
		return true
	}
	if n > len(haystack) {
		return false
	}
	first := needle[0]
	last := len(haystack) - n
	for i := 0; i <= last; i++ {
		c := haystack[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		if c != first {
			continue
		}
		j := 1
		for ; j < n; j++ {
			c = haystack[i+j]
			if c >= 'A' && c <= 'Z' {
				c += 'a' - 'A'
			}
			if c != needle[j] {
				break
			}
		}
		if j == n {
			return true
		}
	}
	return false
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
	return lensLineMatchesBytes([]byte(text), opt, re, foldedQuery)
}

// lensLineMatchesBytes is the single-query matcher on decoded (CR-stripped)
// line bytes. Its semantics are unchanged from the original implementation:
//
//	regex          -> re.Match on the UTF-8 line
//	case-sensitive -> literal byte substring
//	default        -> Unicode case folding of the whole line, then substring
//
// Two allocating-free shortcuts are taken where they are provably equivalent:
// an all-ASCII line folds byte-for-byte (A-Z -> a-z), and if the folded query
// itself is not ASCII an all-ASCII line cannot contain it because every ASCII
// rune folds to ASCII. Lines with any non-ASCII byte still use the exact
// Unicode folding transformer, so e.g. U+212A KELVIN SIGN matching "k" is
// preserved.
func lensLineMatchesBytes(view []byte, opt *lensOptions, re *regexp.Regexp, foldedQuery string) bool {
	return lensLineMatchesBytesInto(view, opt, re, foldedQuery, nil)
}

// lensLineMatchesBytesInto is lensLineMatchesBytes with a reusable folding
// buffer (fold != nil). The archive scan passes one so non-ASCII lines do not
// allocate a folded copy per line.
func lensLineMatchesBytesInto(view []byte, opt *lensOptions, re *regexp.Regexp, foldedQuery string, fold *lensFolder) bool {
	if opt.regex {
		return re.Match(view)
	}
	if opt.caseSensitive {
		return bytes.Contains(view, []byte(opt.query))
	}
	if lensIsASCII(view) {
		if !lensIsASCIIString(foldedQuery) {
			return false
		}
		return lensASCIIContainsFold(view, foldedQuery)
	}
	if fold != nil {
		return bytes.Contains(fold.fold(view), []byte(foldedQuery))
	}
	return bytes.Contains(cases.Fold().Bytes(view), []byte(foldedQuery))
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
	// One reusable case-folding buffer for the legacy single-query path; the
	// multi-query matcher owns its own. Neither ever outlives this scan.
	var singleFolder *lensFolder
	if opt.mode == "query" && !opt.queriesGiven && !opt.regex && !opt.caseSensitive {
		singleFolder = newLensFolder()
	}
	var entries uint64
	var resultBytes int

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
		fileResultStart := resultBytes
		retainHit := func(query string, textLen int) bool {
			// Include per-entry metadata so even empty text consumes budget.
			cost := 64 + len(query) + len(name) + textLen
			if res.hitsTruncated || (opt.maxHits > 0 && len(res.hits) >= opt.maxHits) || cost > lensResultBudgetBytes-resultBytes {
				res.hitsTruncated = true
				return false
			}
			resultBytes += cost
			return true
		}
		prevHitsTruncated := res.hitsTruncated
		prevAnyLineTruncated := res.anyLineTruncate
		fileMatched := false
		accepted, serr := lensScanLines(tr, th.Size, opt.encoding, opt.maxLineBytes, func(ln lensLine) error {
			// Once a file has contributed to files_matched and a hit was
			// already omitted, further matches cannot change the result.
			// lensScanLines still validates every line of the member.
			if opt.mode != "query" || (fileMatched && res.hitsTruncated) {
				return nil
			}
			// Hits are single physical lines: remove CR (CRLF's trailing CR
			// is already gone; any remaining CR is not shown as a separator).
			// The decoded line buffer is reused by the scanner, so keep it only
			// as a byte view while matching and copy to a string only when a
			// hit is actually retained.
			view := ln.Text
			if bytes.IndexByte(view, '\r') >= 0 {
				view = bytes.ReplaceAll(view, []byte("\r"), nil)
			}
			if opt.queriesGiven {
				ids := opt.matcher.match(view)
				if len(ids) == 0 {
					return nil
				}
				fileMatched = true
				text, haveText := "", false
				for _, id := range ids {
					if retainHit(opt.queries[id], len(view)) {
						if !haveText {
							text = string(view)
							haveText = true
						}
						res.hits = append(res.hits, lensHit{
							Query: opt.queries[id], Path: name, Line: ln.Number,
							Text: text, LineTruncated: ln.Truncated,
						})
						if ln.Truncated {
							res.anyLineTruncate = true
						}
					} else {
						break
					}
				}
				return nil
			}
			if !lensLineMatchesBytesInto(view, opt, re, foldedQuery, singleFolder) {
				return nil
			}
			fileMatched = true
			if retainHit("", len(view)) {
				res.hits = append(res.hits, lensHit{Path: name, Line: ln.Number, Text: string(view), LineTruncated: ln.Truncated})
				if ln.Truncated {
					res.anyLineTruncate = true
				}
			}
			return nil
		})
		if serr != nil {
			return nil, serr
		}
		if !accepted {
			// A file that later proves binary/non-decodable is skipped as a
			// whole; none of its provisional hits or list entries survive.
			clear(res.hits[fileHitStart:])
			res.hits = res.hits[:fileHitStart]
			resultBytes = fileResultStart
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
			cost := 64 + len(name)
			if cost > lensResultBudgetBytes-resultBytes {
				return nil, resourceErr("文本成员列表超过 %d 字节结果预算", lensResultBudgetBytes)
			}
			resultBytes += cost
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
	// One reusable line buffer per member: it only ever holds the retained
	// prefix (maxLine+4 bytes at most), and is overwritten on the next line,
	// so callbacks must not keep references to lensLine.Text.
	lineBuf := make([]byte, 0, 512)

	for {
		raw, truncated, term, rerr := lensReadLineInto(br, scanLimit, &lineBuf)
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
	var scratch []byte
	return lensReadLineInto(br, limit, &scratch)
}

// lensReadLineInto is lensReadLine with a caller-owned reusable buffer. The
// returned slice aliases *scratch and is invalidated by the next call.
func lensReadLineInto(br *bufio.Reader, limit int, scratch *[]byte) ([]byte, bool, lensLineTerm, error) {
	var term lensLineTerm
	keep := limit + 1
	buf := (*scratch)[:0]
	extra := false
	save := func() { *scratch = buf }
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
				*scratch = buf
				return nil, false, term, io.EOF
			}
			break
		}
		return nil, false, term, rerr
	}
	if extra {
		save()
		return buf[:limit], true, term, nil
	}
	if term.lf && len(buf) > 0 && buf[len(buf)-1] == '\r' {
		buf = buf[:len(buf)-1]
		term.crlf = true
	}
	if len(buf) > limit {
		save()
		return buf[:limit], true, term, nil
	}
	save()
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
		r, sz := rune(text[0]), 1
		if r >= utf8.RuneSelf {
			r, sz = utf8.DecodeRune(text)
			if r == utf8.RuneError && sz == 1 {
				return true
			}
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
	if opt.json {
		var v interface{}
		switch opt.mode {
		case "query":
			hits := res.hits
			if hits == nil {
				hits = []lensHit{}
			}
			if opt.queriesGiven {
				v = lensMultiQueryJSON{
					Archive: opt.archive, Mode: "query", Queries: opt.queries, Regex: opt.regex,
					CaseSensitive: opt.caseSensitive, Encoding: opt.encoding,
					FilesScanned: res.filesScanned, TextFiles: res.textFiles, FilesMatched: res.filesMatched,
					Hits: hits, HitsTruncated: res.hitsTruncated,
					Truncated: res.hitsTruncated || res.anyLineTruncate,
				}
			} else {
				v = lensQueryJSON{
					Archive: opt.archive, Mode: "query", Query: opt.query, Regex: opt.regex,
					CaseSensitive: opt.caseSensitive, Encoding: opt.encoding,
					FilesScanned: res.filesScanned, TextFiles: res.textFiles, FilesMatched: res.filesMatched,
					Hits: hits, HitsTruncated: res.hitsTruncated,
					Truncated: res.hitsTruncated || res.anyLineTruncate,
				}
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
		enc := json.NewEncoder(stdout)
		enc.SetEscapeHTML(false)
		if err := enc.Encode(v); err != nil {
			return ioErr("写入 JSON 输出失败: %v", err)
		}
	} else {
		buf := bufio.NewWriter(stdout)
		switch opt.mode {
		case "query":
			for _, h := range res.hits {
				if opt.queriesGiven {
					// Multi-query human output names the query explicitly.
					buf.WriteString(h.Query)
					buf.WriteByte('\t')
				}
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
		if err := buf.Flush(); err != nil {
			return ioErr("写入标准输出失败: %v", err)
		}
	}
	// JSON carries hits_truncated/truncated explicitly; human output keeps
	// stdout machine-readable and reports the hit cap on stderr.
	if !opt.json && opt.mode == "query" && res.hitsTruncated {
		if opt.maxHits > 0 && len(res.hits) >= opt.maxHits {
			fmt.Fprintf(stderr, "ctzip: 提示: 命中数达到 --max-hits %d，更多匹配未输出（已完整扫描并验证整个归档）\n", opt.maxHits)
		} else {
			fmt.Fprintf(stderr, "ctzip: 提示: 达到 %d MiB 结果预算，更多匹配未输出（已完整扫描并验证整个归档）\n", lensResultBudgetBytes>>20)
		}
	}
	return nil
}
