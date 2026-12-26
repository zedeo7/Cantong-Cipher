// Command lensbench generates a deterministic synthetic text corpus, a Vault,
// a recipient and query files for benchmarking `ctzip lens`. It is a benchmark
// fixture only (under testdata, ignored by `go test ./...`) and is never
// compiled into ctzip. No real documents or secrets are involved.
//
// Usage (from the argoseal module root):
//
//	go run ./cmd/ctzip/testdata/lensbench -out C:\temp\lensbench -mb 16
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"argoseal"

	"golang.org/x/text/encoding/simplifiedchinese"
)

type manifest struct {
	Seed             int64    `json:"seed"`
	TargetMiB        int      `json:"target_mib"`
	UncompressedSize int      `json:"uncompressed_bytes"`
	Lines            int      `json:"lines"`
	Files            int      `json:"files"`
	SHA256Corpus     string   `json:"sha256_corpus"`
	SHA256Archive    string   `json:"sha256_archive,omitempty"`
	ArchiveBytes     int64    `json:"archive_bytes,omitempty"`
	BaseKeywords     []string `json:"base_keywords"`
	QueryCounts      []int    `json:"query_counts"`
}

// The first 20 keywords are planted in the corpus; the rest exist only to make
// the queries-file long. The 10/50/100 query files are prefixes of one list.
var baseKeywords = []string{
	"performance", "文献检索", "searchable", "学术论文", "status=ok", "lorem ipsum",
	"ordinary English", "文档管理", "missing-term-one", "进度",
	"numbers", "mixed 中英文", "学术", "摘要", "filler", "进度 5",
	"record 47000", "no-such-phrase", "中文文献", "consectetur",
}

var asciiWords = []string{
	"record", "report", "section", "method", "value", "sample", "result", "system",
	"document", "archive", "index", "query", "field", "table", "figure", "chapter",
	"analysis", "review", "progress", "status", "plain", "alpha", "beta", "gamma",
	"delta", "input", "output", "format", "version", "memory", "budget", "limit",
}

var hanWords = []string{
	"文献", "检索", "研究", "方法", "数据", "系统", "文档", "归档", "索引", "查询",
	"记录", "结果", "分析", "摘要", "章节", "图表", "样本", "普通", "文本", "进度",
	"内容", "处理", "安全", "验证", "加密", "解压", "字段", "版本", "预算", "限制",
	"今天", "工作", "学习", "笔记", "项目", "设计", "实现", "测试", "性能", "优化",
}

func main() {
	out := flag.String("out", "", "output directory for corpus/, vault, recipient and query files")
	mb := flag.Int("mb", 16, "approximate uncompressed corpus size in MiB")
	flag.Parse()
	if *out == "" {
		fmt.Fprintln(os.Stderr, "-out is required")
		os.Exit(2)
	}
	if *mb < 1 || *mb > 128 {
		fmt.Fprintln(os.Stderr, "-mb must be 1..128")
		os.Exit(2)
	}
	if err := run(*out, *mb); err != nil {
		fmt.Fprintln(os.Stderr, "lensbench:", err)
		os.Exit(1)
	}
}

func makeLine(rng *rand.Rand, i, kind int, keyword string) string {
	var b strings.Builder
	if keyword != "" {
		b.WriteString(keyword)
		b.WriteString(" | ")
	}
	switch kind {
	case 0: // mostly ASCII
		for n := 10 + rng.Intn(12); n > 0; n-- {
			b.WriteString(asciiWords[rng.Intn(len(asciiWords))])
			b.WriteByte(' ')
		}
		fmt.Fprintf(&b, "row=%d", i)
	case 1: // mostly Chinese (UTF-8 or GBK depending on the file)
		for n := 14 + rng.Intn(14); n > 0; n-- {
			b.WriteString(hanWords[rng.Intn(len(hanWords))])
			if rng.Intn(3) == 0 {
				b.WriteString("，")
			}
		}
		fmt.Fprintf(&b, "（%d）", i)
	default: // mixed
		for n := 4 + rng.Intn(5); n > 0; n-- {
			b.WriteString(asciiWords[rng.Intn(len(asciiWords))])
			b.WriteByte(' ')
			b.WriteString(hanWords[rng.Intn(len(hanWords))])
		}
		fmt.Fprintf(&b, " id=%d", i)
	}
	return b.String()
}

func run(out string, targetMiB int) error {
	if err := os.MkdirAll(out, 0700); err != nil {
		return err
	}
	corpus := filepath.Join(out, "corpus")
	if err := os.RemoveAll(corpus); err != nil {
		return err
	}
	const seed = int64(20261226)
	rng := rand.New(rand.NewSource(seed))
	target := int64(targetMiB) << 20
	const fileCount = 24
	perFile := target / fileCount

	var names []string
	contents := make(map[string][]byte)
	totalLines := 0
	for fi := 0; fi < fileCount; fi++ {
		kind := fi % 3
		var dir, name string
		switch kind {
		case 0:
			dir, name = "docs", fmt.Sprintf("doc-%02d.txt", fi)
		case 1:
			dir, name = "notes", fmt.Sprintf("gbk-%02d.txt", fi)
		default:
			dir, name = "misc", fmt.Sprintf("mixed-%02d.md", fi)
		}
		rel := dir + "/" + name
		var body []byte
		lineNo := 0
		lineKind := 0
		if kind == 0 {
			lineKind = 0
		} else if kind == 1 {
			lineKind = 1
		}
		for int64(len(body)) < perFile {
			lineNo++
			if kind == 2 {
				lineKind = lineNo % 2 // alternate UTF-8 and GBK lines in mixed files
			}
			kw := ""
			if lineNo%73 == 0 {
				kw = baseKeywords[(fi*7+lineNo)%len(baseKeywords)]
			}
			line := makeLine(rng, lineNo, lineKind, kw)
			var raw []byte
			var err error
			if kind == 1 || (kind == 2 && lineKind == 1) {
				raw, err = simplifiedchinese.GBK.NewEncoder().Bytes([]byte(line))
				if err != nil {
					return fmt.Errorf("gbk encode: %w", err)
				}
			} else {
				raw = []byte(line)
			}
			body = append(body, raw...)
			if lineNo%97 == 0 {
				body = append(body, '\r', '\n')
			} else {
				body = append(body, '\n')
			}
			totalLines++
		}
		names = append(names, rel)
		contents[rel] = body
	}
	sort.Strings(names)
	h := sha256.New()
	total := 0
	for _, rel := range names {
		p := filepath.Join(corpus, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0700); err != nil {
			return err
		}
		if err := os.WriteFile(p, contents[rel], 0600); err != nil {
			return err
		}
		h.Write([]byte(rel))
		h.Write([]byte{0})
		h.Write(contents[rel])
		total += len(contents[rel])
	}

	allQueries := append([]string(nil), baseKeywords...)
	for i := len(allQueries); i < 100; i++ {
		allQueries = append(allQueries, fmt.Sprintf("generated-term-%03d", i))
	}
	for _, n := range []int{10, 50, 100} {
		q := strings.Join(allQueries[:n], "\n") + "\n"
		if err := os.WriteFile(filepath.Join(out, fmt.Sprintf("queries-%d.txt", n)), []byte(q), 0600); err != nil {
			return err
		}
	}

	// Vault and recipient use the production helpers with a throwaway test
	// passphrase, exactly like the unit-test fixtures.
	const pass = "lensbench synthetic corpus passphrase (not a secret)"
	params, err := argoseal.ProfileParams("fast")
	if err != nil {
		return err
	}
	vaultBytes, rec, err := argoseal.CreateVault([]byte(pass), params, nil)
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(out, "me.avlt"), vaultBytes, 0600); err != nil {
		return err
	}
	bundle, err := rec.Marshal()
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(out, "me.recipient.json"), append(bundle, '\n'), 0600); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(out, "pass.txt"), []byte(pass+"\r\n"), 0600); err != nil {
		return err
	}

	m := manifest{
		Seed: seed, TargetMiB: targetMiB, UncompressedSize: total, Lines: totalLines,
		Files: len(names), SHA256Corpus: hex.EncodeToString(h.Sum(nil)),
		BaseKeywords: baseKeywords, QueryCounts: []int{10, 50, 100},
	}
	mb, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(out, "manifest.json"), append(mb, '\n'), 0600); err != nil {
		return err
	}
	fmt.Printf("corpus: %d files, %d bytes, %d lines, sha256=%s\n", len(names), total, totalLines, m.SHA256Corpus)
	fmt.Println("queries: queries-10.txt queries-50.txt queries-100.txt")
	return nil
}
