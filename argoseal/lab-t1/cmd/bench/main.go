// Command bench is a self-contained, reproducible compression bake-off for
// ArgoSeal T1. It never touches production code or production dependencies.
//
// Usage (Windows, from argoseal/lab-t1):
//   go run ./cmd/bench -mode matrix -out results/matrix.csv
//   go run ./cmd/bench -mode det    -out results/determinism.csv
//   go run ./cmd/bench -mode strict -out results/strictness.csv
package main

import (
	"bytes"
	"compress/flate"
	"crypto/sha256"
	"encoding/binary"
	"encoding/csv"
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"math"
	"math/rand"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/andybalholm/brotli"
	"github.com/klauspost/compress/zstd"
	"github.com/ulikunitz/xz"
	"github.com/ulikunitz/xz/lzma"
)

const (
	wholeHeaderLen     = 16 // simulated outer frame: codec id, flags, raw/comp lengths, reserved
	zstdDecodeMaxWin   = 64 << 20
	xzDecodeDictCap    = 64 << 20
	blockHeaderVersion = 1
)

// ---------------------------------------------------------------- codecs

type codec struct {
	name  string
	id    byte
	enc   func([]byte) ([]byte, error)
	dec   func([]byte) ([]byte, error)
}

func zstdEncoder(src []byte, level zstd.EncoderLevel) ([]byte, error) {
	var buf bytes.Buffer
	enc, err := zstd.NewWriter(&buf,
		zstd.WithEncoderLevel(level),
		zstd.WithEncoderConcurrency(1), // deterministic and one buffer set only
		zstd.WithEncoderCRC(true),
	)
	if err != nil {
		return nil, err
	}
	if _, err := enc.Write(src); err != nil {
		return nil, err
	}
	if err := enc.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func zstdDecoder(src []byte) ([]byte, error) {
	// Bound attacker-controlled window size; the default decoder limit is 512 MiB.
	dec, err := zstd.NewReader(bytes.NewReader(src),
		zstd.WithDecoderMaxWindow(zstdDecodeMaxWin),
		zstd.WithDecoderConcurrency(1),
		zstd.WithDecoderLowmem(false),
	)
	if err != nil {
		return nil, err
	}
	defer dec.Close()
	return io.ReadAll(dec)
}

func xzEncoder(src []byte, dictCap int, matcher lzma.MatchAlgorithm) ([]byte, error) {
	var buf bytes.Buffer
	w, err := (xz.WriterConfig{DictCap: dictCap, Matcher: matcher}).NewWriter(&buf)
	if err != nil {
		return nil, err
	}
	if _, err := w.Write(src); err != nil {
		return nil, err
	}
	if err := w.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func xzDecoder(src []byte) ([]byte, error) {
	r, err := (xz.ReaderConfig{DictCap: xzDecodeDictCap, SingleStream: true}).NewReader(bytes.NewReader(src))
	if err != nil {
		return nil, err
	}
	return io.ReadAll(r)
}

func brotliEncoder(src []byte, quality int) ([]byte, error) {
	var buf bytes.Buffer
	// Fix LGWin=22 (4 MiB) for reproducibility. The library's default depends
	// on quality; a whole-stream --long-window mode would need LGWin=24.
	w := brotli.NewWriterOptions(&buf, brotli.WriterOptions{Quality: quality, LGWin: 22})
	if _, err := w.Write(src); err != nil {
		return nil, err
	}
	if err := w.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func brotliDecoder(src []byte) ([]byte, error) {
	return io.ReadAll(brotli.NewReader(bytes.NewReader(src)))
}

func flateEncoder(src []byte, level int) ([]byte, error) {
	var buf bytes.Buffer
	w, err := flate.NewWriter(&buf, level)
	if err != nil {
		return nil, err
	}
	if _, err := w.Write(src); err != nil {
		return nil, err
	}
	if err := w.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func flateDecoder(src []byte) ([]byte, error) {
	r := flate.NewReader(bytes.NewReader(src))
	defer r.Close()
	return io.ReadAll(r)
}

func makeCodecs() map[string]codec {
	cs := []codec{
		{"raw", 0, func(b []byte) ([]byte, error) { return append([]byte(nil), b...), nil }, func(b []byte) ([]byte, error) { return append([]byte(nil), b...), nil }},
		{"flate-6", 1, func(b []byte) ([]byte, error) { return flateEncoder(b, 6) }, flateDecoder},
		{"flate-9", 2, func(b []byte) ([]byte, error) { return flateEncoder(b, 9) }, flateDecoder},
		{"zstd-3", 3, func(b []byte) ([]byte, error) { return zstdEncoder(b, zstd.SpeedDefault) }, zstdDecoder},
		{"zstd-9", 4, func(b []byte) ([]byte, error) { return zstdEncoder(b, zstd.SpeedBetterCompression) }, zstdDecoder},
		{"zstd-19", 5, func(b []byte) ([]byte, error) { return zstdEncoder(b, zstd.SpeedBestCompression) }, zstdDecoder},
		{"brotli-6", 6, func(b []byte) ([]byte, error) { return brotliEncoder(b, 6) }, brotliDecoder},
		{"brotli-9", 7, func(b []byte) ([]byte, error) { return brotliEncoder(b, 9) }, brotliDecoder},
		{"brotli-11", 8, func(b []byte) ([]byte, error) { return brotliEncoder(b, 11) }, brotliDecoder},
		{"xz-0", 9, func(b []byte) ([]byte, error) { return xzEncoder(b, 256<<10, lzma.HashTable4) }, xzDecoder},
		{"xz-3", 10, func(b []byte) ([]byte, error) { return xzEncoder(b, 4<<20, lzma.HashTable4) }, xzDecoder},
		// NOTE: lzma.BinaryTree is deliberately NOT used. In xz v0.5.18 it
		// produced an undecodable stream for 4 KiB of zeros ("distance out of
		// range") and was unboundedly slow on 1 MiB of zeros in our probe.
		// HashTable4 is the library default and the only matcher used here.
		{"xz-6", 11, func(b []byte) ([]byte, error) { return xzEncoder(b, 8<<20, lzma.HashTable4) }, xzDecoder},
		{"xz-9", 12, func(b []byte) ([]byte, error) { return xzEncoder(b, 64<<20, lzma.HashTable4) }, xzDecoder},
	}
	m := make(map[string]codec, len(cs))
	for _, c := range cs {
		m[c.name] = c
	}
	return m
}

// singleMethods are measured as one stream over the whole input.
var singleMethods = []string{
	"raw", "flate-6", "flate-9", "zstd-3", "zstd-9", "zstd-19",
	"brotli-6", "brotli-9", "brotli-11", "xz-0", "xz-3", "xz-6", "xz-9",
}

// autoPortfolio is the fixed candidate set for per-block auto selection.
// raw is always the fallback, so incompressible blocks never grow by more
// than the block header. Order is also the tie-break order.
var autoPortfolio = []string{"raw", "zstd-19", "xz-6", "brotli-9"}

func uvarintLen(x uint64) int {
	n := 1
	for x >= 0x80 {
		x >>= 7
		n++
	}
	return n
}

func blockHeaderLen(rawLen, compLen int) int {
	return 1 + uvarintLen(uint64(rawLen)) + uvarintLen(uint64(compLen))
}

// ---------------------------------------------------------------- corpora

const corpusSizeNote = "4 KiB, 64 KiB, 1 MiB, 8 MiB"

var words = strings.Fields(`the of and to in a is that for it as was with be by on not he i this are or his from at which but have an they you were her she there would their we him been has when who will more no if out so said what up its about into than them can only other new some could time these two may then do first any my now such like our over man me even most made after also did many before must through back years where much your way well down should because each just those people mr how too little state good very make world still own see men work long get here between both life being under never day same another know while last might us great old year off come since against go came right used take three`)

func genText(n int) []byte {
	rng := rand.New(rand.NewSource(20261225))
	out := make([]byte, 0, n+256)
	for len(out) < n {
		k := 4 + rng.Intn(18)
		for i := 0; i < k; i++ {
			if i > 0 {
				out = append(out, ' ')
			}
			w := words[rng.Intn(len(words))]
			if i == 0 {
				w = strings.ToUpper(w[:1]) + w[1:]
			}
			out = append(out, w...)
			if rng.Intn(23) == 0 {
				out = append(out, ',')
			}
		}
		if rng.Intn(5) == 0 {
			out = append(out, []byte(fmt.Sprintf(" %d", 1900+rng.Intn(200)))...)
		}
		out = append(out, '.', ' ')
		if rng.Intn(7) == 0 {
			out = append(out, '\n')
		}
	}
	return out[:n]
}

var ident = strings.Fields(`chunk record header footer cipher nonce salt reader writer buffer frame payload stage verify commit digest counter window block stream packet archive entry path token handle result error context options config encoder decoder limit length count offset index key value item source target request response client server cache flush seal open pack unpack`)

func genSource(n int) []byte {
	rng := rand.New(rand.NewSource(7001))
	out := make([]byte, 0, n+512)
	fn := 0
	for len(out) < n {
		a, b := ident[rng.Intn(len(ident))], ident[rng.Intn(len(ident))]
		typeName := []string{"int", "uint64", "[]byte", "string", "error"}[rng.Intn(5)]
		switch rng.Intn(6) {
		case 0:
			fn++
			out = append(out, []byte(fmt.Sprintf("func (s *%s) %s%s(%s %s) (%s, error) {\n", strings.Title(a), a, strings.Title(b), b, typeName, typeName))...)
		case 1:
			out = append(out, []byte(fmt.Sprintf("\tif %s == nil {\n\t\treturn nil, fmt.Errorf(\"%s: %%w\", err)\n\t}\n", a, b))...)
		case 2:
			out = append(out, []byte(fmt.Sprintf("\t%s := make([]byte, 0, %d) // %s buffer\n", a, 1024+rng.Intn(1<<20), b))...)
		case 3:
			out = append(out, []byte(fmt.Sprintf("\tfor i := 0; i < len(%s); i++ {\n\t\t%s = append(%s, %s[i]^0x%02x)\n\t}\n", a, b, b, a, rng.Intn(256)))...)
		case 4:
			out = append(out, []byte(fmt.Sprintf("\t// %s %s %s: handle %s and verify %s\n", a, b, ident[rng.Intn(len(ident))], ident[rng.Intn(len(ident))], ident[rng.Intn(len(ident))]))...)
		case 5:
			out = append(out, []byte("\treturn nil, nil\n}\n\n")...)
		}
	}
	return out[:n]
}

func genJSON(n int) []byte {
	rng := rand.New(rand.NewSource(424242))
	out := make([]byte, 0, n+512)
	names := []string{"ada", "linus", "grace", "ken", "margaret", "alan", "barbara", "edsger"}
	cities := []string{"Shanghai", "Suzhou", "Hangzhou", "Nanjing", "Beijing", "Chengdu"}
	tags := []string{"backend", "urgent", "review", "security", "compression", "storage", "crypto"}
	for len(out) < n {
		out = append(out, []byte(fmt.Sprintf(`{"id":%d,"name":"%s","email":"%s.%d@example.com","active":%t,"score":%.6f,"city":"%s","tags":["%s","%s"],"created_at":"2026-12-%02dT%02d:%02d:%02d+08:00","note":"%s %s %s"}`+"\n",
			rng.Intn(1000000), names[rng.Intn(len(names))], names[rng.Intn(len(names))], rng.Intn(999),
			rng.Intn(4) != 0, rng.Float64()*100, cities[rng.Intn(len(cities))], tags[rng.Intn(len(tags))], tags[rng.Intn(len(tags))],
			1+rng.Intn(28), rng.Intn(24), rng.Intn(60), rng.Intn(60), words[rng.Intn(len(words))], words[rng.Intn(len(words))], words[rng.Intn(len(words))]))...)
	}
	return out[:n]
}

func genLogs(n int) []byte {
	rng := rand.New(rand.NewSource(9911))
	out := make([]byte, 0, n+256)
	services := []string{"gateway", "auth", "billing", "search", "storage"}
	paths := []string{"/api/v1/orders", "/api/v1/users", "/api/v2/search", "/healthz", "/api/v1/files"}
	levels := []string{"INFO", "INFO", "INFO", "DEBUG", "WARN", "ERROR"}
	msgs := []string{"request completed", "cache miss", "record written", "retrying upstream", "authentication failed", "queue drained"}
	ts := time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC)
	for len(out) < n {
		ts = ts.Add(time.Duration(1+rng.Intn(40)) * time.Millisecond)
		out = append(out, []byte(fmt.Sprintf("%s %s %s request_id=%016x path=%s method=%s status=%d latency_ms=%d bytes=%d msg=%q\n",
			ts.Format("2006-01-02T15:04:05.000Z"), levels[rng.Intn(len(levels))], services[rng.Intn(len(services))],
			rng.Uint64(), paths[rng.Intn(len(paths))], []string{"GET", "POST", "PUT"}[rng.Intn(3)],
			[]int{200, 200, 200, 304, 404, 500}[rng.Intn(6)], 1+rng.Intn(900), rng.Intn(1<<20), msgs[rng.Intn(len(msgs))]))...)
	}
	return out[:n]
}

func genRandom(n int) []byte {
	out := make([]byte, n)
	x := uint64(0x9e3779b97f4a7c15)
	for i := 0; i < n; i++ {
		x ^= x >> 12
		x ^= x << 25
		x ^= x >> 27
		v := x * 0x2545F4914F6CDD1D
		out[i] = byte(v >> 56)
	}
	return out
}

func genFloats(n int) []byte {
	rng := rand.New(rand.NewSource(5150))
	out := make([]byte, 0, n+8)
	width := 1024
	for i := 0; len(out)+8 <= n; i++ {
		x, y := i%width, i/width
		v := 1000*math.Sin(float64(x)*0.011)*math.Cos(float64(y)*0.017) +
			120*math.Sin(float64(x+y)*0.0031)
		v = math.Round(v*1000) / 1000
		v += float64(rng.Intn(3)-1) * 0.001
		var b [8]byte
		binary.LittleEndian.PutUint64(b[:], math.Float64bits(v))
		out = append(out, b[:]...)
	}
	return out[:n]
}

func genLowRank(n int) []byte {
	rng := rand.New(rand.NewSource(8080))
	cols := 256
	out := make([]byte, 0, n+4)
	for i := 0; len(out)+4 <= n; i++ {
		row, col := i/cols, float64(i%cols)
		r := float64(row)
		var v float64
		v += math.Sin(r*0.031+0.2) * math.Sin(col*0.021)
		v += 0.6 * math.Cos(r*0.013+1.1) * math.Cos(col*0.037+0.5)
		v += 0.3 * math.Sin((r+col)*0.007)
		v += 0.15 * math.Cos(r*0.071) * (col - 127.5) / 128
		v += float64(rng.Intn(11)-5) * 1e-4
		var b [4]byte
		binary.LittleEndian.PutUint32(b[:], math.Float32bits(float32(v)))
		out = append(out, b[:]...)
	}
	return out[:n]
}

func genImage(n int) []byte {
	rng := rand.New(rand.NewSource(31337))
	out := make([]byte, n)
	for i := 0; i < n; i += 3 {
		p := i / 3
		x, y := float64(p%768), float64(p/768)
		r := 128 + 55*math.Sin(x*0.021) + 30*math.Cos(y*0.017)
		g := 128 + 45*math.Cos(x*0.013+y*0.009) + 25*math.Sin(y*0.031)
		b := 100 + 50*math.Sin(math.Hypot(x-400, y-300)*0.04)
		vals := [3]float64{r, g, b}
		for k := 0; k < 3 && i+k < n; k++ {
			v := int(math.Round(vals[k])) + rng.Intn(3) - 1
			if v < 0 {
				v = 0
			} else if v > 255 {
				v = 255
			}
			out[i+k] = byte(v)
		}
	}
	return out
}

func genPrecompressed(n int) []byte {
	// zstd of synthetic prose, i.e. data that is already compressed. Taking a
	// prefix keeps it incompressible for every requested size.
	src := genText(n*4 + 1<<20)
	c, err := zstdEncoder(src, zstd.SpeedDefault)
	if err != nil {
		panic(err)
	}
	if len(c) < n {
		panic("precompressed corpus too short")
	}
	return append([]byte(nil), c[:n]...)
}

var corpusNames = []string{"zeros", "text", "source", "json", "logs", "random", "floats", "lowrank", "image", "precompressed"}

func genCorpus(name string, n int) []byte {
	var b []byte
	switch name {
	case "zeros":
		b = make([]byte, n)
	case "text":
		b = genText(n)
	case "source":
		b = genSource(n)
	case "json":
		b = genJSON(n)
	case "logs":
		b = genLogs(n)
	case "random":
		b = genRandom(n)
	case "floats":
		b = genFloats(n)
	case "lowrank":
		b = genLowRank(n)
	case "image":
		b = genImage(n)
	case "precompressed":
		b = genPrecompressed(n)
	default:
		panic("unknown corpus " + name)
	}
	if len(b) != n {
		panic(fmt.Sprintf("corpus %s: got %d want %d", name, len(b), n))
	}
	return b
}

// ---------------------------------------------------------------- measurement

type heapWatch struct {
	quit chan struct{}
	done chan struct{}
	peak uint64
}

func startHeapWatch() *heapWatch {
	w := &heapWatch{quit: make(chan struct{}), done: make(chan struct{})}
	go func() {
		defer close(w.done)
		t := time.NewTicker(time.Millisecond)
		defer t.Stop()
		var ms runtime.MemStats
		for {
			select {
			case <-t.C:
				runtime.ReadMemStats(&ms)
				if ms.HeapAlloc > atomic.LoadUint64(&w.peak) {
					atomic.StoreUint64(&w.peak, ms.HeapAlloc)
				}
			case <-w.quit:
				return
			}
		}
	}()
	return w
}

func (w *heapWatch) stop() uint64 {
	close(w.quit)
	<-w.done
	return atomic.LoadUint64(&w.peak)
}

type timing struct {
	dur  time.Duration
	peak uint64
}

func measure(fn func() error) (timing, error) {
	runtime.GC()
	w := startHeapWatch()
	t0 := time.Now()
	err := fn()
	d := time.Since(t0)
	peak := w.stop()
	return timing{dur: d, peak: peak}, err
}

// block stream format (prototype):
//   u16 version? -> kept in outer header; per block:
//   codec_id(1) || uvarint(raw_len) || uvarint(comp_len) || payload
type blockPick struct {
	codec string
	id    byte
	raw   int
	comp  int
}

func encodeAutoBlockStream(src []byte, blockSize int, cs map[string]codec) (out []byte, picks []blockPick, err error) {
	if blockSize <= 0 {
		return nil, nil, fmt.Errorf("bad block size")
	}
	for off := 0; off < len(src); off += blockSize {
		end := off + blockSize
		if end > len(src) {
			end = len(src)
		}
		block := src[off:end]
		bestID := byte(0)
		bestPayload := block
		bestPick := blockPick{codec: "raw", raw: len(block)}
		for _, name := range autoPortfolio {
			c := cs[name]
			var payload []byte
			if name == "raw" {
				payload = block
			} else {
				var e error
				payload, e = c.enc(block)
				if e != nil {
					return nil, nil, fmt.Errorf("%s block: %w", name, e)
				}
			}
			// Compare framed sizes, not bare payload sizes.
			if blockHeaderLen(len(block), len(payload))+len(payload) <
				blockHeaderLen(len(block), len(bestPayload))+len(bestPayload) {
				bestID, bestPayload, bestPick = c.id, payload, blockPick{codec: name, raw: len(block), comp: len(payload)}
			}
		}
		bestPick.id = bestID
		bestPick.comp = len(bestPayload)
		picks = append(picks, bestPick)
		out = append(out, bestID)
		out = binary.AppendUvarint(out, uint64(len(block)))
		out = binary.AppendUvarint(out, uint64(len(bestPayload)))
		out = append(out, bestPayload...)
	}
	if len(src) == 0 {
		return nil, nil, fmt.Errorf("empty corpus not benchmarked")
	}
	return out, picks, nil
}

func decodeAutoBlockStream(stream []byte, csByID map[byte]codec) ([]byte, error) {
	var out []byte
	r := bytes.NewReader(stream)
	for r.Len() > 0 {
		id, err := r.ReadByte()
		if err != nil {
			return nil, err
		}
		rawLen, err := binary.ReadUvarint(r)
		if err != nil {
			return nil, err
		}
		compLen, err := binary.ReadUvarint(r)
		if err != nil {
			return nil, err
		}
		if rawLen > 16<<20 || compLen > 16<<20+1<<20 {
			return nil, fmt.Errorf("declared block size exceeds prototype limit")
		}
		payload := make([]byte, int(compLen))
		if _, err := io.ReadFull(r, payload); err != nil {
			return nil, err
		}
		c, ok := csByID[id]
		if !ok {
			return nil, fmt.Errorf("unknown codec id %d", id)
		}
		b, err := c.dec(payload)
		if err != nil {
			return nil, err
		}
		if len(b) != int(rawLen) {
			return nil, fmt.Errorf("decoded length %d != declared %d", len(b), rawLen)
		}
		out = append(out, b...)
	}
	return out, nil
}

func sha(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

type row struct {
	corpus, method, selected string
	size, raw, comp          int
	ratio, compMS, decMS     float64
	peakMiB                  float64
	roundtrip                bool
}

func writeCSV(path string, header []string, rows [][]string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()
	w := csv.NewWriter(f)
	if err := w.Write(header); err != nil {
		return err
	}
	for _, r := range rows {
		if err := w.Write(r); err != nil {
			return err
		}
	}
	w.Flush()
	return w.Error()
}

func runMatrix(outPath string, sizes []int, wanted []string) error {
	cs := makeCodecs()
	byID := make(map[byte]codec)
	for _, c := range cs {
		byID[c.id] = c
	}
	header := []string{"corpus", "size", "method", "raw_bytes", "comp_bytes", "ratio", "comp_ms", "decomp_ms", "peak_heap_mib", "roundtrip", "selected"}
	var rows [][]string

	for _, cn := range wanted {
		for _, n := range sizes {
			rawBytes := genCorpus(cn, n)
			runSingle := func(method string, comp []byte, encT timing, decMS float64, maxPeak uint64, sel string, decodeErr error) {
				ok := decodeErr == nil
				_ = ok
				rows = append(rows, []string{cn, strconv.Itoa(n), method, strconv.Itoa(n), strconv.Itoa(len(comp)),
					fmt.Sprintf("%.4f", float64(len(comp))/float64(n)), fmt.Sprintf("%.3f", float64(encT.dur.Microseconds())/1000),
					fmt.Sprintf("%.3f", decMS), fmt.Sprintf("%.3f", float64(maxPeak)/(1<<20)), strconv.FormatBool(ok), sel})
			}

			for _, name := range singleMethods {
				c := cs[name]
				var comp []byte
				var et timing
				var err error
				if name == "raw" {
					comp = make([]byte, wholeHeaderLen+len(rawBytes))
					copy(comp[wholeHeaderLen:], rawBytes)
				} else {
					et, err = measure(func() error { comp, err = c.enc(rawBytes); return err })
					if err != nil {
						return fmt.Errorf("%s/%d/%s encode: %w", cn, n, name, err)
					}
					comp = append(make([]byte, wholeHeaderLen), comp...)
				}
				if name == "raw" {
					et, _ = measure(func() error { return nil })
				}
				var dec []byte
				var dt timing
				payload := comp[wholeHeaderLen:]
				if name == "raw" {
					dt, _ = measure(func() error { dec = append([]byte(nil), payload...); return nil })
				} else {
					dt, err = measure(func() error { dec, err = c.dec(payload); return err })
					if err != nil {
						return fmt.Errorf("%s/%d/%s decode: %w", cn, n, name, err)
					}
				}
				if !bytes.Equal(dec, rawBytes) {
					return fmt.Errorf("%s/%d/%s roundtrip mismatch", cn, n, name)
				}
				peak := et.peak
				if dt.peak > peak {
					peak = dt.peak
				}
				runSingle(name, comp, et, float64(dt.dur.Microseconds())/1000, peak, name, nil)
			}

			// Whole-stream auto: one codec for the complete input.
			type cand struct {
				name string
				comp []byte
				id   byte
			}
			var wholeBest *cand
			var wholeEncNanos time.Duration
			var wholePeak uint64
			for _, name := range autoPortfolio {
				c := cs[name]
				var payload []byte
				var t timing
				var err error
				if name == "raw" {
					payload = rawBytes
					t.peak = uint64(len(rawBytes))
				} else {
					t, err = measure(func() error { payload, err = c.enc(rawBytes); return err })
					if err != nil {
						return fmt.Errorf("auto-whole %s/%d/%s: %w", cn, n, name, err)
					}
				}
				wholeEncNanos += t.dur
				if t.peak > wholePeak {
					wholePeak = t.peak
				}
				if wholeBest == nil || len(payload) < len(wholeBest.comp) {
					wholeBest = &cand{name: name, comp: payload, id: c.id}
				}
			}
			wholeStream := append(make([]byte, wholeHeaderLen), wholeBest.comp...)
			var wDec []byte
			dt, err := measure(func() error {
				var e error
				if wholeBest.name == "raw" {
					wDec = append([]byte(nil), wholeBest.comp...)
					return nil
				}
				wDec, e = cs[wholeBest.name].dec(wholeBest.comp)
				return e
			})
			if err != nil || !bytes.Equal(wDec, rawBytes) {
				return fmt.Errorf("auto-whole %s/%d decode/roundtrip: %v", cn, n, err)
			}
			rows = append(rows, []string{cn, strconv.Itoa(n), "auto-whole", strconv.Itoa(n), strconv.Itoa(len(wholeStream)),
				fmt.Sprintf("%.4f", float64(len(wholeStream))/float64(n)), fmt.Sprintf("%.3f", float64(wholeEncNanos.Microseconds())/1000),
				fmt.Sprintf("%.3f", float64(dt.dur.Microseconds())/1000), fmt.Sprintf("%.3f", float64(max64(wholePeak, dt.peak))/(1<<20)), "true", wholeBest.name})

			// Independent blocks with per-block auto portfolio.
			for _, bs := range []int{4 << 20, 8 << 20, 16 << 20} {
				label := fmt.Sprintf("auto-block-%dMiB", bs>>20)
				var stream []byte
				var picks []blockPick
				et, err := measure(func() error {
					var e error
					stream, picks, e = encodeAutoBlockStream(rawBytes, bs, cs)
					return e
				})
				if err != nil {
					return fmt.Errorf("%s/%d/%s encode: %w", cn, n, label, err)
				}
				var selected []string
				for _, p := range picks {
					selected = append(selected, fmt.Sprintf("%s:%d>%d", p.codec, p.raw, p.comp))
				}
				var d2 []byte
				dt, err := measure(func() error {
					var e error
					d2, e = decodeAutoBlockStream(stream, byID)
					return e
				})
				if err != nil || !bytes.Equal(d2, rawBytes) {
					return fmt.Errorf("%s/%d/%s decode/roundtrip: %v", cn, n, label, err)
				}
				rows = append(rows, []string{cn, strconv.Itoa(n), label, strconv.Itoa(n), strconv.Itoa(len(stream)),
					fmt.Sprintf("%.4f", float64(len(stream))/float64(n)), fmt.Sprintf("%.3f", float64(et.dur.Microseconds())/1000),
					fmt.Sprintf("%.3f", float64(dt.dur.Microseconds())/1000), fmt.Sprintf("%.3f", float64(max64(et.peak, dt.peak))/(1<<20)), "true", strings.Join(selected, " | ")})
				fmt.Fprintf(os.Stderr, "done %-14s %8d %-17s ratio=%.4f comp=%.0fms dec=%.0fms\n", cn, n, label,
					float64(len(stream))/float64(n), float64(et.dur.Milliseconds()), float64(dt.dur.Milliseconds()))
			}
			fmt.Fprintf(os.Stderr, "finished corpus=%s size=%d\n", cn, n)
		}
	}
	if err := writeCSV(outPath, header, rows); err != nil {
		return err
	}
	fmt.Printf("wrote %d rows to %s\n", len(rows), outPath)
	return nil
}

func max64(a, b uint64) uint64 {
	if a > b {
		return a
	}
	return b
}

// runBlocksOnly measures just the per-block auto streams (for extra block
// sizes such as 1 MiB) without re-running the explicit-codec matrix.
func runBlocksOnly(outPath string, sizes []int, wanted []string, blocks []int) error {
	cs := makeCodecs()
	byID := make(map[byte]codec)
	for _, c := range cs {
		byID[c.id] = c
	}
	header := []string{"corpus", "size", "method", "raw_bytes", "comp_bytes", "ratio", "comp_ms", "decomp_ms", "peak_heap_mib", "roundtrip", "selected"}
	var rows [][]string
	for _, cn := range wanted {
		for _, n := range sizes {
			raw := genCorpus(cn, n)
			for _, bs := range blocks {
				label := fmt.Sprintf("auto-block-%dMiB", bs>>20)
				var stream []byte
				var picks []blockPick
				et, err := measure(func() error {
					var e error
					stream, picks, e = encodeAutoBlockStream(raw, bs, cs)
					return e
				})
				if err != nil {
					return err
				}
				var dec []byte
				dt, err := measure(func() error {
					var e error
					dec, e = decodeAutoBlockStream(stream, byID)
					return e
				})
				if err != nil || !bytes.Equal(dec, raw) {
					return fmt.Errorf("%s/%d/%s roundtrip: %v", cn, n, label, err)
				}
				var selected []string
				for _, p := range picks {
					selected = append(selected, fmt.Sprintf("%s:%d>%d", p.codec, p.raw, p.comp))
				}
				rows = append(rows, []string{cn, strconv.Itoa(n), label, strconv.Itoa(n), strconv.Itoa(len(stream)),
					fmt.Sprintf("%.4f", float64(len(stream))/float64(n)), fmt.Sprintf("%.3f", float64(et.dur.Microseconds())/1000),
					fmt.Sprintf("%.3f", float64(dt.dur.Microseconds())/1000), fmt.Sprintf("%.3f", float64(max64(et.peak, dt.peak))/(1<<20)), "true", strings.Join(selected, " | ")})
				fmt.Fprintf(os.Stderr, "done %-14s %8d %-17s ratio=%.4f comp=%.0fms\n", cn, n, label, float64(len(stream))/float64(n), float64(et.dur.Milliseconds()))
			}
		}
	}
	return writeCSV(outPath, header, rows)
}

// runDeterminism compresses every method twice and compares the bytes.
func runDeterminism(outPath string) error {
	cs := makeCodecs()
	var rows [][]string
	rows = append(rows, []string{"corpus", "size", "method", "identical", "sha256_a", "sha256_b"})
	for _, cn := range []string{"text", "json", "random", "image"} {
		const n = 1 << 20
		raw := genCorpus(cn, n)
		for _, name := range singleMethods {
			c := cs[name]
			var a, b []byte
			var err error
			if name == "raw" {
				a, b = raw, raw
			} else {
				a, err = c.enc(raw)
				if err != nil {
					return err
				}
				b, err = c.enc(raw)
				if err != nil {
					return err
				}
			}
			rows = append(rows, []string{cn, strconv.Itoa(n), name, strconv.FormatBool(bytes.Equal(a, b)), sha(a), sha(b)})
		}
		for _, bs := range []int{4 << 20, 8 << 20, 16 << 20} {
			a, _, err := encodeAutoBlockStream(raw, bs, cs)
			if err != nil {
				return err
			}
			b, _, err := encodeAutoBlockStream(raw, bs, cs)
			if err != nil {
				return err
			}
			rows = append(rows, []string{cn, strconv.Itoa(n), fmt.Sprintf("auto-block-%dMiB", bs>>20), strconv.FormatBool(bytes.Equal(a, b)), sha(a), sha(b)})
		}
	}
	return writeCSV(outPath, rows[0], rows[1:])
}

// countingReader records how many bytes the decoder pulled from the source.
type countingReader struct {
	r io.Reader
	n int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

func decodeCounting(name string, comp []byte) (out []byte, err error, consumed int) {
	cr := &countingReader{r: bytes.NewReader(comp)}
	switch {
	case strings.HasPrefix(name, "flate"):
		r := flate.NewReader(cr)
		out, err = io.ReadAll(r)
		_ = r.Close()
	case strings.HasPrefix(name, "zstd"):
		var d *zstd.Decoder
		d, err = zstd.NewReader(cr, zstd.WithDecoderMaxWindow(zstdDecodeMaxWin), zstd.WithDecoderConcurrency(1))
		if err != nil {
			return nil, err, int(cr.n)
		}
		out, err = io.ReadAll(d)
		d.Close()
	case strings.HasPrefix(name, "brotli"):
		out, err = io.ReadAll(brotli.NewReader(cr))
	case strings.HasPrefix(name, "xz"):
		var r *xz.Reader
		r, err = (xz.ReaderConfig{DictCap: xzDecodeDictCap, SingleStream: true}).NewReader(cr)
		if err == nil {
			out, err = io.ReadAll(r)
		}
	}
	return out, err, int(cr.n)
}

func runStrictness(outPath string) error {
	cs := makeCodecs()
	raw := genText(1 << 20)
	header := []string{"codec", "case", "input_bytes", "decoded_bytes", "err", "equals_original", "consumed_bytes"}
	var rows [][]string
	for _, name := range []string{"flate-9", "zstd-19", "brotli-9", "xz-6"} {
		comp, err := cs[name].enc(raw)
		if err != nil {
			return err
		}
		frame := append(append([]byte(nil), comp...), comp...) // two concatenated members
		flipped := append([]byte(nil), comp...)
		flipped[len(flipped)/2] ^= 0x40
		cases := []struct {
			label string
			data  []byte
		}{
			{"valid", comp},
			{"truncated_1", comp[:len(comp)-1]},
			{"truncated_16", comp[:len(comp)-16]},
			{"append_zeros_4", append(append([]byte(nil), comp...), 0, 0, 0, 0)},
			{"append_second_member", frame},
			{"flip_middle_byte", flipped},
		}
		for _, tc := range cases {
			out, derr, consumed := decodeCounting(name, tc.data)
			errStr := ""
			if derr != nil {
				errStr = derr.Error()
			}
			ok := derr == nil && bytes.Equal(out, raw)
			rows = append(rows, []string{name, tc.label, strconv.Itoa(len(tc.data)), strconv.Itoa(len(out)), errStr, strconv.FormatBool(ok), strconv.Itoa(consumed)})
			fmt.Printf("%-9s %-22s decoded=%-8d err=%-55q equal=%v consumed=%d/%d\n", name, tc.label, len(out), errStr, ok, consumed, len(tc.data))
		}
	}
	return writeCSV(outPath, header, rows)
}

func splitList(s string) []string {
	var out []string
	for _, x := range strings.Split(s, ",") {
		x = strings.TrimSpace(x)
		if x != "" {
			out = append(out, x)
		}
	}
	return out
}

func main() {
	mode := flag.String("mode", "matrix", "matrix|det|strict")
	out := flag.String("out", "", "output CSV path")
	sizeStr := flag.String("sizes", "4096,65536,1048576,8388608", "comma-separated sizes")
	corpora := flag.String("corpora", strings.Join(corpusNames, ","), "comma-separated corpus names")
	blockStr := flag.String("blocks", "4,8,16", "comma-separated block sizes in MiB for mode=blocks")
	flag.Parse()
	if *out == "" {
		*out = filepath.Join("results", *mode+".csv")
	}
	var err error
	switch *mode {
	case "matrix":
		var sizes []int
		for _, s := range splitList(*sizeStr) {
			v, e := strconv.Atoi(s)
			if e != nil {
				panic(e)
			}
			sizes = append(sizes, v)
		}
		err = runMatrix(*out, sizes, splitList(*corpora))
	case "det":
		err = runDeterminism(*out)
	case "strict":
		err = runStrictness(*out)
	case "blocks":
		var sizes, blocks []int
		for _, s := range splitList(*sizeStr) {
			v, e := strconv.Atoi(s)
			if e != nil {
				panic(e)
			}
			sizes = append(sizes, v)
		}
		for _, s := range splitList(*blockStr) {
			v, e := strconv.Atoi(s)
			if e != nil {
				panic(e)
			}
			blocks = append(blocks, v<<20)
		}
		err = runBlocksOnly(*out, sizes, splitList(*corpora), blocks)
	default:
		err = fmt.Errorf("unknown mode")
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "ERROR:", err)
		os.Exit(1)
	}
}
