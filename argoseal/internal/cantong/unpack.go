package cantong

import (
	"archive/tar"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"

	"argoseal"
	"argoseal/internal/privatefs"
)

const (
	// defaultMaxOutput bounds the decompressed tar byte stream (headers, file
	// payloads and tar padding all count) for one unpack invocation.
	defaultMaxOutput = uint64(8) << 30
	// maxTarEntries is a fixed, documented entry-count budget for this prototype.
	maxTarEntries = uint64(1_000_000)
)

// cmdUnpack implements:
//
//	cantong unpack -i ARCHIVE -o OUT_DIR --vault VAULT [--passphrase-file FILE] [--max-output SIZE]
func cmdUnpack(args []string, stdout, stderr io.Writer) (err error) {
	pa, err := parseArgs(args, map[string]flagSpec{
		"input":           {},
		"output":          {},
		"vault":           {},
		"passphrase-file": {},
		"max-output":      {},
	})
	if err != nil {
		return err
	}
	if pa.help {
		fmt.Fprint(stdout, unpackHelpText)
		return nil
	}
	if len(pa.positionals) != 0 {
		return usageErr("unpack 只接受 -i 输入，不接受额外位置参数")
	}
	inputPath, ok := pa.one("input")
	if !ok {
		return usageErr("缺少 -i 输入路径")
	}
	if err := rejectDash(inputPath, "输入"); err != nil {
		return err
	}
	outPath, ok := pa.one("output")
	if !ok {
		return usageErr("缺少 -o 新目录路径")
	}
	if err := rejectDash(outPath, "输出"); err != nil {
		return err
	}
	vaultPath, ok := pa.one("vault")
	if !ok {
		return usageErr("缺少 --vault VAULT")
	}
	if err := rejectDash(vaultPath, "Vault"); err != nil {
		return err
	}
	passFile, passGiven := pa.one("passphrase-file")

	maxOutput := defaultMaxOutput
	if s, ok := pa.one("max-output"); ok {
		n, perr := parseByteSize(s)
		if perr != nil || n > math.MaxInt64 {
			return usageErr("无效 --max-output %q（需要正的字节数，可带 K/M/G/T 后缀）", s)
		}
		maxOutput = n
	}

	return UnpackFile(inputPath, outPath, vaultPath, passFile, passGiven, maxOutput, stderr)
}

// UnpackFile performs the audited native A2-S/CTP1 decode and atomic commit.
// It is shared by cantong unpack, ctzip unpack, ctzip extract and the portable
// bridge's pre-authenticated .ctar input path.
func UnpackFile(inputPath, outPath, vaultPath, passFile string, passGiven bool, maxOutput uint64, stderr io.Writer) (err error) {
	if err := checkRegularSource(inputPath, "输入归档"); err != nil {
		return err
	}
	if err := checkRegularSource(vaultPath, "Vault"); err != nil {
		return err
	}
	absOut, err := destinationAbsent(outPath)
	if err != nil {
		return err
	}
	if err := checkOutputParent(absOut); err != nil {
		return err
	}

	src, err := os.Open(inputPath)
	if err != nil {
		return ioErr("无法打开输入归档")
	}
	defer src.Close()

	// Inspect only parses the unauthenticated A2 Header. It lets us reject
	// A2-X (suite 5) and payload_kind=2 before spending an Argon2id unlock or
	// starting to decode anything. A2Open below performs all authentication.
	hdr, err := argoseal.A2Inspect(src, nil)
	if err != nil {
		return err
	}
	if hdr.Suite != argoseal.A2SuiteStable || hdr.PayloadKind != 1 || hdr.TransformID != 0 || hdr.Version != argoseal.A2Version {
		return fmt.Errorf("%w: cantong unpack 仅接受 A2-S (suite=4, transform=0) 的 payload_kind=1 归档；此归档 suite=%d payload_kind=%d transform=%d",
			argoseal.ErrUnsupported, hdr.Suite, hdr.PayloadKind, hdr.TransformID)
	}
	if _, err := src.Seek(0, io.SeekStart); err != nil {
		return ioErr("无法重新定位输入归档")
	}

	// Unlock the Vault. The Vault must be a regular file <= 1 MiB; ParseVault
	// validates its header before any Argon2id allocation.
	vaultBytes, err := readVaultFile(vaultPath)
	if err != nil {
		return err
	}
	pass, err := obtainPassphrase(passFile, passGiven, "请输入 Vault 口令: ", stderr)
	if err != nil {
		zeroBytes(vaultBytes)
		return err
	}
	defer zeroBytes(pass)
	vault, err := argoseal.ParseVault(vaultBytes, pass, nil)
	zeroBytes(vaultBytes)
	if err != nil {
		return err
	}
	defer vault.Close()

	parent := filepath.Dir(absOut)
	base := filepath.Base(absOut)
	if base == "." || base == string(filepath.Separator) || base == "" {
		return usageErr("无效的输出目录")
	}
	staging, err := privatefs.CreateTempDir(parent, base+".cantong-partial-")
	if err != nil {
		return ioErr("无法在输出目录创建私有 staging 目录: %v", err)
	}
	committed := false
	defer func() {
		if committed {
			return
		}
		if rmErr := os.RemoveAll(staging); rmErr != nil {
			err = addCleanupFailure(err)
		}
	}()

	if err := unpackStream(src, staging, vault, maxOutput); err != nil {
		return err
	}
	if err := argoseal.RenameNoReplace(staging, absOut); err != nil {
		return err
	}
	committed = true
	return nil
}

// unpackStream wires the reverse pipeline:
//
//	archive file -> argoseal.A2Open -> io.Pipe -> CTP1 header -> (xz.Reader | raw) -> budgetReader -> tar.Reader -> staging
//
// A2Open runs in one goroutine; extraction runs on the calling goroutine.
// A2Open authenticates each record's tag before handing that record's plaintext
// bytes to the pipe, so decoding may run while later records and the A2 Footer
// have not been read yet. This function only returns nil after the decoder
// reached EOF and the A2Open goroutine returned nil too (Footer/EOF
// authenticated, no trailing A2 data). Only then does the caller rename staging
// to the final OUT_DIR.
//
// Error precedence (implemented by combineUnpackErrors):
//   - An A2 authentication failure always wins (exit 3, even when xz/tar saw
//     garbage first). A2Open's io.Copy error path calls r.Close but discards
//     Close's error, so an early extractor failure must NOT close the read side
//     of the pipe. Instead unpackStream drains and discards the remaining
//     plaintext, letting A2Open finish its normal r.Close()/Footer validation
//     path. This applies to every early exit: unsafe tar/collision, bad CTP1
//     header, xz/tar errors, --max-output limits and local staging I/O errors.
//   - Otherwise the extractor's policy rejection (unsafe tar/collision) or its
//     local CLI error (e.g. staging write failure) remains primary.
//   - Otherwise a non-nil A2Open result wins over the downstream xz/tar symptom.
//   - Otherwise the extractor error is returned.
//
// The drain is bounded by A2Open's own MaxOutputBytes guard (maxOutput+10
// opaque bytes). If that guard trips before the Footer is reached, the Footer
// cannot be authenticated; combineUnpackErrors then returns the A2 resource
// error unless the extractor had already produced a policy rejection or a local
// CLI error.
func unpackStream(src io.Reader, staging string, vault *argoseal.Vault, maxOutput uint64) error {
	pr, pw := io.Pipe()
	decDone := make(chan error, 1)
	go func() {
		// MaxOutputBytes here bounds the opaque payload as A2 decodes it (the
		// CTP1 header plus the xz/raw tar bytes), with an allowance for the
		// fixed 10-byte inner header. It is NOT the decompressed-size limit:
		// the independent budgetReader on the other side of the pipe enforces
		// --max-output on the tar byte stream after xz decoding.
		a2Limit := maxOutput
		if a2Limit > ^uint64(0)-uint64(ctp1HeaderSize) {
			a2Limit = ^uint64(0)
		} else {
			a2Limit += uint64(ctp1HeaderSize)
		}
		_, derr := argoseal.A2Open(pw, src, vault, &argoseal.A2OpenOptions{MaxOutputBytes: a2Limit})
		if derr != nil {
			_ = pw.CloseWithError(derr)
		} else {
			_ = pw.Close()
		}
		decDone <- derr
	}()

	streamErr := extractCTP1Payload(pr, staging, maxOutput)

	if streamErr != nil {
		// Do NOT close the read side here: that would make A2Open's write fail
		// and take the library's io.Copy error path, which drops r.Close's
		// authentication error. Draining lets A2Open reach the normal Close
		// path. If A2Open already failed, pw is already closed and this returns
		// immediately. Discarding is safe: output so far exists only in private
		// staging, which the caller removes unless the whole call succeeds.
		_, _ = io.Copy(io.Discard, pr)
	}
	_ = pr.Close()
	decErr := <-decDone
	return combineUnpackErrors(streamErr, decErr)
}

// combineUnpackErrors applies the precedence documented on unpackStream.
func combineUnpackErrors(streamErr, decErr error) error {
	if errors.Is(decErr, argoseal.ErrAuthentication) {
		return decErr
	}
	if streamErr != nil {
		if isExtractorPolicyError(streamErr) {
			return streamErr
		}
		// A local CLI error (for example staging write failure) is a primary
		// I/O result, not a symptom of anything A2Open reports while draining.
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

func isExtractorPolicyError(err error) bool {
	return errors.Is(err, argoseal.ErrUnsafeArchive) ||
		errors.Is(err, argoseal.ErrArchiveCollision) ||
		errors.Is(err, argoseal.ErrDestinationExists)
}

// classifyStreamError preserves errors that already carry an argoseal or CLI
// category and wraps everything else coming out of the xz/tar layer as a
// format error (exit 4). It intentionally uses %v for the inner error: an
// unknown xz/tar error must not accidentally match an authentication sentinel.
func classifyStreamError(err error) error {
	if err == nil {
		return nil
	}
	for _, s := range []error{
		argoseal.ErrAuthentication, argoseal.ErrFormat, argoseal.ErrUnsupported, argoseal.ErrTruncated,
		argoseal.ErrTrailingData, argoseal.ErrResourceLimit, argoseal.ErrInvalidArgument,
		argoseal.ErrUnsafeArchive, argoseal.ErrArchiveCollision, argoseal.ErrDestinationExists,
	} {
		if errors.Is(err, s) {
			return err
		}
	}
	var ce *cliError
	if errors.As(err, &ce) {
		return err
	}
	return fmt.Errorf("%w: 内层 xz/tar 流无效: %v", argoseal.ErrFormat, err)
}

// budgetReader limits the total number of decompressed bytes read from the xz
// stream. Unlike io.LimitReader it distinguishes "exactly at the limit, then
// EOF" (allowed) from "more bytes exist after the limit" (ErrResourceLimit).
type budgetReader struct {
	r         io.Reader
	remaining uint64
	limit     uint64
}

func (b *budgetReader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if b.remaining == 0 {
		// Probe for one more byte so an exact-fit stream still ends cleanly.
		var probe [1]byte
		n, err := b.r.Read(probe[:])
		if n > 0 {
			return 0, fmt.Errorf("%w: xz 解压输出超过 --max-output %d 字节", argoseal.ErrResourceLimit, b.limit)
		}
		return 0, err
	}
	if uint64(len(p)) > b.remaining {
		p = p[:int(b.remaining)]
	}
	n, err := b.r.Read(p)
	b.remaining -= uint64(n)
	return n, err
}

// extractCTP1Payload reads the fixed CTP1 inner header, selects the decoder it
// names, and extracts only canonical regular files and directories from the
// resulting tar byte stream into staging.
//
// codec 0 selects the raw tar stream; codec 1 selects the xz container with
// LZMA2. The codec is read from the header only: there is no magic sniffing and
// no "try xz, then raw" fallback. cantong pack currently writes codec 1 only;
// accepting codec 0 here keeps the declared format complete and tested.
//
// It returns nil only after:
//   - tar.Reader reached its end-of-archive marker,
//   - the decoder was drained to EOF with zero extra tar bytes (for codec 1,
//     this also verifies the xz block CRC64/footer and, via SingleStream, that
//     the authenticated plaintext ends exactly where the xz stream ends),
//   - the independent budgetReader accepted no more than maxOutput bytes of
//     tar stream (headers, payloads and tar padding all count).
func extractCTP1Payload(r io.Reader, staging string, maxOutput uint64) error {
	var hdr [ctp1HeaderSize]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return fmt.Errorf("%w: 内层载荷缺少完整的 %d 字节 CTP1 头", argoseal.ErrFormat, ctp1HeaderSize)
		}
		return classifyStreamError(err)
	}
	codec, err := parseCTP1Header(hdr[:])
	if err != nil {
		return err
	}
	var decoded io.Reader
	switch codec {
	case ctp1CodecRawTar:
		decoded = r
	case ctp1CodecXZ:
		xr, xerr := newXZReader(r)
		if xerr != nil {
			return classifyStreamError(xerr)
		}
		decoded = xr
	default:
		// parseCTP1Header already rejects this; keep the dispatch explicit.
		return fmt.Errorf("%w: 不支持的 CTP1 codec %d", argoseal.ErrUnsupported, codec)
	}
	return extractTarStream(decoded, staging, maxOutput)
}

// extractTarStream applies the prototype's strict tar rules to an already
// decoded tar stream. For codec 1 the drain at the end also verifies the xz
// footer/CRC64 and SingleStream; for raw tar it rejects trailing bytes.
func extractTarStream(decoded io.Reader, staging string, maxOutput uint64) error {
	return extractTarStreamMode(decoded, staging, maxOutput, false)
}

// extractTarStreamMode is the shared strict extractor. allowZeroPadding is
// enabled only by the cross-format tar adapter: ordinary tar writers commonly
// append zero blocks beyond the two-block end marker. Only all-zero trailing
// bytes are tolerated, and they still count against maxOutput. Native CTP1
// extraction always uses allowZeroPadding=false and remains byte-exact.
func extractTarStreamMode(decoded io.Reader, staging string, maxOutput uint64, allowZeroPadding bool) error {
	br := &budgetReader{r: decoded, remaining: maxOutput, limit: maxOutput}
	tr := tar.NewReader(br)
	tracker := newNameTracker()
	var entries uint64

	for {
		th, nextErr := tr.Next()
		if nextErr == io.EOF {
			break
		}
		if nextErr != nil {
			return classifyTarReadError(nextErr)
		}
		entries++
		if entries > maxTarEntries {
			return fmt.Errorf("%w: tar 条目数超过上限 %d", argoseal.ErrResourceLimit, maxTarEntries)
		}
		isDir, herr := tarHeaderKind(th)
		if herr != nil {
			return herr
		}
		name, nerr := tracker.add(th.Name, isDir)
		if nerr != nil {
			return nerr
		}
		dstPath := filepath.Join(staging, filepath.FromSlash(name))
		// Belt-and-suspenders after name validation: the final path must be
		// strictly below the private staging root.
		if !pathWithin(staging, dstPath) || foldPath(dstPath) == foldPath(staging) {
			return fmt.Errorf("%w: 条目 %s 解析后不在 staging 目录内", argoseal.ErrUnsafeArchive, quoteName(name))
		}

		if isDir {
			if mkErr := os.MkdirAll(dstPath, 0700); mkErr != nil {
				return ioErr("创建解包目录失败: %v", mkErr)
			}
			continue
		}
		if mkErr := os.MkdirAll(filepath.Dir(dstPath), 0700); mkErr != nil {
			return ioErr("创建解包父目录失败: %v", mkErr)
		}
		f, openErr := os.OpenFile(dstPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if openErr != nil {
			if errors.Is(openErr, os.ErrExist) {
				return fmt.Errorf("%w: 条目 %s 已存在", argoseal.ErrArchiveCollision, quoteName(name))
			}
			return ioErr("创建解包文件失败: %v", openErr)
		}
		n, readErr, writeErr := copyExact(f, tr, th.Size)
		if writeErr != nil {
			_ = f.Close()
			return ioErr("写入解包文件 %s 失败: %v", quoteName(name), writeErr)
		}
		if readErr != nil {
			_ = f.Close()
			if errors.Is(readErr, io.EOF) || errors.Is(readErr, io.ErrUnexpectedEOF) {
				return fmt.Errorf("%w: tar 条目 %s 短于其声明大小", argoseal.ErrFormat, quoteName(name))
			}
			return classifyStreamError(readErr)
		}
		if n != th.Size {
			_ = f.Close()
			return fmt.Errorf("%w: tar 条目 %s 短于其声明大小", argoseal.ErrFormat, quoteName(name))
		}
		// Restore only the executable bit, and do so privately: regular files
		// are 0600, executable files and all directories are 0700.
		if th.Mode&0111 != 0 {
			if chErr := f.Chmod(0700); chErr != nil {
				_ = f.Close()
				return ioErr("设置解包文件权限失败: %v", chErr)
			}
		}
		if closeErr := f.Close(); closeErr != nil {
			return ioErr("关闭解包文件失败: %v", closeErr)
		}
	}

	// Drain the selected decoder to EOF. For codec 1 this verifies the xz
	// footer/CRC64 and, via SingleStream, that no authenticated plaintext
	// follows the xz stream. For codec 0 it simply consumes the remaining raw
	// tar bytes so any byte after the tar end marker is detected below.
	// The A2 Footer/EOF is validated separately by the A2Open goroutine before
	// unpackStream returns nil and before cmdUnpack commits staging.
	if allowZeroPadding {
		buf := make([]byte, 32*1024)
		// POSIX tar tools commonly pad the final record to a 10240-byte
		// blocking factor. tar.Reader has already consumed the two zero end
		// blocks; allow only zero bytes up to the next 10240-byte record
		// boundary. Padding beyond that boundary (or any non-zero byte) is
		// trailing data and fails.
		consumed := maxOutput - br.remaining
		remaining := (uint64(10240) - consumed%uint64(10240)) % uint64(10240)
		for remaining > 0 {
			want := uint64(len(buf))
			if want > remaining {
				want = remaining
			}
			n, rerr := br.Read(buf[:int(want)])
			for _, b := range buf[:n] {
				if b != 0 {
					return fmt.Errorf("%w: tar 结束标记之后存在非零尾随数据", argoseal.ErrTrailingData)
				}
			}
			remaining -= uint64(n)
			if rerr == io.EOF {
				return nil
			}
			if rerr != nil {
				return classifyStreamError(rerr)
			}
		}
		var probe [1]byte
		for emptyReads := 0; emptyReads < 100; emptyReads++ {
			n, rerr := br.Read(probe[:])
			if n > 0 {
				return fmt.Errorf("%w: tar 结束标记之后存在超过 10240 字节记录块边界的零填充或尾随数据", argoseal.ErrTrailingData)
			}
			if rerr == io.EOF {
				return nil
			}
			if rerr != nil {
				return classifyStreamError(rerr)
			}
		}
		return fmt.Errorf("%w: tar 尾部探测无进展", argoseal.ErrFormat)
	}
	n, drainErr := io.Copy(io.Discard, br)
	if drainErr != nil {
		return classifyStreamError(drainErr)
	}
	if n != 0 {
		return fmt.Errorf("%w: tar 结束标记之后还有 %d 字节数据", argoseal.ErrTrailingData, n)
	}
	return nil
}

// copyExact copies exactly size bytes from src to dst, attributing read and
// write failures separately so a local disk error is not misreported as an
// archive format error.
func copyExact(dst io.Writer, src io.Reader, size int64) (written int64, readErr, writeErr error) {
	if size == 0 {
		return 0, nil, nil
	}
	buf := make([]byte, 32*1024)
	emptyReads := 0
	for written < size {
		want := int64(len(buf))
		if rem := size - written; rem < want {
			want = rem
		}
		rn, rerr := src.Read(buf[:want])
		if rn > 0 {
			emptyReads = 0
			wn, werr := dst.Write(buf[:rn])
			if wn > 0 {
				written += int64(wn)
			}
			if werr != nil {
				return written, nil, werr
			}
			if wn != rn {
				return written, nil, io.ErrShortWrite
			}
		} else {
			emptyReads++
			if emptyReads > 100 {
				return written, io.ErrNoProgress, nil
			}
		}
		if rerr != nil {
			if rerr == io.EOF && written == size {
				return written, nil, nil
			}
			return written, rerr, nil
		}
	}
	return written, nil, nil
}
