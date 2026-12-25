package cantong

import (
	"archive/tar"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"argoseal"
	"argoseal/internal/privatefs"
)

const maxRecipientJSONSize = 16 << 10

// cmdPack implements:
//
//	cantong pack --to RECIPIENT [--to RECIPIENT ...] -o OUT.ctar [--level 1..9] INPUT_DIR
func cmdPack(args []string, stdout, stderr io.Writer) (err error) {
	pa, err := parseArgs(args, map[string]flagSpec{
		"to":     {repeatable: true},
		"output": {},
		"level":  {},
	})
	if err != nil {
		return err
	}
	if pa.help {
		fmt.Fprint(stdout, packHelpText)
		return nil
	}
	srcDir, err := requireOnePositional(pa, "源目录")
	if err != nil {
		return err
	}
	outPath, ok := pa.one("output")
	if !ok {
		return usageErr("缺少 -o 输出路径")
	}
	if err := rejectDash(outPath, "输出"); err != nil {
		return err
	}
	tos := pa.values["to"]
	if len(tos) == 0 {
		return usageErr("缺少 --to 接收者公钥；至少需要一个 --to")
	}
	if len(tos) > argoseal.A2MaxSlots {
		return usageErr("--to 最多 %d 个接收者", argoseal.A2MaxSlots)
	}
	level := defaultLevel
	if s, ok := pa.one("level"); ok {
		n, convErr := strconv.Atoi(s)
		if convErr != nil {
			return usageErr("无效 --level %q（可选 1..9）", s)
		}
		if _, err := levelFrom(n); err != nil {
			return err
		}
		level = n
	}

	recipients := make([]*argoseal.RecipientPublic, 0, len(tos))
	for _, path := range tos {
		if err := rejectDash(path, "接收者公钥"); err != nil {
			return err
		}
		data, readErr := readRecipientFile(path)
		if readErr != nil {
			return readErr
		}
		r, parseErr := argoseal.ParseRecipientPublic(data)
		if parseErr != nil {
			return usageErr("接收者公钥文件无效: %v", parseErr)
		}
		recipients = append(recipients, r)
	}

	srcReal, srcInfo, err := precheckPackSource(srcDir)
	if err != nil {
		return err
	}
	absOut, err := destinationAbsent(outPath)
	if err != nil {
		return err
	}
	if err := checkOutputParent(absOut); err != nil {
		return err
	}
	if err := checkPackOutputOutsideSource(srcReal, srcInfo, absOut); err != nil {
		return err
	}

	f, staging, err := privatefs.CreateTempFile(filepath.Dir(absOut), filepath.Base(absOut)+".cantong-partial-")
	if err != nil {
		return ioErr("无法在输出目录创建私有 staging 文件: %v", err)
	}
	defer func() {
		if f != nil {
			_ = f.Close()
		}
		if staging != "" {
			if rmErr := os.Remove(staging); rmErr != nil && !errors.Is(rmErr, os.ErrNotExist) {
				err = addCleanupFailure(err)
			}
		}
	}()

	if err := packStreamToFile(f, srcReal, recipients, level); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return ioErr("同步 staging 文件失败: %v", err)
	}
	closeErr := f.Close()
	f = nil
	if closeErr != nil {
		return ioErr("关闭 staging 文件失败: %v", closeErr)
	}
	if err := argoseal.RenameNoReplace(staging, absOut); err != nil {
		return err
	}
	staging = ""
	return nil
}

func readRecipientFile(path string) ([]byte, error) {
	if err := checkRegularSource(path, "接收者公钥文件"); err != nil {
		return nil, err
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, ioErr("无法打开接收者公钥文件")
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxRecipientJSONSize+1))
	if err != nil {
		return nil, ioErr("无法读取接收者公钥文件")
	}
	if len(data) > maxRecipientJSONSize {
		return nil, fmt.Errorf("%w: 接收者公钥文件超过 %d 字节上限", argoseal.ErrResourceLimit, maxRecipientJSONSize)
	}
	return data, nil
}

// addCleanupFailure annotates a primary error when best-effort staging cleanup
// also failed. It keeps the primary exit code and errors.Is chain intact.
func addCleanupFailure(primary error) error {
	if primary == nil {
		return ioErr("清理 staging 失败")
	}
	var ce *cliError
	if errors.As(primary, &ce) {
		ce.msg += "；另外，清理 staging 失败"
		return primary
	}
	return fmt.Errorf("%w；另外，清理 staging 失败", primary)
}

// packStreamToFile wires the three streaming stages together:
//
//	writeTarStream -> tar.Writer -> xz.Writer (LZMA2) -> io.Pipe -> argoseal.A2Seal -> dst
//
// The producer runs in one goroutine and reports its own error; A2Seal runs on
// the calling goroutine. Every path waits for the producer to finish, so no
// goroutine survives a call. Stage errors are never replaced by a generic
// "pipe closed" error: a closed-pipe symptom is attributed to the stage that
// caused it. The pipe also carries the fixed 10-byte CTP1 inner header before
// the xz stream; A2Seal sees only the already-compressed opaque byte stream.
func packStreamToFile(dst *os.File, srcDir string, recipients []*argoseal.RecipientPublic, level int) error {
	pr, pw := io.Pipe()
	prodDone := make(chan error, 1)
	go func() {
		perr := writeCTP1XZPayload(pw, srcDir, level)
		if perr != nil {
			_ = pw.CloseWithError(perr)
		} else {
			_ = pw.Close()
		}
		prodDone <- perr
	}()

	// Codec Raw means "no T1 compression": the xz stream is already compressed,
	// so A2 must not spend CPU or expand it. PayloadKind stays Opaque (1).
	_, sealErr := argoseal.A2Seal(dst, pr, recipients, &argoseal.A2SealOptions{Codec: argoseal.T1CodecRaw})

	// If A2Seal returned before draining the pipe, unblock the producer. After
	// a successful A2Seal the pipe is already at EOF, so this is a no-op.
	_ = pr.CloseWithError(io.ErrClosedPipe)
	prodErr := <-prodDone
	return combinePackErrors(prodErr, sealErr)
}

// combinePackErrors picks the stage that caused the failure while preserving
// its errors.Is chain for CLI exit-code classification.
func combinePackErrors(prodErr, sealErr error) error {
	switch {
	case prodErr == nil:
		return sealErr
	case sealErr == nil:
		return prodErr
	case errors.Is(prodErr, io.ErrClosedPipe):
		// The producer only saw a closed pipe: A2Seal failed first.
		return sealErr
	case errors.Is(sealErr, io.ErrClosedPipe):
		return prodErr
	default:
		// A2Seal propagates the producer's read error unchanged, so the
		// producer's error is the root cause worth reporting.
		return prodErr
	}
}

// writeCTP1XZPayload writes the fixed 10-byte CTP1 header for codec 1
// (xz/LZMA2) followed by the deterministic tar stream compressed as one solid
// xz stream to w. It never closes w; the caller closes the pipe with the exact
// returned error (or cleanly on nil).
func writeCTP1XZPayload(w io.Writer, srcDir string, level int) error {
	hdr, err := encodeCTP1Header(ctp1CodecXZ)
	if err != nil {
		return err
	}
	if _, err := w.Write(hdr[:]); err != nil {
		return fmt.Errorf("cantong: 写入 CTP1 头: %w", err)
	}
	xw, err := newXZWriter(w, level)
	if err != nil {
		return err
	}
	tw := tar.NewWriter(xw)
	if err := writeTarStream(tw, srcDir); err != nil {
		return err
	}
	if err := tw.Close(); err != nil {
		return fmt.Errorf("cantong: 完成 tar 流: %w", err)
	}
	if err := xw.Close(); err != nil {
		return fmt.Errorf("cantong: 完成 xz 流: %w", err)
	}
	return nil
}

func displayRel(root, path string) string {
	if rel, err := filepath.Rel(root, path); err == nil {
		return filepath.ToSlash(rel)
	}
	return filepath.ToSlash(path)
}

// writeTarStream emits one PAX-compatible tar header per source file/dir:
//   - order is filepath.WalkDir's lexical order (deterministic on every OS);
//   - names are UTF-8, NFC, '/'-separated, validated with the same portable
//     rules as A2 unpack, and checked for duplicate/case-fold collisions;
//   - ModTime is the zero time, AccessTime/ChangeTime are unset, Uid/Gid are
//     0, Uname/Gname are empty, Devmajor/Devminor are 0, Xattrs are empty;
//   - directories and executable files get mode 0755, other files 0644.
//
// Only regular files and directories are accepted. Symlinks, Windows reparse
// points, devices, FIFOs and sockets abort the pack. Hard-linked regular files
// (nlink > 1) are still plain regular files: each name is stored as a full
// independent file, never as a tar link entry.
func writeTarStream(tw *tar.Writer, srcDir string) error {
	rootInfo, err := os.Lstat(srcDir)
	if err != nil {
		return err
	}
	if isLinkOrReparse(rootInfo) || !rootInfo.IsDir() {
		return fmt.Errorf("%w: 源根必须是真实目录", argoseal.ErrUnsafeArchive)
	}
	tracker := newNameTracker()
	return filepath.WalkDir(srcDir, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		if d.Type()&os.ModeSymlink != 0 || isLinkOrReparse(info) {
			return fmt.Errorf("%w: 源条目 %s 是符号链接或重解析点，拒绝打包", argoseal.ErrUnsafeArchive, quoteName(displayRel(srcDir, path)))
		}
		if path == srcDir {
			if !info.IsDir() || !os.SameFile(rootInfo, info) {
				return fmt.Errorf("%w: 源根在打包过程中发生变化", argoseal.ErrUnsafeArchive)
			}
			return nil
		}
		rel, err := filepath.Rel(srcDir, path)
		if err != nil {
			return err
		}
		raw := filepath.ToSlash(rel)
		switch {
		case info.IsDir():
			name, err := tracker.add(raw, true)
			if err != nil {
				return err
			}
			th := &tar.Header{
				Typeflag: tar.TypeDir, Name: name, Mode: 0755,
				Uid: 0, Gid: 0, Size: 0, ModTime: time.Time{}, Format: tar.FormatPAX,
			}
			return tw.WriteHeader(th)
		case info.Mode().IsRegular():
			name, err := tracker.add(raw, false)
			if err != nil {
				return err
			}
			mode := canonicalFileMode(info.Mode().Perm())
			f, err := os.Open(path)
			if err != nil {
				return err
			}
			openedInfo, statErr := f.Stat()
			if statErr != nil {
				_ = f.Close()
				return statErr
			}
			if !openedInfo.Mode().IsRegular() || !os.SameFile(info, openedInfo) {
				_ = f.Close()
				return fmt.Errorf("%w: 源条目 %s 在打包过程中类型发生变化", argoseal.ErrUnsafeArchive, quoteName(raw))
			}
			th := &tar.Header{
				Typeflag: tar.TypeReg, Name: name, Mode: mode,
				Uid: 0, Gid: 0, Size: info.Size(), ModTime: time.Time{}, Format: tar.FormatPAX,
			}
			if err := tw.WriteHeader(th); err != nil {
				_ = f.Close()
				return err
			}
			n, copyErr := io.CopyN(tw, f, info.Size())
			closeErr := f.Close()
			if copyErr != nil {
				return fmt.Errorf("cantong: 读取源条目 %s 失败: %w", quoteName(raw), copyErr)
			}
			if n != info.Size() {
				return fmt.Errorf("cantong: 源条目 %s 在打包过程中大小发生变化: %w", quoteName(raw), io.ErrUnexpectedEOF)
			}
			if closeErr != nil {
				return closeErr
			}
			return nil
		default:
			return fmt.Errorf("%w: 源条目 %s 不是普通文件或目录，拒绝打包", argoseal.ErrUnsafeArchive, quoteName(raw))
		}
	})
}

// canonicalFileMode maps a source file permission to the only two regular-file
// modes this prototype writes into tar headers. Windows has no Unix execute
// bit, so its files are always recorded as 0644; on Unix any execute bit in
// the owner/group/other triad selects 0755.
func canonicalFileMode(perm os.FileMode) int64 {
	if perm&0111 != 0 {
		return 0755
	}
	return 0644
}
