package main

import (
	"errors"
	"hash/crc32"
	"io"
	"math"
	"os"
	"strings"

	"argoseal/internal/cantong"

	"github.com/bodgit/sevenzip"
	"github.com/nwaples/rardecode/v2"
)

func extract7z(input, password string, havePassword bool, staging string, maxOutput uint64) error {
	f, err := os.Open(input)
	if err != nil {
		return ioErr("无法打开 7z 输入")
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return ioErr("无法读取 7z 输入信息")
	}
	zr, err := sevenzip.NewReaderWithPassword(f, fi.Size(), password)
	if err != nil {
		return sevenZipReadError(err, havePassword)
	}
	ex := cantong.NewExtractor(staging, maxOutput)
	var declared uint64
	for _, zf := range zr.File {
		name := zf.Name
		isDir := zf.FileInfo().IsDir() || strings.HasSuffix(name, "/")
		mode := zf.Mode()
		if mode&os.ModeSymlink != 0 || mode&(os.ModeDevice|os.ModeNamedPipe|os.ModeSocket|os.ModeCharDevice) != 0 {
			return wrappedPolicy("7z 条目 %s 是链接或特殊类型，拒绝解包", name)
		}
		if isDir {
			// A directory has empty content. Its CRC32 field, when present,
			// must therefore be zero; otherwise the archive metadata is
			// inconsistent and is rejected rather than silently trusted.
			if zf.CRC32 != 0 {
				return sevenZipCRCMismatch(name, havePassword)
			}
			if err := ex.AddDir(name); err != nil {
				return err
			}
			continue
		}
		if mode&os.ModeType != 0 {
			return wrappedPolicy("7z 条目 %s 不是普通文件或目录", name)
		}
		if zf.UncompressedSize > math.MaxInt64 {
			return wrappedResource("7z 条目声明大小超过平台上限")
		}
		var over bool
		declared, over = addUint64Overflow(declared, zf.UncompressedSize)
		if over || declared > maxOutput {
			return wrappedResource("7z 声明解压内容总量超过 --max-output %d 字节", maxOutput)
		}
		rc, err := zf.Open()
		if err != nil {
			return sevenZipReadError(err, havePassword)
		}
		// bodgit/sevenzip v1.6.5's fileReader returns EOF after the declared
		// length and Close does not verify the member CRC. Compute CRC32 over
		// exactly the bytes actually read and compare it to the 7z header; also
		// surface both read and Close errors before commit.
		crc := crc32.NewIEEE()
		err = ex.AddFile(name, int64(zf.UncompressedSize), io.TeeReader(rc, crc))
		closeErr := rc.Close()
		if err != nil {
			return sevenZipReadError(err, havePassword)
		}
		if closeErr != nil {
			return sevenZipReadError(closeErr, havePassword)
		}
		if crc.Sum32() != zf.CRC32 {
			return sevenZipCRCMismatch(name, havePassword)
		}
	}
	return nil
}

func sevenZipCRCMismatch(name string, havePassword bool) error {
	if havePassword {
		return authErr("7z 条目 %s CRC32 校验失败：%s", name, describeSuppliedPassword(true))
	}
	return wrappedFormat("7z 条目 %s CRC32 校验失败：归档数据损坏、被篡改，或为加密归档但未提供密码", name)
}

func sevenZipReadError(err error, havePassword bool) error {
	if err == nil {
		return nil
	}
	// The local sevenzip fork rejects LZMA/LZMA2 coder properties that declare
	// a dictionary above its fixed cap before either decoder allocates it.
	// Report that as a resource limit, not as a wrong password, even when the
	// oversized coder sits behind an AES layer.
	if errors.Is(err, sevenzip.ErrDictionaryTooLarge) {
		return wrappedResource("7z 字典大小超过固定上限 %d 字节: %v", sevenzip.MaxDictionarySize, err)
	}
	if errors.Is(err, sevenzip.ErrPPMdModelMemory) || errors.Is(err, sevenzip.ErrFolderDecoderMemory) {
		return wrappedResource("7z 解码内存超限: %v", err)
	}
	var rp *sevenzip.ReadError
	if errors.As(err, &rp) {
		if rp.Encrypted {
			return authErr("7z 口令错误、缺失或加密数据无法认证：%s", describeSuppliedPassword(havePassword))
		}
		return wrappedFormat("7z 读取失败: %v", rp.Err)
	}
	var rv sevenzip.ReadError
	if errors.As(err, &rv) && rv.Encrypted {
		return authErr("7z 口令错误、缺失或加密数据无法认证：%s", describeSuppliedPassword(havePassword))
	}
	if errors.As(err, &rv) {
		if rv.Encrypted {
			return authErr("7z 口令错误、缺失或加密数据无法认证：%s", describeSuppliedPassword(havePassword))
		}
		return wrappedFormat("7z 读取失败: %v", rv.Err)
	}
	// sevenzip deliberately does not export structured password errors for all
	// paths. A failed encrypted header may surface as a checksum/format error;
	// it still fails before any staging tree is committed.
	return libReadError(err)
}

func extractRAR(input, password string, havePassword bool, staging string, maxOutput uint64) error {
	f, err := os.Open(input)
	if err != nil {
		return ioErr("无法打开 RAR 输入")
	}
	defer f.Close()
	opts := []rardecode.Option{rardecode.MaxDictionarySize(32 << 20)}
	if havePassword {
		opts = append(opts, rardecode.Password(password))
	}
	rr, err := rardecode.NewReader(f, opts...)
	if err != nil {
		return rarReadError(err, havePassword)
	}
	ex := cantong.NewExtractor(staging, maxOutput)
	var declared uint64
	for {
		h, err := rr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return rarReadError(err, havePassword)
		}
		name := h.Name
		mode := h.Mode()
		if h.LinkType != rardecode.LinkTypeNone || h.LinkTarget != "" {
			return wrappedPolicy("RAR 条目 %s 是重定向/链接条目，拒绝解包", name)
		}
		if mode&os.ModeSymlink != 0 || mode&(os.ModeDevice|os.ModeNamedPipe|os.ModeSocket|os.ModeCharDevice) != 0 {
			return wrappedPolicy("RAR 条目 %s 是链接或特殊类型，拒绝解包", name)
		}
		if h.IsDir {
			if err := ex.AddDir(name); err != nil {
				return err
			}
			continue
		}
		if mode&os.ModeType != 0 {
			return wrappedPolicy("RAR 条目 %s 不是普通文件或目录", name)
		}
		if h.Encrypted && !havePassword {
			return authErr("RAR 条目 %s 已加密；%s", name, describeSuppliedPassword(false))
		}
		decl := h.UnPackedSize
		if h.UnKnownSize || decl < 0 {
			decl = -1
		} else {
			if decl > math.MaxInt64 {
				return wrappedResource("RAR 条目声明大小超过平台上限")
			}
			var over bool
			declared, over = addUint64Overflow(declared, uint64(decl))
			if over || declared > maxOutput {
				return wrappedResource("RAR 声明解压内容总量超过 --max-output %d 字节", maxOutput)
			}
		}
		if err := ex.AddFile(name, decl, rr); err != nil {
			return rarReadError(err, havePassword)
		}
	}
	return nil
}

func rarReadError(err error, havePassword bool) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, rardecode.ErrArchiveEncrypted), errors.Is(err, rardecode.ErrArchivedFileEncrypted):
		return authErr("RAR 已加密；%s（也可能由错误的归档头/口令导致）", describeSuppliedPassword(havePassword))
	case errors.Is(err, rardecode.ErrBadPassword):
		return authErr("RAR 口令错误：%s", describeSuppliedPassword(havePassword))
	default:
		return libReadError(err)
	}
}
