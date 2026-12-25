package main

import (
	stdzip "archive/zip"
	"encoding/binary"
	"errors"
	"hash/crc32"
	"math"
	"os"
	"strings"
	"unicode/utf8"

	"argoseal/internal/cantong"

	yeka "github.com/yeka/zip"
)

type zipAESExtra struct {
	present  bool
	version  uint16
	vendor   uint16
	strength byte
	method   uint16
}

// parseZipAESExtra reads extra field 0x9901 without trusting any other field.
// The vendor id is kept for diagnostics; callers require AE (0x4541) for the
// bridge profile.
func parseZipAESExtra(extra []byte) (zipAESExtra, error) {
	var out zipAESExtra
	for len(extra) > 0 {
		if len(extra) < 4 {
			if allZero(extra) {
				break
			}
			return out, wrappedFormat("ZIP extra 字段长度无效")
		}
		tag := binary.LittleEndian.Uint16(extra[0:2])
		size := int(binary.LittleEndian.Uint16(extra[2:4]))
		extra = extra[4:]
		if size > len(extra) {
			return out, wrappedFormat("ZIP extra 字段越界")
		}
		body := extra[:size]
		extra = extra[size:]
		if tag != 0x9901 {
			continue
		}
		if out.present || len(body) != 7 {
			return out, wrappedFormat("ZIP AES extra(0x9901) 长度/重复无效")
		}
		out.present = true
		out.version = binary.LittleEndian.Uint16(body[0:2])
		out.vendor = binary.LittleEndian.Uint16(body[2:4])
		out.strength = body[4]
		out.method = binary.LittleEndian.Uint16(body[5:7])
	}
	return out, nil
}

// zipEntryDisplayName applies the Info-ZIP Unicode Path Extra Field (0x7075).
// The field is trusted only when its version is 1, its stored CRC32 equals the
// CRC32 of the raw ZIP filename bytes, and the replacement is valid UTF-8. A
// present-but-malformed field is rejected; absence falls back to the raw name,
// which the shared name tracker will reject if it is not valid NFC UTF-8.
func zipEntryDisplayName(rawName string, extra []byte) (string, error) {
	seen := false
	var unicodeName string
	for len(extra) > 0 {
		if len(extra) < 4 {
			if allZero(extra) {
				break
			}
			return "", wrappedFormat("ZIP extra 字段长度无效")
		}
		tag := binary.LittleEndian.Uint16(extra[0:2])
		size := int(binary.LittleEndian.Uint16(extra[2:4]))
		extra = extra[4:]
		if size > len(extra) {
			return "", wrappedFormat("ZIP extra 字段越界")
		}
		body := extra[:size]
		extra = extra[size:]
		if tag != 0x7075 {
			continue
		}
		if seen {
			return "", wrappedFormat("ZIP 0x7075 Unicode Path extra 重复")
		}
		seen = true
		if len(body) < 5 || body[0] != 1 {
			return "", wrappedFormat("ZIP 0x7075 Unicode Path extra 版本/长度不受支持")
		}
		wantCRC := binary.LittleEndian.Uint32(body[1:5])
		if crc32.ChecksumIEEE([]byte(rawName)) != wantCRC {
			return "", wrappedFormat("ZIP 0x7075 Unicode Path extra CRC32 与 raw name 不符")
		}
		un := body[5:]
		if len(un) == 0 || !utf8.Valid(un) {
			return "", wrappedFormat("ZIP 0x7075 Unicode Path 不是有效的非空 UTF-8")
		}
		unicodeName = string(un)
	}
	if seen {
		return unicodeName, nil
	}
	return rawName, nil
}

func zipEntryIsDir(name string, f *yeka.File) bool {
	return strings.HasSuffix(name, "/") || f.FileInfo().IsDir()
}

func validZipMethod(method uint16) bool {
	return method == stdzip.Store || method == stdzip.Deflate
}

// checkZipEntryType rejects links, devices and other non-regular, non-dir ZIP
// entries. ZIP has no portable type model beyond Unix/DOS attributes; when
// those attributes say something other than regular/dir, fail closed.
func checkZipEntryType(name string, isDir bool, mode os.FileMode) error {
	if mode&os.ModeSymlink != 0 {
		return wrappedPolicy("ZIP 条目 %s 是符号链接，拒绝解包", name)
	}
	if isDir {
		if mode&(os.ModeSymlink|os.ModeDevice|os.ModeNamedPipe|os.ModeSocket|os.ModeCharDevice) != 0 {
			return wrappedPolicy("ZIP 目录条目 %s 带特殊类型", name)
		}
		return nil
	}
	if mode&os.ModeType != 0 {
		return wrappedPolicy("ZIP 条目 %s 不是普通文件或目录", name)
	}
	return nil
}

// extractZIP uses archive/zip for unencrypted archives. If any member is
// encrypted, it reopens through the pinned yeka fork; ZipCrypto is rejected
// explicitly. AES AE-1/AE-2 (128/192/256) are delegated to that fork and its
// HMAC check (DeferAuth is never enabled), still writing only through
// cantong.Extractor into private staging.
func extractZIP(input, password string, havePassword bool, staging string, maxOutput uint64) error {
	plain, err := stdzip.OpenReader(input)
	if err != nil {
		return wrappedFormat("ZIP 中央目录/结构无效: %v", err)
	}
	anyEncrypted := false
	for _, f := range plain.File {
		if f.Flags&0x1 != 0 || f.Method == 99 {
			anyEncrypted = true
			break
		}
	}
	if !anyEncrypted {
		defer plain.Close()
		ex := cantong.NewExtractor(staging, maxOutput)
		var declared uint64
		for _, f := range plain.File {
			name, nerr := zipEntryDisplayName(f.Name, f.Extra)
			if nerr != nil {
				return nerr
			}
			isDir := f.FileInfo().IsDir() || strings.HasSuffix(f.Name, "/") || strings.HasSuffix(name, "/")
			if err := checkZipEntryType(name, isDir, f.Mode()); err != nil {
				return err
			}
			if isDir {
				if err := ex.AddDir(name); err != nil {
					return err
				}
				continue
			}
			if !validZipMethod(f.Method) {
				return wrappedUnsupported("ZIP 条目 %s 使用不支持的压缩方法 %d", name, f.Method)
			}
			if f.UncompressedSize64 > math.MaxInt64 {
				return wrappedResource("ZIP 条目声明大小超过平台上限")
			}
			over := false
			declared, over = addUint64Overflow(declared, f.UncompressedSize64)
			if over || declared > maxOutput {
				return wrappedResource("ZIP 声明解压内容总量超过 --max-output %d 字节", maxOutput)
			}
			rc, err := f.Open()
			if err != nil {
				return zipReadError(name, err, havePassword)
			}
			err = ex.AddFile(name, int64(f.UncompressedSize64), rc)
			_ = rc.Close()
			if err != nil {
				return zipReadError(name, err, havePassword)
			}
		}
		return nil
	}
	_ = plain.Close()

	zr, err := yeka.OpenReader(input)
	if err != nil {
		return zipReadError("ZIP", err, havePassword)
	}
	defer zr.Close()
	ex := cantong.NewExtractor(staging, maxOutput)
	// FEASIBILITY §5.2/§32: do not accept an archive that mixes encrypted and
	// plaintext regular files. Directories are metadata and may stay plain.
	// This is checked before writing any member to staging.
	encryptedFiles, plainFiles := 0, 0
	for _, f := range zr.File {
		isDir := strings.HasSuffix(f.Name, "/") || f.FileInfo().IsDir()
		if isDir {
			continue
		}
		if f.IsEncrypted() {
			encryptedFiles++
		} else {
			plainFiles++
		}
	}
	if encryptedFiles > 0 && plainFiles > 0 {
		return wrappedUnsupported("ZIP 同时包含 WinZip AES 加密普通文件与未加密普通文件（%d 个加密、%d 个明文）；拒绝混合加密 profile；明文目录不受影响", encryptedFiles, plainFiles)
	}
	// Preflight every encrypted regular member before the first f.Open().
	// yeka's default DeferAuth=false buffered authentication copies the whole
	// member's compressed ciphertext into memory before authenticating it, so
	// an oversized declared compressed size must be rejected here rather than
	// after a buffer grows. This is independent of the --max-output checks
	// below, which count only decoded bytes.
	for _, f := range zr.File {
		if !f.IsEncrypted() || strings.HasSuffix(f.Name, "/") || f.FileInfo().IsDir() {
			continue
		}
		if err := checkZIPEntryCompressedSize(f.Name, f.CompressedSize64); err != nil {
			return err
		}
	}
	var declared uint64
	for _, f := range zr.File {
		name, nerr := zipEntryDisplayName(f.Name, f.Extra)
		if nerr != nil {
			return nerr
		}
		isDir := strings.HasSuffix(name, "/") || strings.HasSuffix(f.Name, "/") || f.FileInfo().IsDir()
		if err := checkZipEntryType(name, isDir, f.Mode()); err != nil {
			return err
		}
		aes, aerr := parseZipAESExtra(f.Extra)
		if aerr != nil {
			return aerr
		}
		if f.IsEncrypted() {
			if !aes.present {
				return wrappedUnsupported("ZIP 条目 %s 使用 ZipCrypto/传统加密；P0 不支持，拒绝静默处理", name)
			}
			if aes.vendor != 0x4541 || (aes.version != 1 && aes.version != 2) || aes.strength < 1 || aes.strength > 3 {
				return wrappedUnsupported("ZIP AES 参数不受支持（vendor/version/strength）")
			}
			if !validZipMethod(aes.method) || f.Method != aes.method {
				return wrappedUnsupported("ZIP AES 内层压缩方法 %d 不受支持或不一致", aes.method)
			}
			if isDir {
				return wrappedFormat("ZIP 加密目录条目不符合支持的 profile")
			}
			if !havePassword {
				return authErr("ZIP 条目 %s 使用 WinZip AES 加密；%s", name, describeSuppliedPassword(false))
			}
			f.SetPassword(password)
			if f.DeferAuth {
				return wrappedUnsupported("ZIP AES 延迟认证模式被拒绝")
			}
		} else if aes.present {
			return wrappedFormat("ZIP AES extra 存在但条目未设置加密标志")
		} else if !isDir && !validZipMethod(f.Method) {
			return wrappedUnsupported("ZIP 条目 %s 使用不支持的压缩方法 %d", name, f.Method)
		}
		if isDir {
			if err := ex.AddDir(name); err != nil {
				return err
			}
			continue
		}
		if f.UncompressedSize64 > math.MaxInt64 {
			return wrappedResource("ZIP 条目声明大小超过平台上限")
		}
		var over bool
		declared, over = addUint64Overflow(declared, f.UncompressedSize64)
		if over || declared > maxOutput {
			return wrappedResource("ZIP 声明解压内容总量超过 --max-output %d 字节", maxOutput)
		}
		rc, err := f.Open()
		if err != nil {
			return zipReadError(name, err, havePassword)
		}
		err = ex.AddFile(name, int64(f.UncompressedSize64), rc)
		_ = rc.Close()
		if err != nil {
			return zipReadError(name, err, havePassword)
		}
	}
	return nil
}

func addUint64Overflow(a, b uint64) (uint64, bool) {
	if ^uint64(0)-a < b {
		return 0, true
	}
	return a + b, false
}

func zipReadError(name string, err error, havePassword bool) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, yeka.ErrPassword), errors.Is(err, yeka.ErrAuthentication), errors.Is(err, yeka.ErrDecryption):
		return authErr("ZIP 条目 %s：%s（WinZip AES 口令错误或 HMAC-SHA1-80 认证失败）", name, describeSuppliedPassword(havePassword))
	case errors.Is(err, stdzip.ErrAlgorithm), errors.Is(err, yeka.ErrAlgorithm), errors.Is(err, yeka.ErrFormat):
		return wrappedUnsupported("ZIP 条目 %s 的结构/压缩方法不受支持: %v", name, err)
	default:
		return libReadError(err)
	}
}
