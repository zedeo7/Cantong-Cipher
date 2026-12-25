package main

import (
	"archive/tar"
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"argoseal"
	"argoseal/internal/cantong"
	"argoseal/internal/privatefs"
)

type archiveFormat string

const (
	fmtNative archiveFormat = "native-ctar"
	fmtTar    archiveFormat = "tar"
	fmtZIP    archiveFormat = "zip"
	fmt7z     archiveFormat = "7z"
	fmtRAR    archiveFormat = "rar"
)

func cmdExtract(args []string, stdout, stderr io.Writer) error {
	p, err := parseFlags(args, map[string]flagSpec{
		"input": {}, "output": {}, "vault": {}, "passphrase-file": {},
		"password-file": {}, "max-output": {},
	})
	if err != nil {
		return err
	}
	if p.help {
		fmt.Fprint(stdout, commandHelp["extract"])
		return nil
	}
	input, err := oneInput(p, "输入归档路径")
	if err != nil {
		return err
	}
	out, err := requireOutput(p)
	if err != nil {
		return err
	}
	maxOutput, err := parseMaxOutput(p)
	if err != nil {
		return err
	}
	if err := cantong.CheckRegularSource(input, "输入归档"); err != nil {
		return err
	}
	format, err := sniffFormat(input)
	if err != nil {
		return err
	}
	if format == fmtNative {
		vault, ok := p.one("vault")
		if !ok {
			return usageErr("原生 .ctar 必须提供 --vault VAULT（不会交给跨格式后端）")
		}
		if _, ok := p.one("password-file"); ok {
			return usageErr("--password-file 仅用于 zip/7z/rar；原生 .ctar 用 --vault/--passphrase-file")
		}
		passFile, passGiven := p.one("passphrase-file")
		return cantong.UnpackFile(input, out, vault, passFile, passGiven, maxOutput, stderr)
	}

	var password string
	havePassword := false
	if pf, ok := p.one("password-file"); ok {
		b, err := cantong.LoadPassphraseFile(pf)
		if err != nil {
			return err
		}
		password = string(b)
		for i := range b {
			b[i] = 0
		}
		havePassword = true
	}
	if format == fmtTar {
		if _, ok := p.one("vault"); ok {
			return usageErr("tar 解压不接受 --vault/--passphrase-file；--password-file 仅用于加密 zip/7z/rar")
		}
		if pf, ok := p.one("passphrase-file"); ok && pf != "" {
			return usageErr("--passphrase-file 是 Vault 口令；标准加密包密码请用 --password-file")
		}
		if havePassword {
			return usageErr("tar 不支持密码；--password-file 仅用于加密 zip/7z/rar")
		}
	}
	return extractWithStaging(out, func(staging string) error {
		switch format {
		case fmtTar:
			f, err := os.Open(input)
			if err != nil {
				return ioErr("无法打开输入归档")
			}
			defer f.Close()
			return cantong.ExtractTarStreamGeneric(f, staging, maxOutput)
		case fmtZIP:
			return extractZIP(input, password, havePassword, staging, maxOutput)
		case fmt7z:
			return extract7z(input, password, havePassword, staging, maxOutput)
		case fmtRAR:
			return extractRAR(input, password, havePassword, staging, maxOutput)
		default:
			return formatErr("不支持的结构化归档格式")
		}
	})
}

// sniffFormat dispatches on bytes, never on extension alone. A known extension
// that disagrees with the detected structure is rejected instead of selecting a
// weaker parser for the claimed suffix.
func sniffFormat(path string) (archiveFormat, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", ioErr("无法打开输入归档")
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return "", ioErr("无法读取输入归档信息")
	}
	if fi.Size() < 4 {
		return "", wrappedFormat("输入过短，无法识别为受支持归档")
	}
	head := make([]byte, 1024)
	n, rerr := io.ReadFull(f, head)
	if rerr != nil && !errors.Is(rerr, io.ErrUnexpectedEOF) && !errors.Is(rerr, io.EOF) {
		return "", ioErr("无法读取输入归档")
	}
	head = head[:n]
	var format archiveFormat
	switch {
	case bytes.HasPrefix(head, []byte("ARGSEAL3")):
		format = fmtNative
	case bytes.HasPrefix(head, []byte("CANTONG4")):
		return "", wrappedUnsupported("检测到 CANTONG4/v4 草案族；CTZIP P0 不实现 v4")
	case bytes.HasPrefix(head, []byte{'7', 'z', 0xbc, 0xaf, 0x27, 0x1c}):
		format = fmt7z
	case bytes.HasPrefix(head, []byte("PK\x03\x04")), bytes.HasPrefix(head, []byte("PK\x05\x06")):
		format = fmtZIP
	case bytes.HasPrefix(head, []byte("PK\x07\x08")):
		return "", wrappedUnsupported("ZIP 分卷/跨卷标记不受支持")
	case bytes.HasPrefix(head, []byte("Rar!\x1a\x07\x01\x00")), bytes.HasPrefix(head, []byte("Rar!\x1a\x07\x00")):
		format = fmtRAR
	default:
		// Bare tar has no offset-0 magic. Require archive/tar to parse the
		// first header (including its checksum); a zero first block is only an
		// empty tar, not a generic reason to try tar on arbitrary data.
		if _, err := f.Seek(0, io.SeekStart); err != nil {
			return "", ioErr("无法重新定位输入归档")
		}
		tr := tar.NewReader(f)
		_, terr := tr.Next()
		if terr == nil || (terr == io.EOF && len(head) >= 512 && allZero(head)) {
			format = fmtTar
		} else {
			return "", wrappedUnsupported("未识别的归档结构（仅支持原生 ARGSEAL3/CTP1、tar、zip、7z、rar）")
		}
	}
	if want, ok := extensionFormat(path); ok && want != format {
		return "", wrappedFormat("归档后缀声明的格式 %s 与结构化识别结果 %s 不符，拒绝按后缀选择解析器", want, format)
	}
	return format, nil
}

func allZero(b []byte) bool {
	if len(b) == 0 {
		return false
	}
	for _, x := range b {
		if x != 0 {
			return false
		}
	}
	return true
}

func extensionFormat(path string) (archiveFormat, bool) {
	switch strings.ToLower(filepath.Ext(path)) {
	case ".ctar":
		return fmtNative, true
	case ".tar":
		return fmtTar, true
	case ".zip":
		return fmtZIP, true
	case ".7z":
		return fmt7z, true
	case ".rar":
		return fmtRAR, true
	default:
		return "", false
	}
}

// extractWithStaging owns the one-shot target and private staging for every
// non-native adapter. Native extraction keeps its own independent staging in
// internal/cantong.UnpackFile.
func extractWithStaging(outPath string, fn func(staging string) error) (err error) {
	absOut, err := cantong.DestinationAbsent(outPath)
	if err != nil {
		return err
	}
	if err := cantong.CheckOutputParent(absOut); err != nil {
		return err
	}
	parent, base := filepath.Dir(absOut), filepath.Base(absOut)
	if base == "." || base == string(filepath.Separator) || base == "" {
		return usageErr("无效的输出目录")
	}
	staging, err := privatefs.CreateTempDir(parent, base+".ctzip-partial-")
	if err != nil {
		return ioErr("无法在输出目录创建私有 staging 目录: %v", err)
	}
	committed := false
	defer func() {
		if committed {
			return
		}
		if rmErr := os.RemoveAll(staging); rmErr != nil {
			err = errors.Join(err, ioErr("清理 staging 目录失败"))
		}
	}()
	if err := fn(staging); err != nil {
		return err
	}
	if err := argoseal.RenameNoReplace(staging, absOut); err != nil {
		return err
	}
	committed = true
	return nil
}

func describeSuppliedPassword(havePassword bool) string {
	if havePassword {
		return "已提供密码，但口令错误或数据已被篡改"
	}
	return "归档已加密，需要 --password-file"
}

// libReadError classifies errors produced by a third-party archive reader. We
// never pass the reader's error through as a sentinel accidentally: the raw
// text is included with %v, while the category is always our argoseal sentinel.
func libReadError(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, io.ErrNoProgress) {
		return wrappedFormat("归档数据被截断或不完整: %v", err)
	}
	for _, s := range []error{argoseal.ErrAuthentication, argoseal.ErrFormat, argoseal.ErrUnsupported,
		argoseal.ErrResourceLimit, argoseal.ErrUnsafeArchive, argoseal.ErrArchiveCollision,
		argoseal.ErrDestinationExists, argoseal.ErrInvalidArgument, argoseal.ErrTrailingData} {
		if errors.Is(err, s) {
			return err
		}
	}
	var ce *cliError
	if errors.As(err, &ce) {
		return err
	}
	return wrappedFormat("归档结构或解码失败: %v", err)
}
