package main

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"argoseal"
)

var (
	csealFlags = flagSet{
		"profile": true, "keyfile": true, "passphrase-file": true, "output": true, "compress": true,
	}
	copenFlags = flagSet{
		"keyfile": true, "passphrase-file": true, "output": true,
	}
	cpackFlags = flagSet{
		"profile": true, "keyfile": true, "passphrase-file": true, "output": true, "compress": true,
	}
	cunpackFlags = flagSet{
		"keyfile": true, "passphrase-file": true, "output": true,
	}
	xsealFlags = flagSet{
		"profile": true, "keyfile": true, "passphrase-file": true, "output": true, "compress": true, "experimental": true,
	}
	xopenFlags = flagSet{
		"keyfile": true, "passphrase-file": true, "output": true, "experimental": true,
	}
	xpackFlags = flagSet{
		"profile": true, "keyfile": true, "passphrase-file": true, "output": true, "compress": true, "experimental": true,
	}
	xunpackFlags = flagSet{
		"keyfile": true, "passphrase-file": true, "output": true, "experimental": true,
	}
)

const (
	t1XGateMessage = "T1X 为未验证的实验性张量层，必须显式 --experimental"
	t1XRunWarning  = "EXPERIMENTAL: T1X 使用未验证的实验性 T64-1 张量层，不提供额外安全声明。"
)

func t1SealHelpText(experimental bool) string {
	prefix := ""
	cmd := "cseal"
	if experimental {
		prefix = "EXPERIMENTAL/实验性: T1X 为未验证的实验性张量层，不提供额外安全声明，不得用于真实高价值秘密。\n\n"
		cmd = "xseal --experimental"
	}
	return prefix + "用法: argoseal " + cmd + ` [--profile fast|balanced|paranoid] [--compress auto|none|deflate|zstd] [--keyfile FILE] [--passphrase-file FILE] INPUT -o OUTPUT

把任意文件加密为 payload_kind=1 的新 ARGSEAL2 归档。默认 profile 为 balanced。
--compress 默认 auto（raw/DEFLATE-9/zstd-best 取严格最小，平局 raw→DEFLATE→zstd）；
none 仅 raw；deflate 尝试 raw 与 DEFLATE-9；zstd 尝试 raw 与 zstd-best。
压缩只改变密文长度并泄露明文相关长度；攻击者可注入明文的场景请用 --compress none。
-o 目标已存在时拒绝覆盖；输出经同父目录私有 staging 文件完整写入、同步后提交。
`
}

func t1OpenHelpText(experimental bool) string {
	prefix := ""
	cmd := "copen"
	if experimental {
		prefix = "EXPERIMENTAL/实验性: T1X 为未验证的实验性张量层，不提供额外安全声明。\n\n"
		cmd = "xopen --experimental"
	}
	return prefix + "用法: argoseal " + cmd + ` [--keyfile FILE] [--passphrase-file FILE] INPUT -o OUTPUT

认证并解密 ARGSEAL2 归档（payload_kind 1 或 2）。copen 只接受 T1 suite=2，xopen 只接受 T1X suite=3。
明文先写同父目录私有 staging 文件，只有完整认证、严格帧解码、Footer 与 EOF 校验成功后才提交。
压缩数据先认证再解压；失败不会留下最终明文文件。
`
}

func t1PackHelpText(experimental bool) string {
	prefix := ""
	cmd := "cpack"
	if experimental {
		prefix = "EXPERIMENTAL/实验性: T1X 为未验证的实验性张量层，不提供额外安全声明。\n\n"
		cmd = "xpack --experimental"
	}
	return prefix + "用法: argoseal " + cmd + ` [--profile fast|balanced|paranoid] [--compress auto|none|deflate|zstd] [--keyfile FILE] [--passphrase-file FILE] DIR -o OUTPUT

把普通文件和目录打包成规范 tar，再加密为 payload_kind=2 的 ARGSEAL2 归档。
tar 规则与 A1 相同；压缩只逐帧作用于 tar 字节流，不改变 tar 格式。输出不得位于源目录树内。
源中的符号链接、junction、FIFO、socket、设备等会导致失败。
`
}

func t1UnpackHelpText(experimental bool) string {
	prefix := ""
	cmd := "cunpack"
	if experimental {
		prefix = "EXPERIMENTAL/实验性: T1X 为未验证的实验性张量层，不提供额外安全声明。\n\n"
		cmd = "xunpack --experimental"
	}
	return prefix + "用法: argoseal " + cmd + ` [--keyfile FILE] [--passphrase-file FILE] INPUT -o NEWDIR

认证并安全解开 payload_kind=2 的 ARGSEAL2 归档到尚不存在的 NEWDIR。
明文只写入同父目录的私有 staging 目录；tar 安全校验、严格解码与外部 Footer 全部通过后才会不替换地重命名提交。
`
}

func t1ExperimentalGate(o options) error {
	if !o.experimental {
		return usageErr(t1XGateMessage)
	}
	return nil
}

func emitT1XRunWarning(stderr io.Writer) {
	fmt.Fprintln(stderr, t1XRunWarning)
}

func codecFrom(o options) (argoseal.T1CodecPolicy, error) {
	if !o.compressGiven {
		return argoseal.T1CodecAuto, nil
	}
	switch o.compress {
	case "auto":
		return argoseal.T1CodecAuto, nil
	case "none":
		return argoseal.T1CodecRaw, nil
	case "deflate":
		return argoseal.T1CodecDeflate, nil
	case "zstd":
		return argoseal.T1CodecZstd, nil
	default:
		return 0, usageErr("无效 compress %q（可选 auto、none、deflate、zstd）", o.compress)
	}
}

func cmdT1Seal(args []string, stdout, stderr io.Writer, suite uint16) (err error) {
	experimental := suite == argoseal.T1XSuite
	flags := csealFlags
	if experimental {
		flags = xsealFlags
	}
	o, err := parseArgs(args, flags)
	if err != nil {
		return err
	}
	if experimental {
		if err := t1ExperimentalGate(o); err != nil {
			return err
		}
	}
	if o.help {
		fmt.Fprint(stdout, t1SealHelpText(experimental))
		return nil
	}
	input, err := requireOnePositional(o, "输入文件")
	if err != nil {
		return err
	}
	if !o.outputGiven || o.output == "" {
		return usageErr("缺少 -o 输出路径")
	}
	if err := isDash(o.output, "输出"); err != nil {
		return err
	}
	params, err := profileFrom(o)
	if err != nil {
		return err
	}
	codec, err := codecFrom(o)
	if err != nil {
		return err
	}
	if err := checkRegularSource(input); err != nil {
		return err
	}
	absOut, err := destinationAbsent(o.output)
	if err != nil {
		return err
	}
	if err := checkSealOutputNotInput(input, absOut); err != nil {
		return err
	}
	if err := checkOutputParent(absOut); err != nil {
		return err
	}
	key, err := loadKeyfile(o.keyfile, o.keyfileGiven)
	if err != nil {
		return err
	}
	if key != nil {
		defer zeroBytes(key)
	}
	pass, err := obtainPassphrase(o, true, "请输入新口令（至少 12 个码点）: ", stderr)
	if err != nil {
		return err
	}
	defer zeroBytes(pass)

	src, err := os.Open(input)
	if err != nil {
		return ioErr("无法打开输入文件")
	}
	defer src.Close()
	f, staging, err := createStagingFile(absOut)
	if err != nil {
		return err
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

	opts := &argoseal.T1SealOptions{Params: params, Codec: codec}
	var sealErr error
	if experimental {
		_, sealErr = argoseal.T1XSeal(f, src, pass, key, opts)
	} else {
		_, sealErr = argoseal.T1Seal(f, src, pass, key, opts)
	}
	if sealErr != nil {
		return sealErr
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
	if experimental {
		emitT1XRunWarning(stderr)
	}
	return nil
}

func cmdT1Open(args []string, stdout, stderr io.Writer, suite uint16) (err error) {
	experimental := suite == argoseal.T1XSuite
	flags := copenFlags
	if experimental {
		flags = xopenFlags
	}
	o, err := parseArgs(args, flags)
	if err != nil {
		return err
	}
	if experimental {
		if err := t1ExperimentalGate(o); err != nil {
			return err
		}
	}
	if o.help {
		fmt.Fprint(stdout, t1OpenHelpText(experimental))
		return nil
	}
	input, err := requireOnePositional(o, "输入文件")
	if err != nil {
		return err
	}
	if !o.outputGiven || o.output == "" {
		return usageErr("缺少 -o 输出路径")
	}
	if err := isDash(o.output, "输出"); err != nil {
		return err
	}
	if err := checkRegularSource(input); err != nil {
		return err
	}
	absOut, err := destinationAbsent(o.output)
	if err != nil {
		return err
	}
	if err := checkSealOutputNotInput(input, absOut); err != nil {
		return err
	}
	if err := checkOutputParent(absOut); err != nil {
		return err
	}
	key, err := loadKeyfile(o.keyfile, o.keyfileGiven)
	if err != nil {
		return err
	}
	if key != nil {
		defer zeroBytes(key)
	}
	pass, err := obtainPassphrase(o, false, "请输入口令: ", stderr)
	if err != nil {
		return err
	}
	defer zeroBytes(pass)

	src, err := os.Open(input)
	if err != nil {
		return ioErr("无法打开输入文件")
	}
	defer src.Close()
	f, staging, err := createStagingFile(absOut)
	if err != nil {
		return err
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

	var openErr error
	if experimental {
		_, openErr = argoseal.T1XOpen(f, src, pass, key, nil)
	} else {
		_, openErr = argoseal.T1Open(f, src, pass, key, nil)
	}
	if openErr != nil {
		return openErr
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
	if experimental {
		emitT1XRunWarning(stderr)
	}
	return nil
}

func cmdT1Pack(args []string, stdout, stderr io.Writer, suite uint16) (err error) {
	experimental := suite == argoseal.T1XSuite
	flags := cpackFlags
	if experimental {
		flags = xpackFlags
	}
	o, err := parseArgs(args, flags)
	if err != nil {
		return err
	}
	if experimental {
		if err := t1ExperimentalGate(o); err != nil {
			return err
		}
	}
	if o.help {
		fmt.Fprint(stdout, t1PackHelpText(experimental))
		return nil
	}
	srcDir, err := requireOnePositional(o, "源目录")
	if err != nil {
		return err
	}
	if !o.outputGiven || o.output == "" {
		return usageErr("缺少 -o 输出路径")
	}
	if err := isDash(o.output, "输出"); err != nil {
		return err
	}
	params, err := profileFrom(o)
	if err != nil {
		return err
	}
	codec, err := codecFrom(o)
	if err != nil {
		return err
	}
	srcReal, err := precheckPackSource(srcDir)
	if err != nil {
		return err
	}
	absOut, err := destinationAbsent(o.output)
	if err != nil {
		return err
	}
	if err := checkOutputParent(absOut); err != nil {
		return err
	}
	if err := checkPackOutputOutsideSource(srcReal, absOut); err != nil {
		return err
	}
	key, err := loadKeyfile(o.keyfile, o.keyfileGiven)
	if err != nil {
		return err
	}
	if key != nil {
		defer zeroBytes(key)
	}
	pass, err := obtainPassphrase(o, true, "请输入新口令（至少 12 个码点）: ", stderr)
	if err != nil {
		return err
	}
	defer zeroBytes(pass)
	f, staging, err := createStagingFile(absOut)
	if err != nil {
		return err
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

	opts := &argoseal.T1SealOptions{Params: params, Codec: codec}
	var packErr error
	if experimental {
		_, packErr = argoseal.T1XPack(f, srcReal, pass, key, opts)
	} else {
		_, packErr = argoseal.T1Pack(f, srcReal, pass, key, opts)
	}
	if packErr != nil {
		return packErr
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
	if experimental {
		emitT1XRunWarning(stderr)
	}
	return nil
}

func cmdT1Unpack(args []string, stdout, stderr io.Writer, suite uint16) error {
	experimental := suite == argoseal.T1XSuite
	flags := cunpackFlags
	if experimental {
		flags = xunpackFlags
	}
	o, err := parseArgs(args, flags)
	if err != nil {
		return err
	}
	if experimental {
		if err := t1ExperimentalGate(o); err != nil {
			return err
		}
	}
	if o.help {
		fmt.Fprint(stdout, t1UnpackHelpText(experimental))
		return nil
	}
	input, err := requireOnePositional(o, "输入文件")
	if err != nil {
		return err
	}
	if !o.outputGiven || o.output == "" {
		return usageErr("缺少 -o 新目录路径")
	}
	if err := isDash(o.output, "输出"); err != nil {
		return err
	}
	if err := checkRegularSource(input); err != nil {
		return err
	}
	absOut, err := destinationAbsent(o.output)
	if err != nil {
		return err
	}
	if err := checkOutputParent(absOut); err != nil {
		return err
	}
	key, err := loadKeyfile(o.keyfile, o.keyfileGiven)
	if err != nil {
		return err
	}
	if key != nil {
		defer zeroBytes(key)
	}
	pass, err := obtainPassphrase(o, false, "请输入口令: ", stderr)
	if err != nil {
		return err
	}
	defer zeroBytes(pass)
	src, err := os.Open(input)
	if err != nil {
		return ioErr("无法打开输入文件")
	}
	defer src.Close()
	if experimental {
		if _, err := argoseal.T1XUnpack(absOut, src, pass, key, nil); err != nil {
			return err
		}
	} else {
		if _, err := argoseal.T1Unpack(absOut, src, pass, key, nil); err != nil {
			return err
		}
	}
	if experimental {
		emitT1XRunWarning(stderr)
	}
	return nil
}

func isT1Magic(br *bufio.Reader) bool {
	prefix, err := br.Peek(8)
	return err == nil && bytes.Equal(prefix, []byte("ARGSEAL2"))
}

type t1InspectJSONDoc struct {
	Authenticated   bool              `json:"authenticated"`
	Warning         string            `json:"warning"`
	Format          string            `json:"format"`
	Version         uint16            `json:"version"`
	SuiteID         uint16            `json:"suite_id"`
	KDFID           uint16            `json:"kdf_id"`
	Flags           uint16            `json:"flags"`
	PayloadKind     uint8             `json:"payload_kind"`
	PayloadKindName string            `json:"payload_kind_name"`
	TransformID     uint8             `json:"transform_id"`
	Experimental    bool              `json:"experimental"`
	HeaderLen       uint32            `json:"header_len"`
	ChunkSize       uint32            `json:"chunk_size"`
	Params          inspectJSONParams `json:"params"`
	SaltHex         string            `json:"salt_hex"`
	NoncePrefixHex  string            `json:"nonce_prefix_hex"`
}

const t1InspectWarning = "未认证声明：inspect 只解析 ARGSEAL2 Header，不解密、不验证口令、keyfile 或任何认证标签；这些字段可能被篡改。"

func t1FormatName(suite uint16) string {
	switch suite {
	case argoseal.T1Suite:
		return "ArgoSeal-T1"
	case argoseal.T1XSuite:
		return "ArgoSeal-T1X"
	default:
		return "ArgoSeal-ARGSEAL2"
	}
}

func writeT1Inspect(r io.Reader, asJSON bool, stdout io.Writer) error {
	h, err := argoseal.T1Inspect(r, nil)
	if err != nil {
		return err
	}
	experimental := h.Suite == argoseal.T1XSuite
	if asJSON {
		doc := t1InspectJSONDoc{
			Authenticated: false, Warning: t1InspectWarning, Format: t1FormatName(h.Suite),
			Version: h.Version, SuiteID: h.Suite, KDFID: h.KDF, Flags: h.Flags,
			PayloadKind: h.PayloadKind, PayloadKindName: payloadKindName(h.PayloadKind),
			TransformID: h.TransformID, Experimental: experimental,
			HeaderLen: argoseal.T1HeaderSize, ChunkSize: h.ChunkSize,
			Params:  inspectJSONParams{MemoryKiB: h.Params.MemoryKiB, Time: h.Params.Time, Threads: h.Params.Threads, ROMRounds: h.Params.ROMRounds},
			SaltHex: hex.EncodeToString(h.Salt[:]), NoncePrefixHex: hex.EncodeToString(h.NoncePrefix[:]),
		}
		out, mErr := json.MarshalIndent(doc, "", "  ")
		if mErr != nil {
			return internalErr("无法编码 T1 inspect JSON")
		}
		out = append(out, '\n')
		if _, wErr := stdout.Write(out); wErr != nil {
			return ioErr("写标准输出失败")
		}
		return nil
	}
	var b strings.Builder
	fmt.Fprintf(&b, "警告: %s\n", t1InspectWarning)
	if experimental {
		fmt.Fprintln(&b, "实验警告: EXPERIMENTAL T1X 未验证张量层，不提供额外安全声明。")
	}
	fmt.Fprintln(&b, "authenticated: false")
	fmt.Fprintf(&b, "format: %s (version=%d, suite_id=%d, kdf_id=%d, flags=%d)\n", t1FormatName(h.Suite), h.Version, h.Suite, h.KDF, h.Flags)
	fmt.Fprintf(&b, "experimental: %t\n", experimental)
	fmt.Fprintf(&b, "transform_id: %d\n", h.TransformID)
	fmt.Fprintf(&b, "header_len: %d\n", argoseal.T1HeaderSize)
	fmt.Fprintf(&b, "payload_kind: %d (%s)\n", h.PayloadKind, payloadKindName(h.PayloadKind))
	fmt.Fprintf(&b, "chunk_size: %d\n", h.ChunkSize)
	fmt.Fprintf(&b, "params: memory_kib=%d time=%d threads=%d rom_rounds=%d\n", h.Params.MemoryKiB, h.Params.Time, h.Params.Threads, h.Params.ROMRounds)
	fmt.Fprintf(&b, "salt_hex: %s\n", hex.EncodeToString(h.Salt[:]))
	fmt.Fprintf(&b, "nonce_prefix_hex: %s\n", hex.EncodeToString(h.NoncePrefix[:]))
	if _, wErr := io.WriteString(stdout, b.String()); wErr != nil {
		return ioErr("写标准输出失败")
	}
	return nil
}
