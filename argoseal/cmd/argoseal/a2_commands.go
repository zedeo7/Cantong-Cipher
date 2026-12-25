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
	vaultInitFlags = flagSet{"profile": true, "passphrase-file": true, "output": true}
	vaultPubFlags  = flagSet{"input": true, "output": true, "passphrase-file": true}
	a2SealFlags    = flagSet{"output": true, "to": true, "compress": true}
	a2OpenFlags    = flagSet{"input": true, "output": true, "vault": true, "passphrase-file": true}
	a2PackFlags    = flagSet{"output": true, "to": true, "compress": true}
	a2UnpackFlags  = flagSet{"input": true, "output": true, "vault": true, "passphrase-file": true}
	a2xSealFlags   = flagSet{"output": true, "to": true, "compress": true, "experimental": true}
	a2xOpenFlags   = flagSet{"input": true, "output": true, "vault": true, "passphrase-file": true, "experimental": true}
	a2xPackFlags   = flagSet{"output": true, "to": true, "compress": true, "experimental": true}
	a2xUnpackFlags = flagSet{"input": true, "output": true, "vault": true, "passphrase-file": true, "experimental": true}
)

const (
	a2XGateMessage = "A2-X 为未验证的实验性张量平面，必须显式 --experimental"
	a2XRunWarning  = "EXPERIMENTAL: A2-X 使用未验证的实验性 T64-2/TEM-512 张量层，不提供额外安全声明。"
)

const vaultInitHelpText = `用法: argoseal vault-init -o VAULT [--profile fast|balanced|paranoid] [--passphrase-file FILE]

创建新的本地 A2 Vault（ARGVAULT，一个身份一个 Vault）。口令至少 12 个 Unicode 码点；交互时输入两遍。
--profile 只设置 Vault 解锁的 Argon2id 参数。Vault 必须离线备份；丢失且无备份将无法恢复。
-o 目标已存在时拒绝覆盖；输出经私有 staging 文件完整写入、同步后提交。
`

const vaultPubHelpText = `用法: argoseal vault-pub -i VAULT -o RECIPIENT [--passphrase-file FILE]

用 Vault 口令解锁 Vault，导出公开接收者 JSON 包。接收者包不含私钥种子，可交给发送者用于 A2 加密。
输出不显示口令或 seed；目标已存在时拒绝覆盖。
`

func a2CommandHelp(command string, experimental bool) string {
	prefix := ""
	if experimental {
		prefix = "EXPERIMENTAL/实验性: A2-X 使用未验证的 T64-2/TEM-512 张量层，不提供额外安全声明。\n\n"
	}
	switch command {
	case "a2seal":
		return prefix + `用法: argoseal a2seal -o OUT --to RECIPIENT [--to RECIPIENT ...] [--compress auto|none|deflate|zstd] INPUT

用一个或多个接收者公钥包加密 INPUT，写出 suite=4 的 ARGSEAL3 归档。发送者不需要 Vault 或口令。
--to 可重复，顺序即槽顺序，至少一个；--compress 默认 auto，映射同 T1。
-o 目标已存在时拒绝覆盖；失败不会留下最终输出。
`
	case "a2open":
		return prefix + `用法: argoseal a2open -i ARCHIVE -o OUT --vault VAULT [--passphrase-file FILE]

用一个已授权 Vault 的口令解锁身份，解开 ARGSEAL3 归档并认证完整 Footer/EOF。
明文先写同父目录私有 staging 文件，只有全部校验成功后才提交；失败不留下最终明文。
`
	case "a2pack":
		return prefix + `用法: argoseal a2pack -o OUT --to RECIPIENT [--to RECIPIENT ...] [--compress auto|none|deflate|zstd] DIR

把普通文件和目录打包成规范 tar，再加密为 payload_kind=2 的 ARGSEAL3 归档。
tar 路径安全与 A1 相同；--to 至少一个，可重复；输出不得位于源目录树内。
`
	case "a2unpack":
		return prefix + `用法: argoseal a2unpack -i ARCHIVE -o NEWDIR --vault VAULT [--passphrase-file FILE]

认证并安全解开 payload_kind=2 的 ARGSEAL3 归档到尚不存在的 NEWDIR。
明文只写入私有 staging 目录；tar 安全校验、Footer 与 EOF 全部通过后才不替换地提交。
`
	}
	return prefix
}

func a2ExperimentalGate(o options) error {
	if !o.experimental {
		return usageErr(a2XGateMessage)
	}
	return nil
}

func emitA2XRunWarning(stderr io.Writer) {
	fmt.Fprintln(stderr, a2XRunWarning)
}

func requireA2Input(o options) (string, error) {
	if !o.inputGiven || o.input == "" {
		return "", usageErr("缺少 -i 输入路径")
	}
	if err := isDash(o.input, "输入"); err != nil {
		return "", err
	}
	return o.input, nil
}

func requireA2Vault(o options) (string, error) {
	if !o.vaultGiven || o.vault == "" {
		return "", usageErr("缺少 --vault VAULT")
	}
	if err := isDash(o.vault, "Vault"); err != nil {
		return "", err
	}
	return o.vault, nil
}

func readA2FileLimited(path string, limit int64, what string) ([]byte, error) {
	info, err := os.Stat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, ioErr("%s不存在", what)
		}
		return nil, ioErr("无法访问%s", what)
	}
	if !info.Mode().IsRegular() {
		return nil, usageErr("%s必须是普通文件", what)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, ioErr("无法打开%s", what)
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, ioErr("无法读取%s", what)
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("%w: %s超过 %d 字节上限", argoseal.ErrResourceLimit, what, limit)
	}
	return data, nil
}

func loadA2Recipients(o options) ([]*argoseal.RecipientPublic, error) {
	if len(o.tos) == 0 {
		return nil, usageErr("缺少 --to 接收者公钥；至少需要一个 --to")
	}
	out := make([]*argoseal.RecipientPublic, 0, len(o.tos))
	for _, path := range o.tos {
		if path == "" {
			return nil, usageErr("--to 需要非空路径")
		}
		if err := isDash(path, "接收者公钥"); err != nil {
			return nil, err
		}
		data, err := readA2FileLimited(path, 16<<10, "接收者公钥文件")
		if err != nil {
			return nil, err
		}
		r, err := argoseal.ParseRecipientPublic(data)
		if err != nil {
			return nil, usageErr("接收者公钥文件无效: %v", err)
		}
		out = append(out, r)
	}
	return out, nil
}

func unlockA2Vault(o options, stderr io.Writer) (*argoseal.Vault, error) {
	vaultPath, err := requireA2Vault(o)
	if err != nil {
		return nil, err
	}
	data, err := readA2FileLimited(vaultPath, 1<<20, "Vault")
	if err != nil {
		return nil, err
	}
	pass, err := obtainPassphrase(o, false, "请输入 Vault 口令: ", stderr)
	if err != nil {
		return nil, err
	}
	defer zeroBytes(pass)
	v, err := argoseal.ParseVault(data, pass, nil)
	if err != nil {
		zeroBytes(data)
		return nil, err
	}
	zeroBytes(data)
	return v, nil
}

func writeA2StagedBytes(absOut string, data []byte) (err error) {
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
	if _, err := io.Copy(f, bytes.NewReader(data)); err != nil {
		return ioErr("写入 staging 文件失败: %v", err)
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

func cmdA2VaultInit(args []string, stdout, stderr io.Writer) error {
	o, err := parseArgs(args, vaultInitFlags)
	if err != nil {
		return err
	}
	if o.help {
		fmt.Fprint(stdout, vaultInitHelpText)
		return nil
	}
	if len(o.positionals) != 0 {
		return usageErr("vault-init 不接受位置参数")
	}
	if !o.outputGiven || o.output == "" {
		return usageErr("缺少 -o Vault 输出路径")
	}
	if err := isDash(o.output, "输出"); err != nil {
		return err
	}
	params, err := profileFrom(o)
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
	pass, err := obtainPassphrase(o, true, "请输入新 Vault 口令（至少 12 个码点）: ", stderr)
	if err != nil {
		return err
	}
	defer zeroBytes(pass)
	vaultBytes, _, err := argoseal.CreateVault(pass, params, nil)
	if err != nil {
		return err
	}
	defer zeroBytes(vaultBytes)
	return writeA2StagedBytes(absOut, vaultBytes)
}

func cmdA2VaultPub(args []string, stdout, stderr io.Writer) error {
	o, err := parseArgs(args, vaultPubFlags)
	if err != nil {
		return err
	}
	if o.help {
		fmt.Fprint(stdout, vaultPubHelpText)
		return nil
	}
	input, err := requireA2Input(o)
	if err != nil {
		return err
	}
	if len(o.positionals) != 0 {
		return usageErr("vault-pub 不接受位置参数")
	}
	if !o.outputGiven || o.output == "" {
		return usageErr("缺少 -o 接收者公钥输出路径")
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
	v, err := unlockA2Vault(options{vault: input, vaultGiven: true, passphraseFile: o.passphraseFile, passphraseFileGiven: o.passphraseFileGiven}, stderr)
	if err != nil {
		return err
	}
	defer v.Close()
	bundle, err := v.Recipient().Marshal()
	if err != nil {
		return err
	}
	bundle = append(bundle, '\n')
	return writeA2StagedBytes(absOut, bundle)
}

func cmdA2Seal(args []string, stdout, stderr io.Writer, suite uint16) (err error) {
	experimental := suite == argoseal.A2SuiteTensor
	flags := a2SealFlags
	if experimental {
		flags = a2xSealFlags
	}
	o, err := parseArgs(args, flags)
	if err != nil {
		return err
	}
	if experimental {
		if err := a2ExperimentalGate(o); err != nil {
			return err
		}
	}
	if o.help {
		name := "a2seal"
		if experimental {
			name = "a2xseal"
		}
		fmt.Fprint(stdout, a2CommandHelp(name, experimental))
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
	codec, err := codecFrom(o)
	if err != nil {
		return err
	}
	recipients, err := loadA2Recipients(o)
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
	opts := &argoseal.A2SealOptions{Codec: codec}
	if experimental {
		_, err = argoseal.A2XSeal(f, src, recipients, opts)
	} else {
		_, err = argoseal.A2Seal(f, src, recipients, opts)
	}
	if err != nil {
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
	if experimental {
		emitA2XRunWarning(stderr)
	}
	return nil
}

func cmdA2Open(args []string, stdout, stderr io.Writer, suite uint16) (err error) {
	experimental := suite == argoseal.A2SuiteTensor
	flags := a2OpenFlags
	if experimental {
		flags = a2xOpenFlags
	}
	o, err := parseArgs(args, flags)
	if err != nil {
		return err
	}
	if experimental {
		if err := a2ExperimentalGate(o); err != nil {
			return err
		}
	}
	if o.help {
		name := "a2open"
		if experimental {
			name = "a2xopen"
		}
		fmt.Fprint(stdout, a2CommandHelp(name, experimental))
		return nil
	}
	input, err := requireA2Input(o)
	if err != nil {
		return err
	}
	if len(o.positionals) != 0 {
		return usageErr("a2open 只接受 -i 输入，不接受额外位置参数")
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
	if _, err := requireA2Vault(o); err != nil {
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
	v, err := unlockA2Vault(o, stderr)
	if err != nil {
		return err
	}
	defer v.Close()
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
	if experimental {
		_, err = argoseal.A2XOpen(f, src, v, nil)
	} else {
		_, err = argoseal.A2Open(f, src, v, nil)
	}
	if err != nil {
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
	if experimental {
		emitA2XRunWarning(stderr)
	}
	return nil
}

func cmdA2Pack(args []string, stdout, stderr io.Writer, suite uint16) (err error) {
	experimental := suite == argoseal.A2SuiteTensor
	flags := a2PackFlags
	if experimental {
		flags = a2xPackFlags
	}
	o, err := parseArgs(args, flags)
	if err != nil {
		return err
	}
	if experimental {
		if err := a2ExperimentalGate(o); err != nil {
			return err
		}
	}
	if o.help {
		name := "a2pack"
		if experimental {
			name = "a2xpack"
		}
		fmt.Fprint(stdout, a2CommandHelp(name, experimental))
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
	codec, err := codecFrom(o)
	if err != nil {
		return err
	}
	recipients, err := loadA2Recipients(o)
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
	opts := &argoseal.A2SealOptions{Codec: codec}
	if experimental {
		_, err = argoseal.A2XPack(f, srcReal, recipients, opts)
	} else {
		_, err = argoseal.A2Pack(f, srcReal, recipients, opts)
	}
	if err != nil {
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
	if experimental {
		emitA2XRunWarning(stderr)
	}
	return nil
}

func cmdA2Unpack(args []string, stdout, stderr io.Writer, suite uint16) error {
	experimental := suite == argoseal.A2SuiteTensor
	flags := a2UnpackFlags
	if experimental {
		flags = a2xUnpackFlags
	}
	o, err := parseArgs(args, flags)
	if err != nil {
		return err
	}
	if experimental {
		if err := a2ExperimentalGate(o); err != nil {
			return err
		}
	}
	if o.help {
		name := "a2unpack"
		if experimental {
			name = "a2xunpack"
		}
		fmt.Fprint(stdout, a2CommandHelp(name, experimental))
		return nil
	}
	input, err := requireA2Input(o)
	if err != nil {
		return err
	}
	if len(o.positionals) != 0 {
		return usageErr("a2unpack 只接受 -i 输入，不接受额外位置参数")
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
	if _, err := requireA2Vault(o); err != nil {
		return err
	}
	absOut, err := destinationAbsent(o.output)
	if err != nil {
		return err
	}
	if err := checkOutputParent(absOut); err != nil {
		return err
	}
	v, err := unlockA2Vault(o, stderr)
	if err != nil {
		return err
	}
	defer v.Close()
	src, err := os.Open(input)
	if err != nil {
		return ioErr("无法打开输入文件")
	}
	defer src.Close()
	if experimental {
		if _, err := argoseal.A2XUnpack(absOut, src, v, nil); err != nil {
			return err
		}
	} else {
		if _, err := argoseal.A2Unpack(absOut, src, v, nil); err != nil {
			return err
		}
	}
	if experimental {
		emitA2XRunWarning(stderr)
	}
	return nil
}

func isA2Magic(br *bufio.Reader) bool {
	prefix, err := br.Peek(8)
	return err == nil && bytes.Equal(prefix, []byte(argoseal.A2Magic))
}

type a2InspectJSONDoc struct {
	Authenticated   bool   `json:"authenticated"`
	Warning         string `json:"warning"`
	Format          string `json:"format"`
	Version         uint16 `json:"version"`
	SuiteID         uint16 `json:"suite_id"`
	Flags           uint16 `json:"flags"`
	PayloadKind     uint8  `json:"payload_kind"`
	PayloadKindName string `json:"payload_kind_name"`
	TransformID     uint8  `json:"transform_id"`
	Experimental    bool   `json:"experimental"`
	HeaderLen       uint32 `json:"header_len"`
	ChunkSize       uint32 `json:"chunk_size"`
	SlotCount       uint16 `json:"slot_count"`
	NoncePrefixHex  string `json:"nonce_prefix_hex"`
}

const a2InspectWarning = "未认证声明：inspect 只解析 ARGSEAL3 Header，不验证接收者槽、header_tag 或正文；这些字段可能被篡改。"

func a2FormatName(suite uint16) string {
	if suite == argoseal.A2SuiteTensor {
		return "ArgoSeal-A2-X"
	}
	return "ArgoSeal-A2"
}

func writeA2Inspect(r io.Reader, asJSON bool, stdout io.Writer) error {
	h, err := argoseal.A2Inspect(r, nil)
	if err != nil {
		return err
	}
	experimental := h.Suite == argoseal.A2SuiteTensor
	if asJSON {
		doc := a2InspectJSONDoc{
			Authenticated: false, Warning: a2InspectWarning, Format: a2FormatName(h.Suite),
			Version: h.Version, SuiteID: h.Suite, Flags: h.Flags, PayloadKind: h.PayloadKind,
			PayloadKindName: payloadKindName(h.PayloadKind), TransformID: h.TransformID,
			Experimental: experimental, HeaderLen: h.HeaderLen, ChunkSize: h.ChunkSize,
			SlotCount: h.SlotCount, NoncePrefixHex: hex.EncodeToString(h.NoncePrefix[:]),
		}
		out, err := json.MarshalIndent(doc, "", "  ")
		if err != nil {
			return internalErr("无法编码 A2 inspect JSON")
		}
		if _, err := stdout.Write(append(out, '\n')); err != nil {
			return ioErr("写标准输出失败")
		}
		return nil
	}
	var b strings.Builder
	fmt.Fprintf(&b, "警告: %s\n", a2InspectWarning)
	if experimental {
		fmt.Fprintln(&b, "实验警告: EXPERIMENTAL A2-X 使用未验证的 T64-2/TEM-512，不提供额外安全声明。")
	}
	fmt.Fprintln(&b, "authenticated: false")
	fmt.Fprintf(&b, "format: %s (version=%d, suite_id=%d, flags=%d, transform_id=%d)\n", a2FormatName(h.Suite), h.Version, h.Suite, h.Flags, h.TransformID)
	fmt.Fprintf(&b, "experimental: %t\n", experimental)
	fmt.Fprintf(&b, "header_len: %d\n", h.HeaderLen)
	fmt.Fprintf(&b, "payload_kind: %d (%s)\n", h.PayloadKind, payloadKindName(h.PayloadKind))
	fmt.Fprintf(&b, "chunk_size: %d\n", h.ChunkSize)
	fmt.Fprintf(&b, "slot_count: %d\n", h.SlotCount)
	fmt.Fprintf(&b, "nonce_prefix_hex: %s\n", hex.EncodeToString(h.NoncePrefix[:]))
	if _, err := io.WriteString(stdout, b.String()); err != nil {
		return ioErr("写标准输出失败")
	}
	return nil
}
