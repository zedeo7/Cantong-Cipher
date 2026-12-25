// Command cantong is the Cantong Cipher "high-compression encrypted archive"
// prototype. It is deliberately small: a canonical tar stream is compressed by
// one solid LZMA2 stream inside an xz container and then sealed as a single
// opaque A2-S payload. It never changes or reinterprets the A2/A2-X format.
package cantong

import (
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"strconv"
	"strings"

	"argoseal"
)

const cantongVersion = "0.1.0-prototype"

// Exit codes deliberately match the existing argoseal CLI so scripts can use
// the same classification for both tools.
const (
	exitOK       = 0
	exitUsage    = 2
	exitAuth     = 3
	exitFormat   = 4
	exitIO       = 5
	exitPolicy   = 6
	exitResource = 7
	exitInternal = 8
)

var errNoTerminal = errors.New("cantong: no terminal available")

// cliError carries a stable exit code and a user-facing Chinese category.
type cliError struct {
	code int
	kind string
	msg  string
}

func (e *cliError) Error() string { return e.msg }

func usageErr(format string, a ...interface{}) error {
	return &cliError{code: exitUsage, kind: "用法错误", msg: fmt.Sprintf(format, a...)}
}

func ioErr(format string, a ...interface{}) error {
	return &cliError{code: exitIO, kind: "I/O 错误", msg: fmt.Sprintf(format, a...)}
}

func policyErr(format string, a ...interface{}) error {
	return &cliError{code: exitPolicy, kind: "策略拒绝", msg: fmt.Sprintf(format, a...)}
}

func internalErr(format string, a ...interface{}) error {
	return &cliError{code: exitInternal, kind: "内部错误", msg: fmt.Sprintf(format, a...)}
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

// Main is the shared command-line entry point used by the cantong wrapper and
// (for native operations) by ct zip. It preserves the prototype's exit codes.
func Main(args []string, stdout, stderr io.Writer) int {
	return run(args, stdout, stderr)
}

// run is separated from main so tests can call it without os.Exit. A panic is
// converted to exit code 8 without printing a stack or heap contents.
func run(args []string, stdout, stderr io.Writer) (code int) {
	defer func() {
		if r := recover(); r != nil {
			fmt.Fprintln(stderr, "cantong: 内部错误: 内部不变量失败")
			code = exitInternal
		}
	}()
	err := execute(args, stdout, stderr)
	if err == nil {
		return exitOK
	}
	return reportError(stderr, err)
}

func execute(args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		return usageErr("缺少子命令（运行 cantong --help 查看用法）")
	}
	switch args[0] {
	case "--help", "-h", "help":
		if args[0] == "help" && len(args) > 1 {
			switch args[1] {
			case "pack":
				fmt.Fprint(stdout, packHelpText)
				return nil
			case "unpack":
				fmt.Fprint(stdout, unpackHelpText)
				return nil
			}
		}
		fmt.Fprint(stdout, mainHelp)
		return nil
	case "--version", "-V", "version":
		fmt.Fprintf(stdout, "cantong %s\n", cantongVersion)
		return nil
	case "pack":
		return cmdPack(args[1:], stdout, stderr)
	case "unpack":
		return cmdUnpack(args[1:], stdout, stderr)
	default:
		return usageErr("未知子命令 %q（运行 cantong --help 查看用法）", args[0])
	}
}

// sanitizeMessage makes every diagnostic a single terminal-safe line.
func sanitizeMessage(msg string) string {
	var b strings.Builder
	count := 0
	for _, r := range msg {
		if r == '\n' || r == '\r' || r == '\t' || r == '\u2028' || r == '\u2029' {
			r = ' '
		} else if r < 0x20 || (r >= 0x7f && r <= 0x9f) {
			r = '?'
		}
		if count >= 600 {
			b.WriteString("…")
			break
		}
		b.WriteRune(r)
		count++
	}
	s := strings.TrimSpace(b.String())
	if s == "" {
		return "未知错误"
	}
	return s
}

const authMessage = "Vault 口令错误，或归档未通过 A2 认证／与本 Vault 不匹配"

func reportError(stderr io.Writer, err error) int {
	code, kind, msg := ClassifyError(err)
	fmt.Fprintf(stderr, "cantong: %s: %s\n", kind, sanitizeMessage(msg))
	return code
}

// ClassifyError maps a shared-core error to the prototype's stable exit code,
// Chinese category, and a message that is safe to print. Callers must still
// pass the message through SanitizeMessage before writing it to a terminal.
func ClassifyError(err error) (code int, kind, msg string) {
	var ce *cliError
	if errors.As(err, &ce) {
		return ce.code, ce.kind, ce.msg
	}
	switch {
	case errors.Is(err, argoseal.ErrAuthentication):
		code, kind, msg = exitAuth, "认证失败", authMessage
	case errors.Is(err, argoseal.ErrInvalidArgument):
		code, kind, msg = exitUsage, "参数错误", err.Error()
	case errors.Is(err, argoseal.ErrDestinationExists):
		code, kind, msg = exitPolicy, "策略拒绝", "目标已存在，不会覆盖"
	case errors.Is(err, argoseal.ErrUnsafeArchive):
		code, kind, msg = exitPolicy, "策略拒绝", err.Error()
	case errors.Is(err, argoseal.ErrArchiveCollision):
		code, kind, msg = exitPolicy, "策略拒绝", err.Error()
	case errors.Is(err, argoseal.ErrResourceLimit):
		code, kind, msg = exitResource, "资源上限", err.Error()
	case errors.Is(err, argoseal.ErrFormat):
		code, kind, msg = exitFormat, "格式错误", err.Error()
	case errors.Is(err, argoseal.ErrUnsupported):
		code, kind, msg = exitFormat, "格式错误", err.Error()
	case errors.Is(err, argoseal.ErrTruncated):
		code, kind, msg = exitFormat, "格式错误", err.Error()
	case errors.Is(err, argoseal.ErrTrailingData):
		code, kind, msg = exitFormat, "格式错误", err.Error()
	default:
		code, kind, msg = exitIO, "I/O 错误", err.Error()
	}
	return code, kind, msg
}

// parsedArgs is the small, strict argument parser shared by pack and unpack.
// Positionals and flags may be interleaved. Long flags accept --name value and
// --name=value; -o/-i accept -o value, -o=value and the long aliases
// --output/--input.
type parsedArgs struct {
	values      map[string][]string
	positionals []string
	help        bool
}

type flagSpec struct {
	repeatable bool
}

func parseArgs(args []string, spec map[string]flagSpec) (*parsedArgs, error) {
	p := &parsedArgs{values: make(map[string][]string)}
	positionalOnly := false
	for i := 0; i < len(args); i++ {
		a := args[i]
		if positionalOnly {
			p.positionals = append(p.positionals, a)
			continue
		}
		if a == "--" {
			positionalOnly = true
			continue
		}
		if a == "--help" || a == "-h" {
			p.help = true
			continue
		}
		var name, val string
		hasVal := false
		switch {
		case a == "-o" || a == "--output":
			name = "output"
		case a == "-i" || a == "--input":
			name = "input"
		case strings.HasPrefix(a, "-o="):
			name, val, hasVal = "output", a[3:], true
		case strings.HasPrefix(a, "-i="):
			name, val, hasVal = "input", a[3:], true
		case strings.HasPrefix(a, "--"):
			body := a[2:]
			if j := strings.IndexByte(body, '='); j >= 0 {
				name, val, hasVal = body[:j], body[j+1:], true
			} else {
				name = body
			}
		case strings.HasPrefix(a, "-") && a != "-":
			return nil, usageErr("未知选项 %q", a)
		default:
			p.positionals = append(p.positionals, a)
			continue
		}
		fs, ok := spec[name]
		if !ok {
			return nil, usageErr("未知选项 %q", a)
		}
		if !hasVal {
			if i+1 >= len(args) {
				return nil, usageErr("选项 --%s 缺少值", name)
			}
			i++
			val = args[i]
		}
		if val == "" {
			return nil, usageErr("选项 --%s 需要非空值", name)
		}
		if !fs.repeatable && len(p.values[name]) != 0 {
			return nil, usageErr("选项 --%s 重复", name)
		}
		p.values[name] = append(p.values[name], val)
	}
	return p, nil
}

// one returns the single value of a non-repeatable flag, or ("", false).
func (p *parsedArgs) one(name string) (string, bool) {
	v := p.values[name]
	if len(v) == 0 {
		return "", false
	}
	return v[0], true
}

func requireOnePositional(p *parsedArgs, what string) (string, error) {
	if len(p.positionals) == 0 {
		return "", usageErr("缺少%s", what)
	}
	if len(p.positionals) > 1 {
		return "", usageErr("多余的位置参数（只接受一个%s）", what)
	}
	if p.positionals[0] == "-" {
		return "", usageErr("不支持用 - 表示标准输入/输出")
	}
	if p.positionals[0] == "" {
		return "", usageErr("路径参数不能为空")
	}
	return p.positionals[0], nil
}

func rejectDash(path, what string) error {
	if path == "-" {
		return usageErr("不支持用 - 表示%s的标准输入/输出", what)
	}
	if path == "" {
		return usageErr("%s路径不能为空", what)
	}
	return nil
}

// parseByteSize parses a positive byte count with an optional binary suffix
// (K/M/G/T, KB/KiB/MB/MiB/GB/GiB/TB/TiB; all multiples of 1024).
func parseByteSize(s string) (uint64, error) {
	t := strings.ToUpper(strings.TrimSpace(s))
	if t == "" {
		return 0, fmt.Errorf("empty size")
	}
	mult := uint64(1)
	suffixes := []struct {
		s string
		m uint64
	}{
		{"TIB", 1 << 40}, {"GIB", 1 << 30}, {"MIB", 1 << 20}, {"KIB", 1 << 10},
		{"TB", 1 << 40}, {"GB", 1 << 30}, {"MB", 1 << 20}, {"KB", 1 << 10},
		{"T", 1 << 40}, {"G", 1 << 30}, {"M", 1 << 20}, {"K", 1 << 10},
	}
	for _, suf := range suffixes {
		if strings.HasSuffix(t, suf.s) {
			mult = suf.m
			t = strings.TrimSuffix(t, suf.s)
			break
		}
	}
	n, err := strconv.ParseUint(t, 10, 64)
	if err != nil || n == 0 {
		return 0, fmt.Errorf("want a positive integer with optional K/M/G/T suffix")
	}
	if n > math.MaxUint64/mult {
		return 0, fmt.Errorf("size overflows uint64")
	}
	return n * mult, nil
}

const mainHelp = `cantong ` + cantongVersion + ` — Cantong Cipher 加密高压缩归档（原型）

用法:
  cantong pack   --to RECIPIENT [--to RECIPIENT ...] -o OUT.ctar [--level 1..9] INPUT_DIR
  cantong unpack -i ARCHIVE.ctar -o OUT_DIR --vault VAULT [--passphrase-file FILE] [--max-output SIZE]
  cantong version | --version
  cantong --help | help [pack|unpack]

pack:
  把 INPUT_DIR 的普通文件和目录写成确定性 tar 流（名称排序、零 mtime、UID/GID=0、
  目录 0755、文件 0644 或保留可执行位），整体用 xz 容器中的单个 LZMA2 solid 块压缩。
  A2 opaque 载荷内先放固定 10 字节 CTP1 头（magic "CTP1"、version=1、
  codec=1 表示 xz-LZMA2、flags=0、reserved=0），再放 xz 流；整个载荷作为一个 A2-S
  opaque payload（suite=4, payload_kind=1, Codec=none）加密给一个或多个接收者。
  发送者只需要公钥包，不需要 Vault 或口令。
  默认 --level 5（16 MiB 字典、HashTable4）；级别表见 PROTOTYPE.md。
  -o 目标已存在时拒绝覆盖；输出及私有 staging 不得位于源目录树内。

unpack:
  解锁 Vault（--passphrase-file，或终端无回显提示）→ A2Open 逐记录先认证，再把已认证
  字节交给解码器 → 按固定 10 字节 CTP1 头显式选择 codec（0=raw tar，1=xz/LZMA2；无嗅探、
  无回退）→ xz 解码 → 安全 tar 解包到尚不存在的 OUT_DIR。仅接受 suite=4/payload_kind=1
  的 A2-S 归档；A2-X(suite=5) 与 payload_kind=2 一律拒绝。
  --max-output 独立限制解压后的 tar 字节流总量（默认 8GiB；支持 K/M/G/T 后缀，1024 进制），
  不是 A2Open 对 opaque 载荷的字节限制。
  只有 tar 解包完成、xz 流结束且 A2Open 验证完整 Footer/EOF/无尾随之后，才把 staging
  不替换地重命名提交为 OUT_DIR；失败或中途退出会清理 staging，不留下最终目标。
  路径穿越、绝对路径、空名、重复/大小写折叠冲突、文件与目录冲突、链接和特殊文件均拒绝。

退出码:
  0 成功       2 用法/参数错误    3 认证失败       4 格式/结构/解压错误
  5 I/O/系统错误  6 策略拒绝        7 资源上限       8 内部错误

选项可出现在位置参数前后；支持 --flag value、--flag=value、-o value、-o=value。
不支持 -（stdin/stdout）。压缩会泄露明文可压缩性长度；本原型未经外部安全审计。

示例:
  argoseal vault-init -o me.avlt --profile balanced
  argoseal vault-pub -i me.avlt -o me.recipient.json
  cantong pack --to me.recipient.json -o docs.ctar DIR
  cantong unpack -i docs.ctar -o DIR.restored --vault me.avlt --passphrase-file pass.txt
`

const packHelpText = `用法: cantong pack --to RECIPIENT [--to RECIPIENT ...] -o OUT.ctar [--level 1..9] INPUT_DIR

把 INPUT_DIR 打包为确定性 tar → 单个 xz(LZMA2) solid 流；A2 opaque 载荷内依次为固定
10 字节 CTP1 头（"CTP1"、version=1、codec=1、flags=reserved=0）和 xz 流。
--to 可重复（1..256 个），至少一个；接收者公钥包由 argoseal vault-pub 生成。
--level 默认 5；1..9 控制 LZMA2 字典/前瞻缓冲（HashTable4 匹配器；见 PROTOTYPE.md）。
仅收录普通文件和目录；符号链接/重解析点/设备/FIFO/socket 等导致失败。
硬链接文件按普通文件内容各自收录（tar 中不产生链接类型）。
输出已存在时拒绝覆盖；失败不留下最终输出；staging 位于输出父目录。
`

const unpackHelpText = `用法: cantong unpack -i ARCHIVE.ctar -o OUT_DIR --vault VAULT [--passphrase-file FILE] [--max-output SIZE]

认证并解开 cantong pack 生成的 A2-S suite=4 payload_kind=1 归档到尚不存在的 OUT_DIR。
--passphrase-file 文件末尾一个 CRLF/LF/CR 会被去掉；未提供时从终端无回显读取一次口令。
载荷以固定 10 字节 CTP1 头声明 codec（0=raw tar，1=xz/LZMA2），未知/不匹配即报错；
不会嗅探或回退到另一种编码。A2Open 逐记录认证后才把该记录的明文字节交给解码器；
完整 A2 Footer/EOF、xz 流结束与独立的 --max-output 检查全部通过后才提交 OUT_DIR。
--max-output 限制解压后的 tar 流字节数，默认 8GiB（8<<30），tar 头/填充也计入。
A2 认证失败退出 3；xz/tar 结构问题退出 4；目标已存在或 tar 条目不安全/冲突退出 6；
超过 --max-output 或条目/名称预算退出 7。失败时不创建最终 OUT_DIR，并清理私有 staging。
解包出的目录/可执行文件为 0700，其余普通文件为 0600（不恢复属主、时间、setuid 等）。
`

// zeroBytes wipes credential-derived byte slices in place.
func zeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
