package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"argoseal"
)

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

var errNoTerminal = errors.New("argoseal: no terminal available")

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

// run is kept separate from main so tests can call it without os.Exit. A panic
// is converted to exit code 8 without printing a stack or any heap contents.
func run(args []string, stdout, stderr io.Writer) (code int) {
	defer func() {
		if r := recover(); r != nil {
			fmt.Fprintln(stderr, "argoseal: 内部错误: 内部不变量失败")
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
		return usageErr("缺少子命令（运行 argoseal --help 查看用法）")
	}
	switch args[0] {
	case "--help", "-h", "help":
		fmt.Fprint(stdout, mainHelp)
		return nil
	case "--version", "version":
		fmt.Fprintf(stdout, "argoseal %s\n", argoseal.Version)
		return nil
	case "seal":
		return cmdSeal(args[1:], stdout, stderr)
	case "open":
		return cmdOpen(args[1:], stdout, stderr)
	case "pack":
		return cmdPack(args[1:], stdout, stderr)
	case "unpack":
		return cmdUnpack(args[1:], stdout, stderr)
	case "inspect":
		return cmdInspect(args[1:], stdout, stderr)
	case "selftest":
		return cmdSelftest(args[1:], stdout, stderr)
	case "cseal":
		return cmdT1Seal(args[1:], stdout, stderr, argoseal.T1Suite)
	case "copen":
		return cmdT1Open(args[1:], stdout, stderr, argoseal.T1Suite)
	case "cpack":
		return cmdT1Pack(args[1:], stdout, stderr, argoseal.T1Suite)
	case "cunpack":
		return cmdT1Unpack(args[1:], stdout, stderr, argoseal.T1Suite)
	case "xseal":
		return cmdT1Seal(args[1:], stdout, stderr, argoseal.T1XSuite)
	case "xopen":
		return cmdT1Open(args[1:], stdout, stderr, argoseal.T1XSuite)
	case "xpack":
		return cmdT1Pack(args[1:], stdout, stderr, argoseal.T1XSuite)
	case "xunpack":
		return cmdT1Unpack(args[1:], stdout, stderr, argoseal.T1XSuite)
	case "vault-init":
		return cmdA2VaultInit(args[1:], stdout, stderr)
	case "vault-pub":
		return cmdA2VaultPub(args[1:], stdout, stderr)
	case "a2seal":
		return cmdA2Seal(args[1:], stdout, stderr, argoseal.A2SuiteStable)
	case "a2open":
		return cmdA2Open(args[1:], stdout, stderr, argoseal.A2SuiteStable)
	case "a2pack":
		return cmdA2Pack(args[1:], stdout, stderr, argoseal.A2SuiteStable)
	case "a2unpack":
		return cmdA2Unpack(args[1:], stdout, stderr, argoseal.A2SuiteStable)
	case "a2xseal":
		return cmdA2Seal(args[1:], stdout, stderr, argoseal.A2SuiteTensor)
	case "a2xopen":
		return cmdA2Open(args[1:], stdout, stderr, argoseal.A2SuiteTensor)
	case "a2xpack":
		return cmdA2Pack(args[1:], stdout, stderr, argoseal.A2SuiteTensor)
	case "a2xunpack":
		return cmdA2Unpack(args[1:], stdout, stderr, argoseal.A2SuiteTensor)
	default:
		return usageErr("未知子命令 %q（运行 argoseal --help 查看用法）", args[0])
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

const authMessage = "口令、keyfile 或归档内容不正确"

func reportError(stderr io.Writer, err error) int {
	var ce *cliError
	if errors.As(err, &ce) {
		fmt.Fprintf(stderr, "argoseal: %s: %s\n", ce.kind, sanitizeMessage(ce.msg))
		return ce.code
	}
	var code int
	var kind, msg string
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
	fmt.Fprintf(stderr, "argoseal: %s: %s\n", kind, sanitizeMessage(msg))
	return code
}

// options is the parsed command line. Positionals and flags may be interleaved.
type options struct {
	profile             string
	keyfile             string
	passphraseFile      string
	output              string
	compress            string
	vault               string
	input               string
	tos                 []string
	profileGiven        bool
	keyfileGiven        bool
	passphraseFileGiven bool
	outputGiven         bool
	compressGiven       bool
	vaultGiven          bool
	inputGiven          bool
	toGiven             bool
	experimental        bool
	json                bool
	help                bool
	positionals         []string
}

type flagSet map[string]bool

func parseArgs(args []string, allowed flagSet) (options, error) {
	var o options
	seen := make(map[string]bool)
	positionalOnly := false

	setValue := func(name, val string) error {
		if name == "to" && allowed["to"] {
			o.tos = append(o.tos, val)
			o.toGiven = true
			return nil
		}
		if seen[name] {
			return usageErr("选项 %s 重复", flagDisplay(name))
		}
		seen[name] = true
		switch name {
		case "profile":
			o.profile = val
			o.profileGiven = true
		case "keyfile":
			o.keyfile = val
			o.keyfileGiven = true
		case "passphrase-file":
			o.passphraseFile = val
			o.passphraseFileGiven = true
		case "output":
			o.output = val
			o.outputGiven = true
		case "compress":
			o.compress = val
			o.compressGiven = true
		case "vault":
			o.vault = val
			o.vaultGiven = true
		case "input":
			o.input = val
			o.inputGiven = true
		}
		return nil
	}

	for i := 0; i < len(args); i++ {
		a := args[i]
		if positionalOnly {
			o.positionals = append(o.positionals, a)
			continue
		}
		if a == "--" {
			positionalOnly = true
			continue
		}
		if a == "--help" || a == "-h" {
			o.help = true
			continue
		}
		if a == "--json" {
			if !allowed["json"] {
				return o, usageErr("未知选项 --json")
			}
			if seen["json"] {
				return o, usageErr("选项 --json 重复")
			}
			seen["json"] = true
			o.json = true
			continue
		}
		if strings.HasPrefix(a, "--") {
			body := a[2:]
			name, val := body, ""
			hasValue := false
			if j := strings.IndexByte(body, '='); j >= 0 {
				name, val, hasValue = body[:j], body[j+1:], true
			}
			if !allowed[name] || name == "json" {
				return o, usageErr("未知选项 %q", "--"+name)
			}
			if name == "experimental" {
				if hasValue {
					return o, usageErr("选项 --experimental 不接受值")
				}
				if seen[name] {
					return o, usageErr("选项 --experimental 重复")
				}
				seen[name] = true
				o.experimental = true
				continue
			}
			if !hasValue {
				if i+1 >= len(args) || args[i+1] == "--" || strings.HasPrefix(args[i+1], "--") || args[i+1] == "-o" {
					return o, usageErr("选项 --%s 缺少值", name)
				}
				i++
				val = args[i]
			}
			if err := setValue(name, val); err != nil {
				return o, err
			}
			continue
		}
		if a == "-o" {
			if !allowed["output"] {
				return o, usageErr("未知选项 -o")
			}
			if i+1 >= len(args) || args[i+1] == "--" {
				return o, usageErr("选项 -o 缺少值")
			}
			i++
			if err := setValue("output", args[i]); err != nil {
				return o, err
			}
			continue
		}
		if strings.HasPrefix(a, "-o=") {
			if !allowed["output"] {
				return o, usageErr("未知选项 -o")
			}
			if err := setValue("output", a[3:]); err != nil {
				return o, err
			}
			continue
		}
		if a == "-i" {
			if !allowed["input"] {
				return o, usageErr("未知选项 -i")
			}
			if i+1 >= len(args) || args[i+1] == "--" {
				return o, usageErr("选项 -i 缺少值")
			}
			i++
			if err := setValue("input", args[i]); err != nil {
				return o, err
			}
			continue
		}
		if strings.HasPrefix(a, "-i=") {
			if !allowed["input"] {
				return o, usageErr("未知选项 -i")
			}
			if err := setValue("input", a[3:]); err != nil {
				return o, err
			}
			continue
		}
		if a != "-" && strings.HasPrefix(a, "-") {
			return o, usageErr("未知选项 %q", a)
		}
		o.positionals = append(o.positionals, a)
	}
	return o, nil
}

func flagDisplay(name string) string {
	switch name {
	case "passphrase-file":
		return "--passphrase-file"
	case "output":
		return "-o"
	case "input":
		return "-i"
	default:
		return "--" + name
	}
}

func requireOnePositional(o options, what string) (string, error) {
	if len(o.positionals) == 0 {
		return "", usageErr("缺少%s", what)
	}
	if len(o.positionals) > 1 {
		return "", usageErr("多余的位置参数（只接受一个%s）", what)
	}
	if o.positionals[0] == "-" {
		return "", usageErr("v1 不支持用 - 表示标准输入/输出")
	}
	if o.positionals[0] == "" {
		return "", usageErr("路径参数不能为空")
	}
	return o.positionals[0], nil
}

func isDash(path, label string) error {
	if path == "-" {
		return usageErr("v1 不支持用 - 表示%s的标准输入/输出", label)
	}
	return nil
}

const mainHelp = `ArgoSeal 3.0 — 认证加密、多接收者归档与目录打包工具

用法:
  argoseal seal   [--profile fast|balanced|paranoid] [--keyfile FILE] [--passphrase-file FILE] INPUT -o OUTPUT
  argoseal open   [--keyfile FILE] [--passphrase-file FILE] INPUT -o OUTPUT
  argoseal pack   [--profile fast|balanced|paranoid] [--keyfile FILE] [--passphrase-file FILE] DIR -o OUTPUT
  argoseal unpack [--keyfile FILE] [--passphrase-file FILE] INPUT -o NEWDIR
  argoseal inspect [--json] INPUT
  argoseal selftest
  argoseal cseal   [--profile ...] [--compress auto|none|deflate|zstd] [--keyfile FILE] [--passphrase-file FILE] INPUT -o OUTPUT
  argoseal copen   [--keyfile FILE] [--passphrase-file FILE] INPUT -o OUTPUT
  argoseal cpack   [--profile ...] [--compress auto|none|deflate|zstd] [--keyfile FILE] [--passphrase-file FILE] DIR -o OUTPUT
  argoseal cunpack [--keyfile FILE] [--passphrase-file FILE] INPUT -o NEWDIR
  argoseal xseal   --experimental [同 cseal 选项] INPUT -o OUTPUT
  argoseal xopen   --experimental [同 copen 选项] INPUT -o OUTPUT
  argoseal xpack   --experimental [同 cpack 选项] DIR -o OUTPUT
  argoseal xunpack --experimental [同 cunpack 选项] INPUT -o NEWDIR
  argoseal vault-init -o VAULT [--profile fast|balanced|paranoid] [--passphrase-file FILE]
  argoseal vault-pub -i VAULT -o RECIPIENT [--passphrase-file FILE]
  argoseal a2seal -o OUT --to RECIPIENT [--to RECIPIENT ...] [--compress auto|none|deflate|zstd] INPUT
  argoseal a2open -i ARCHIVE -o OUT --vault VAULT [--passphrase-file FILE]
  argoseal a2pack -o OUT --to RECIPIENT [...] [--compress ...] DIR
  argoseal a2unpack -i ARCHIVE -o NEWDIR --vault VAULT [--passphrase-file FILE]
  argoseal a2xseal     --experimental [同 a2seal 选项] ...
  argoseal a2xopen     --experimental [同 a2open 选项] ...
  argoseal a2xpack     --experimental [同 a2pack 选项] ...
  argoseal a2xunpack   --experimental [同 a2unpack 选项] ...
  argoseal --help | --version

选项可出现在位置参数前后；支持 --flag value、--flag=value 和 -o value/-o=value。
没有 --passphrase-file 时，从终端无回显读取口令（seal/pack 输入两次确认）。
不支持 -（stdin/stdout）数据通道、--force 或管道明文流。

兼容性:
  seal/open/pack/unpack 仍是原 A1 格式；c* 命令读写新 T1（suite=2）。
  x* 命令读写实验性 T1X（suite=3），必须显式 --experimental。
  T1X 为未验证的实验性张量层，不提供额外安全声明，不得用于真实高价值秘密。
  a2* 命令读写 A2（suite=4）；a2x* 读写实验性 A2-X（suite=5），必须显式 --experimental。
  A2-X 使用未验证的 T64-2/TEM-512，不提供额外安全声明；A2/T64-2 均未经外部正式审计。
  Vault 是本地长期身份：必须离线备份；丢失 Vault 或口令且无备份将无法恢复。
  A2 不提供静态归档前向保密、发送者认证或整档回滚保护。
  T1 压缩仅用于静态归档；压缩会泄露明文相关长度，敏感交互场景可用 --compress none。

退出码:
  0 成功       2 用法/参数错误    3 认证失败       4 格式/结构错误
  5 I/O/系统错误  6 策略拒绝        7 资源上限       8 内部错误/selftest 失败

inspect 只解析未认证的 Header；其成功不代表归档已通过认证。
`
