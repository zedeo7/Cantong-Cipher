// Command ctzip is the CTZIP P0 front end: native Cantong-S archives, an
// explicit cross-format extractor, and the explicitly downgraded Portable
// Bridge (WinZip AES-256 AE-2 ZIP + A2-S/CTK1 key capsule).
package main

import (
	"errors"
	"fmt"
	"io"
	"math"
	"strconv"
	"strings"

	"argoseal"
	"argoseal/internal/cantong"
)

const ctzipVersion = "0.6.0-lens"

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

func resourceErr(format string, a ...interface{}) error {
	return &cliError{code: exitResource, kind: "资源上限", msg: fmt.Sprintf(format, a...)}
}

func authErr(format string, a ...interface{}) error {
	return &cliError{code: exitAuth, kind: "认证失败", msg: fmt.Sprintf(format, a...)}
}

func formatErr(format string, a ...interface{}) error {
	return &cliError{code: exitFormat, kind: "格式错误", msg: fmt.Sprintf(format, a...)}
}

func run(args []string, stdout, stderr io.Writer) (code int) {
	defer func() {
		if recover() != nil {
			fmt.Fprintln(stderr, "ctzip: 内部错误: 内部不变量失败")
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
		return usageErr("缺少子命令（运行 ctzip --help 查看用法）")
	}
	switch args[0] {
	case "--help", "-h", "help":
		if args[0] == "help" && len(args) > 1 {
			if h, ok := commandHelp[args[1]]; ok {
				fmt.Fprint(stdout, h)
				return nil
			}
		}
		fmt.Fprint(stdout, mainHelp)
		return nil
	case "--version", "-V", "version":
		fmt.Fprintf(stdout, "ctzip %s\n", ctzipVersion)
		return nil
	case "pack":
		return cmdPack(args[1:], stdout, stderr)
	case "unpack":
		return cmdUnpack(args[1:], stdout, stderr)
	case "extract":
		return cmdExtract(args[1:], stdout, stderr)
	case "lens":
		return cmdLens(args[1:], stdout, stderr)
	case "export-portable":
		return cmdExportPortable(args[1:], stdout, stderr)
	case "key-unlock":
		return cmdKeyUnlock(args[1:], stdout, stderr)
	case "gui":
		return cmdGUI(args[1:], stdout, stderr)
	default:
		return usageErr("未知子命令 %q（运行 ctzip --help 查看用法）", args[0])
	}
}

func reportError(stderr io.Writer, err error) int {
	var ce *cliError
	if errors.As(err, &ce) {
		fmt.Fprintf(stderr, "ctzip: %s: %s\n", ce.kind, cantong.SanitizeMessage(ce.msg))
		return ce.code
	}
	code, kind, msg := cantong.ClassifyError(err)
	fmt.Fprintf(stderr, "ctzip: %s: %s\n", kind, cantong.SanitizeMessage(msg))
	return code
}

type flagSpec struct {
	repeatable bool
	boolean    bool
}

type parsedArgs struct {
	values      map[string][]string
	bools       map[string]bool
	positionals []string
	help        bool
}

func parseFlags(args []string, spec map[string]flagSpec) (*parsedArgs, error) {
	p := &parsedArgs{values: make(map[string][]string), bools: make(map[string]bool)}
	seen := make(map[string]int)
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
		if fs.boolean {
			if hasVal {
				return nil, usageErr("选项 --%s 是开关，不接受值", name)
			}
			if seen[name] > 0 {
				return nil, usageErr("选项 --%s 重复", name)
			}
			seen[name]++
			p.bools[name] = true
			continue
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
		if !fs.repeatable && seen[name] > 0 {
			return nil, usageErr("选项 --%s 重复", name)
		}
		seen[name]++
		p.values[name] = append(p.values[name], val)
	}
	return p, nil
}

func (p *parsedArgs) one(name string) (string, bool) {
	v := p.values[name]
	if len(v) == 0 {
		return "", false
	}
	return v[0], true
}

func oneInput(p *parsedArgs, what string) (string, error) {
	in, has := p.one("input")
	if len(p.positionals) == 0 {
		if !has {
			return "", usageErr("缺少%s（可用 -i 或位置参数）", what)
		}
		if in == "-" || in == "" {
			return "", usageErr("%s路径无效", what)
		}
		return in, nil
	}
	if len(p.positionals) > 1 {
		return "", usageErr("多余的位置参数（只接受一个%s）", what)
	}
	if has {
		return "", usageErr("%s不能同时用 -i 和位置参数指定", what)
	}
	if p.positionals[0] == "-" || p.positionals[0] == "" {
		return "", usageErr("%s路径无效或使用了不支持的 -", what)
	}
	return p.positionals[0], nil
}

func requireOutput(p *parsedArgs) (string, error) {
	out, ok := p.one("output")
	if !ok {
		return "", usageErr("缺少 -o 输出路径")
	}
	if out == "-" || out == "" {
		return "", usageErr("输出路径无效或不支持 -")
	}
	return out, nil
}

func parseMaxOutput(p *parsedArgs) (uint64, error) {
	maxOutput := uint64(8) << 30
	if s, ok := p.one("max-output"); ok {
		n, err := cantong.ParseByteSize(s)
		if err != nil || n > math.MaxInt64 {
			return 0, usageErr("无效 --max-output %q（需要正的字节数，可带 K/M/G/T 后缀）", s)
		}
		maxOutput = n
	}
	return maxOutput, nil
}

func parseProfile(level, profile string, hasLevel, hasProfile bool) (int, error) {
	if hasLevel && hasProfile {
		return 0, usageErr("--level 与 --profile 不能同时使用")
	}
	if hasProfile {
		switch profile {
		case "fast":
			return 1, nil
		case "balanced":
			return 5, nil
		case "max":
			return 9, nil
		default:
			return 0, usageErr("无效 --profile %q（可选 fast/balanced/max）", profile)
		}
	}
	if hasLevel {
		n, err := strconv.Atoi(level)
		if err != nil || n < 1 || n > 9 {
			return 0, usageErr("无效 --level %q（可选 1..9）", level)
		}
		return n, nil
	}
	return 5, nil
}

const mainHelp = `ctzip ` + ctzipVersion + ` — CTZIP P0：原生存档、显式跨格式解压与降级便携桥

用法:
  ctzip pack   --to RECIPIENT [--to RECIPIENT ...] -o OUT.ctar [--profile fast|balanced|max | --level 1..9] INPUT_DIR
  ctzip unpack ARCHIVE.ctar -o NEWDIR --vault VAULT [--passphrase-file FILE] [--max-output SIZE]
  ctzip extract ARCHIVE -o NEWDIR [--vault VAULT --passphrase-file FILE] [--password-file FILE] [--max-output SIZE]
  ctzip lens ARCHIVE --vault VAULT [--passphrase-file FILE] (--query TEXT [--queries-file FILE] | --queries-file FILE | --list | --show PATH) [OPTIONS]
  ctzip export-portable INPUT_DIR -o OUT.portable.zip --to RECIPIENT [--to ...]
  ctzip export-portable -i IN.ctar -o OUT.portable.zip --to RECIPIENT [--to ...] --vault VAULT [--passphrase-file FILE]
  ctzip key-unlock -i OUT.portable.ctkey --vault VAULT [--portable OUT.portable.zip] [--passphrase-file FILE] [--reveal | --verify-only]
  ctzip gui [--listen 127.0.0.1:0] [--no-open] [--lang zh|en]
  ctzip version | --version
  ctzip --help | help [pack|unpack|extract|lens|export-portable|key-unlock|gui]

原生存档 (pack/unpack):
  .ctar 是 A2-S suite=4 opaque + CTP1 v1 + 单 xz/LZMA2 solid tar。pack 写 CT-LZMA2
  codec=1。profile fast/balanced/max 映射 --level 1/5/9；CTP1 保留位仍全零。
  unpack 只接受原生 ARGSEAL3/CTP1，绝不把未知格式交给跨格式后端。
  --max-output 默认 8GiB；原生路径限制解压后的 tar 流总量。

文献透镜 (lens):
  lens 只接受原生 A2-S/CTP1 .ctar，用 Vault 解密后在内存中解 xz/tar 并读取文本；
  不把成员写入磁盘、不创建提取目录、不调用外部工具。需要 --vault；--passphrase-file
  省略时走终端交互口令。模式三选一：--query TEXT（子串，默认忽略大小写，可 --regex /
  --case-sensitive）、--queries-file FILE（每行一个词，可与 --query 合并；同一次解密/
  解压/扫描中用 Aho–Corasick 匹配多个子串，人读输出为 query<TAB>path:line: text）、
  --list（path<TAB>size）、--show PATH（仅输出该文本成员的 UTF-8）。
  默认按文本扩展名选成员（--extensions/--ext 覆盖，--all-text 取消扩展名过滤）；
  --encoding auto|utf-8|gb18030；--json 输出稳定结构化对象。
  --max-hits 默认 1000（0 不限，上限 1000000）；达到后仍完整扫描并验证整个归档；
  --max-line-bytes 默认 1MiB（超长行截断并标记）；--max-show-bytes 默认 8MiB；
  --max-output 默认 8GiB，限 xz 解出的 tar 流总量（含头/填充）。
  任何 stdout 结果都在 tar 结束、xz SingleStream 结束与 A2 Footer/EOF 验证成功后才输出；
  认证/格式/限额失败时 stdout 为空。详见 cantong-cipher/LENS.md。

显式跨格式 extract:
  先按结构化 magic/内容识别 ARGSEAL3(原生)、tar、zip、7z、rar，并在已知后缀与内容
  冲突时拒绝。tar 与 zip/7z/rar 只进入私有 staging，完整成功且不覆盖才提交 NEWDIR。
  tar: 与 cantong 相同规则；zip: 普通 Store/Deflate 与 WinZip AES(AE-1/AE-2, yeka fork)；
  7z: 纯 Go sevenzip；rar: 纯 Go rardecode/v2（只读）。不支持 ZipCrypto、SFX、分卷、
  嵌套归档自动递归、链接/设备/重解析点。7z/rar 的 --max-output 限制实际解压内容总量。
  加密 zip/7z/rar 必须用 --password-file 提供密码；未提供/错误/不支持时失败且不提交。
  ctk1 胶囊不是档案；请用 key-unlock。

Portable Bridge (显式降级):
  export-portable 每次生成新的 32 字节 CSPRNG Bridge Key，以标准 WinZip AES-256 AE-2
  ZIP 写原文副本（所有普通文件加密，目录明文，文件名明文）。同目录/同 basename 的
  .ctkey 内放 A2-S opaque 封装的 CTK1（Bridge Key、导出 ID、逐项大小/SHA-256 清单）。
  文件名/结构对拿到 zip 的人可见；便携内容最后防线是口令+AES ZIP，不再是 A2-S。
  没有发送者认证；时间字段只是提示，不提供离线到期/撤销/一次性。
  key-unlock 默认只显示非机密摘要；只有显式 --reveal 才在 stdout 输出 64 位 hex key。
  --portable 存在时核对 CTK1 清单与 ZIP 成员（只读，不落盘）。

本地图形界面 (gui):
  ctzip gui 启动仅绑定回环地址的本地 Web 界面（随机端口，--listen 默认 127.0.0.1:0，
  拒绝非回环地址；--no-open 不打开系统浏览器；--lang zh|en 选择初始语言）。
  界面只提供 pack / extract / export-portable / key-unlock 的白名单操作，不执行 shell。
  API 需要启动时随机生成的 X-CTZIP-Token；令牌在终端打印的 URL #fragment 中，不写入日志。
  GUI 使用 Vault 时要求提供 Vault 口令文件，不会在终端提示口令。

退出码: 0 成功；2 用法；3 认证/口令；4 格式/不支持；5 I/O；6 策略/清单冲突；7 限额；8 内部。
选项可出现在位置参数前后；支持 --flag value、--flag=value、-o value、-i value。
本实现未经外部安全审计；不得声称 WinRAR 已实测或原生 .ctar 可由 WinRAR 解密。
`

var commandHelp = map[string]string{
	"pack": `用法: ctzip pack --to RECIPIENT [--to ...] -o OUT.ctar [--profile fast|balanced|max | --level 1..9] INPUT_DIR
共享 cantong pack 实现；只写 A2-S suite=4 opaque、CTP1 v1、codec=1。输出不覆盖。`,
	"unpack": `用法: ctzip unpack ARCHIVE.ctar -o NEWDIR --vault VAULT [--passphrase-file FILE] [--max-output SIZE]
共享 cantong unpack 实现；仅原生 A2-S/CTP1；失败清理 staging，不提交半成品。`,
	"extract": `用法: ctzip extract ARCHIVE -o NEWDIR [--vault VAULT --passphrase-file FILE] [--password-file FILE] [--max-output SIZE]
识别 ARGSEAL3/原生、tar、zip、7z、rar；后缀冲突拒绝；全部在私有 staging 完成，成功才提交。
原生 .ctar 必须提供 --vault；标准加密包用 --password-file。ZIP 支持普通与 WinZip AES，
不支持 ZipCrypto。7z/RAR 纯 Go 只读；不支持自动递归、SFX、分卷、链接/特殊文件。
tar 的限额是 tar 字节流；zip/7z/rar 的限额是实际写入内容总量。默认 8GiB。`,
	"lens": `用法: ctzip lens ARCHIVE --vault VAULT [--passphrase-file FILE] (--query TEXT [--queries-file FILE] | --queries-file FILE | --list | --show PATH) [OPTIONS]
只读原生 A2-S/CTP1 .ctar 的文本成员，全程在内存中解密、解 xz/tar 和扫描，不落盘、不调用外部工具。
  ARCHIVE                    位置参数或 -i ARCHIVE
  --vault VAULT              必填；--passphrase-file FILE 省略时使用终端交互口令
  --query TEXT               全文检索：默认大小写不敏感普通子串；同一行多次匹配只输出一次
  --queries-file FILE        多关键词检索：UTF-8/GB18030 文本，每行一个词（空行忽略，最多 256 词，文件 ≤1MiB）
                             可与 --query 合并（--query 在前）；重复词/空词/超限为用法错误。一次解密解压扫描全部词，
                             子串用 Aho–Corasick；--regex/--case-sensitive 同样适用（正则逐词匹配 Go RE2）
  --regex                    --query 按 Go RE2 解释；编译失败为用法错误
  --case-sensitive           区分大小写（普通子串与 --regex 均适用）
  --list                     列出文本普通文件：path<TAB>size（archive 顺序）
  --show PATH                只输出该文本成员解码后的 UTF-8 内容；路径按档案内路径规范化精确匹配
  --extensions / --ext       覆盖默认文本扩展名，逗号分隔（如 .txt,.md）；两者不可同用
  --all-text                 尝试所有普通文件（不看扩展名，仍按编码与控制字符判断文本/二进制）
  --encoding                 auto（默认，按行 UTF-8 无效则 GB18030）| utf-8 | gb18030
  --json                     只输出一个 JSON 对象（字段见 LENS.md）；错误信息在 stderr，截断由 JSON 字段表示
  --max-hits N               仅 query 模式（--query/--queries-file）；默认 1000，0=不限制，最大 1000000；
                             多词时为所有查询合计上限；达到后继续全档验证
  --max-line-bytes SIZE      默认 1MiB；超长行截断到限额后参与匹配，输出追加 " …[line truncated]"
  --max-show-bytes SIZE      仅 --show；默认 8MiB，限制所选文件原始/解码后 UTF-8 字节数
  --max-output SIZE          默认 8GiB；xz 解出的 tar 字节流总量（含头与填充）上限
默认文本扩展名: .txt .text .md .markdown .rst .adoc .org .tex .bib .ris .nbib .csv .tsv .json .jsonl
  .yaml .yml .xml .html .htm .log .ini .toml（大小写不敏感）。非候选或被判定为二进制的成员静默跳过。
query 每条命中一行 path:line: text（CR 去除；行号按 LF 计，支持 CRLF）。命中被 --max-hits 截断时
  stdout 保持纯命中行，stderr 提示截断；JSON 中 hits_truncated=true。未找到 --show 目标/目标非文本 exit 4。
--queries-file 模式（含与 --query 合并）人读输出为 query<TAB>path:line: text；JSON 用 queries 数组与
  hits[].query。模型见 cantong-cipher/LENS.md，实测见 LENS-SPEED.md。
仅在 tar 结束、xz SingleStream/CRC64、A2 逐记录标签、Footer/EOF 及所有限额全部验证成功后统一输出；
  任何错误（包括末尾 Footer 被篡改）stdout 必为空。详见 cantong-cipher/LENS.md。`,
	"export-portable": `用法: ctzip export-portable INPUT_DIR -o OUT.portable.zip --to RECIPIENT [...] [--max-output SIZE]
       ctzip export-portable -i IN.ctar -o OUT.portable.zip --to RECIPIENT [...] --vault VAULT [--passphrase-file FILE]
从经审计的目录遍历或完整认证的原生 .ctar 解包结果导出 WinZip AES-256 AE-2 ZIP（AE 版本 2、
所有普通文件加密、Deflate、目录明文）。另写同 basename 的 .ctkey：A2-S opaque + CTK1，内含全新 32B
Bridge Key 与逐项清单。输出不得已存在；两份文件全部成功才提交，否则回滚。
明文文件名/结构可见；无发送者认证；时间/到期仅提示。`,
	"key-unlock": `用法: ctzip key-unlock -i OUT.portable.ctkey --vault VAULT [--portable OUT.portable.zip] [--passphrase-file FILE] [--reveal | --verify-only]
用 Vault/A2-S 解开 CTK1；--portable 时按清单核对每个 ZIP 成员名称、类型、大小、SHA-256。
默认只输出非机密摘要；只有 --reveal 才输出 64 位小写 hex Bridge Key；--verify-only 仅验证。
错误 Vault/密码/哈希校验=3；格式/不支持=4；清单不符/重复/混合=6；限额=7。`,
	"gui": `用法: ctzip gui [--listen 127.0.0.1:0] [--no-open] [--lang zh|en]
启动仅绑定回环地址的本地 Web 图形界面（默认 127.0.0.1 随机端口）。
  --listen HOST:PORT   HOST 必须是回环 IP（127.0.0.0/8 或 ::1）或 localhost；其他地址退出码 2
  --no-open            不尝试打开系统浏览器（失败也只会提示手动打开，不影响服务）
  --lang zh|en         初始界面语言（默认 zh；用户可在界面切换，选择保存在 localStorage）
启动后向当前终端 stdout 打印含随机 #token 的完整访问地址；令牌只存在于内存与终端输出，
不写入日志；页面脚本读取后会用 history.replaceState 从地址栏移除 fragment。
界面只监听本机回环；所有 /api/* 需要 X-CTZIP-Token 请求头并核对本机 Host/Origin；
只允许本地内嵌静态资源（CSP 禁止内联脚本/样式与外部连接）。操作白名单：
pack、extract、export_portable、unlock；不存在任意 argv 或 shell 接口。同一时间只运行一个操作。
GUI 不会在终端提示口令：涉及 Vault 的操作必须填写 Vault 口令文件。关闭服务请在终端按 Ctrl+C。`,
}

// helpers shared by the ctzip command files.

func eprintClean(w io.Writer, format string, a ...interface{}) {
	fmt.Fprint(w, cantong.SanitizeMessage(fmt.Sprintf(format, a...)))
}

func wrappedFormat(format string, a ...interface{}) error {
	return fmt.Errorf("%w: %s", argoseal.ErrFormat, fmt.Sprintf(format, a...))
}

func wrappedUnsupported(format string, a ...interface{}) error {
	return fmt.Errorf("%w: %s", argoseal.ErrUnsupported, fmt.Sprintf(format, a...))
}

func wrappedResource(format string, a ...interface{}) error {
	return fmt.Errorf("%w: %s", argoseal.ErrResourceLimit, fmt.Sprintf(format, a...))
}

func wrappedPolicy(format string, a ...interface{}) error {
	return fmt.Errorf("%w: %s", argoseal.ErrUnsafeArchive, fmt.Sprintf(format, a...))
}
