package main

import (
	"bufio"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"argoseal"
	"argoseal/internal/privatefs"

	"golang.org/x/text/cases"
)

var (
	sealFlags = flagSet{
		"profile": true, "keyfile": true, "passphrase-file": true, "output": true,
	}
	openFlags = flagSet{
		"keyfile": true, "passphrase-file": true, "output": true,
	}
	packFlags = flagSet{
		"profile": true, "keyfile": true, "passphrase-file": true, "output": true,
	}
	unpackFlags = flagSet{
		"keyfile": true, "passphrase-file": true, "output": true,
	}
	inspectFlags = flagSet{
		"json": true,
	}
	selftestFlags = flagSet{}
)

const (
	maxPassphraseFileRead = (1 << 20) + 2
	maxKeyfileRead        = 16 << 20
)

func zeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

const sealHelpText = `用法: argoseal seal [--profile fast|balanced|paranoid] [--keyfile FILE] [--passphrase-file FILE] INPUT -o OUTPUT

把任意文件加密为 payload_kind=1 的 .aseal 归档。默认 profile 为 balanced。
-o 目标已存在时拒绝覆盖；输出经同父目录私有 staging 文件完整写入、同步后提交。
`
const openHelpText = `用法: argoseal open [--keyfile FILE] [--passphrase-file FILE] INPUT -o OUTPUT

解密并认证 .aseal 归档（payload_kind 1 或 2）。明文先写同父目录私有 staging 文件，
只有完整认证（含 Footer 与无尾随字节）成功后才提交，失败时不会留下最终明文文件。
`
const packHelpText = `用法: argoseal pack [--profile fast|balanced|paranoid] [--keyfile FILE] [--passphrase-file FILE] DIR -o OUTPUT

把普通文件和目录打包成不压缩的规范 tar，再加密为 payload_kind=2 归档。
源中的符号链接、junction、FIFO、socket、设备等会导致失败。输出不得位于源目录树内。
`
const unpackHelpText = `用法: argoseal unpack [--keyfile FILE] [--passphrase-file FILE] INPUT -o NEWDIR

认证并安全解开 payload_kind=2 归档到尚不存在的 NEWDIR。明文只写入同父目录的私有
staging 目录；tar 安全校验与外部 Footer 全部通过后才会不替换地重命名提交。
`
const inspectHelpText = `用法: argoseal inspect [--json] INPUT

只读取并严格解析 134 字节 Header；不读口令、不解密、不认证任何标签。
inspect 成功只表示结构可解析，所有输出字段都是未认证声明。
`
const selftestHelpText = `用法: argoseal selftest

不访问用户文件或网络；在内存中校验冻结的 KDF KAT、空/短/跨块往返、Header/数据/Footer
篡改与错误口令。成功打印简短摘要并返回 0，失败返回 8。
`

func profileFrom(o options) (argoseal.Params, error) {
	name := "balanced"
	if o.profileGiven {
		name = o.profile
	}
	p, err := argoseal.ProfileParams(name)
	if err != nil {
		return argoseal.Params{}, usageErr("无效 profile %q（可选 fast、balanced、paranoid）", name)
	}
	return p, nil
}

// checkRegularSource validates a CLI input file before credentials are read.
func checkRegularSource(path string) error {
	info, err := os.Stat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return ioErr("输入文件不存在")
		}
		return ioErr("无法访问输入文件")
	}
	if !info.Mode().IsRegular() {
		return usageErr("输入必须是普通文件")
	}
	return nil
}

// destinationAbsent returns the absolute clean destination and rejects any
// existing object, including directories and symlinks, without following it.
func destinationAbsent(path string) (string, error) {
	if path == "" {
		return "", usageErr("输出路径不能为空")
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", ioErr("无法解析输出路径")
	}
	if _, statErr := os.Lstat(abs); statErr == nil {
		return "", policyErr("目标已存在，不会覆盖")
	} else if !errors.Is(statErr, os.ErrNotExist) {
		return "", ioErr("无法检查目标路径")
	}
	return abs, nil
}

func checkOutputParent(absOut string) error {
	parent := filepath.Dir(absOut)
	info, err := os.Stat(parent)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return ioErr("输出父目录不存在")
		}
		return ioErr("无法访问输出父目录")
	}
	if !info.IsDir() {
		return usageErr("输出父路径不是目录")
	}
	return nil
}

// canonicalizeMaybeMissing resolves symlinks in the longest existing prefix of
// path and appends the remaining (not yet existing) components. This lets
// overlap and inside-source-tree checks see through symlinked parent paths.
func canonicalizeMaybeMissing(path string) (string, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	abs = filepath.Clean(abs)
	cur := abs
	var suffix []string
	for {
		real, evalErr := filepath.EvalSymlinks(cur)
		if evalErr == nil {
			for i := len(suffix) - 1; i >= 0; i-- {
				real = filepath.Join(real, suffix[i])
			}
			return filepath.Clean(real), nil
		}
		if !errors.Is(evalErr, os.ErrNotExist) {
			return "", evalErr
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return abs, nil
		}
		suffix = append(suffix, filepath.Base(cur))
		cur = parent
	}
}

// foldPath conservatively folds case on every platform, not only Windows.
// Case-insensitive filesystems (including macOS defaults) can alias paths
// whose byte spelling differs; over-rejecting on case-sensitive volumes is
// preferable to allowing pack's output into the source tree.
func foldPath(p string) string {
	return cases.Fold().String(filepath.Clean(p))
}

func samePath(a, b string) bool {
	return foldPath(a) == foldPath(b)
}

func pathWithin(root, child string) bool {
	root, child = foldPath(root), foldPath(child)
	rel, err := filepath.Rel(root, child)
	if err != nil {
		return false
	}
	if rel == "." {
		return true
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

// checkSealOutputNotInput rejects an output that would alias the input file.
func checkSealOutputNotInput(input, absOut string) error {
	inAbs, err := filepath.Abs(input)
	if err != nil {
		return ioErr("无法解析输入路径")
	}
	inReal, err := filepath.EvalSymlinks(inAbs)
	if err != nil {
		return ioErr("无法解析输入路径")
	}
	outReal, err := canonicalizeMaybeMissing(absOut)
	if err != nil {
		outReal = filepath.Clean(absOut)
	}
	if samePath(inReal, outReal) {
		return policyErr("输出不能与输入是同一文件")
	}
	return nil
}

// precheckPackSource checks the source root without following it.
func precheckPackSource(srcDir string) (string, error) {
	if srcDir == "" {
		return "", usageErr("pack 源目录不能为空")
	}
	// Clean before Lstat so "link/", "link/." and similar POSIX spellings
	// cannot force the symlink itself to be resolved as a directory.
	srcDir = filepath.Clean(srcDir)
	info, err := os.Lstat(srcDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", ioErr("源目录不存在")
		}
		return "", ioErr("无法访问源目录")
	}
	if isLinkOrReparseCLI(info) {
		return "", policyErr("pack 源根不能是符号链接或重解析点")
	}
	if !info.IsDir() {
		return "", usageErr("pack 源必须是目录")
	}
	abs, err := filepath.Abs(srcDir)
	if err != nil {
		return "", ioErr("无法解析源目录路径")
	}
	real, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return "", ioErr("无法解析源目录路径")
	}
	return real, nil
}

func checkPackOutputOutsideSource(srcReal, absOut string) error {
	outReal, err := canonicalizeMaybeMissing(absOut)
	if err != nil {
		outReal = filepath.Clean(absOut)
	}
	if pathWithin(srcReal, outReal) {
		return policyErr("pack 输出（包括 staging）不得位于源目录树内")
	}
	parentReal, err := canonicalizeMaybeMissing(filepath.Dir(absOut))
	if err == nil && pathWithin(srcReal, parentReal) {
		return policyErr("pack 输出（包括 staging）不得位于源目录树内")
	}
	// Case-folded lexical checks can still be fooled by an inode alias (a
	// junction, 8.3 short name, bind mount, or a case-insensitive alias on a
	// volume with unusual rules). Verify the real object identity too: collect
	// the existing ancestors of the output parent and compare them against the
	// source root AND every directory in the source tree. The latter closes the
	// gap where a volume/mount alias (subst, bind mount) points at a non-root
	// *subdirectory* of the source rather than the source root itself.
	srcInfo, err := os.Stat(srcReal)
	if err != nil {
		return ioErr("无法检查源目录身份")
	}
	var outAncestors []os.FileInfo
	ancestor := filepath.Dir(absOut)
	for {
		ancestorInfo, statErr := os.Stat(ancestor)
		if statErr == nil {
			if os.SameFile(srcInfo, ancestorInfo) {
				return policyErr("pack 输出（包括 staging）不得位于源目录树内")
			}
			outAncestors = append(outAncestors, ancestorInfo)
		} else if !errors.Is(statErr, os.ErrNotExist) {
			// Fail closed: an ancestor whose identity cannot be determined
			// must not silently pass the policy check.
			return ioErr("无法检查输出父目录身份")
		}
		next := filepath.Dir(ancestor)
		if next == ancestor {
			break
		}
		ancestor = next
	}
	// A single read-only walk over the source tree is enough: every existing
	// output ancestor is compared with each source directory by file identity.
	// With no mount/volume alias this is redundant with the lexical checks, but
	// it is the only way to notice that an apparently-outside output path is
	// actually an alias of src/subdir on platforms that permit such aliases.
	if len(outAncestors) > 0 {
		walkErr := filepath.Walk(srcReal, func(path string, info os.FileInfo, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if !info.IsDir() {
				return nil
			}
			for _, outAncestor := range outAncestors {
				if os.SameFile(info, outAncestor) {
					return policyErr("pack 输出（包括 staging）不得位于源目录树内")
				}
			}
			return nil
		})
		if walkErr != nil {
			var ce *cliError
			if errors.As(walkErr, &ce) {
				return walkErr
			}
			// Fail closed if the tree cannot be enumerated for the identity
			// check; Pack would fail on such a tree anyway.
			return ioErr("无法检查源目录树与输出路径的身份")
		}
	}
	return nil
}

// loadPassphraseFile reads at most 1 MiB + 2 bytes and removes exactly one line
// ending: CRLF, LF, or CR. No other whitespace is trimmed.
func loadPassphraseFile(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, ioErr("无法打开口令文件")
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxPassphraseFileRead+1))
	if err != nil {
		return nil, ioErr("无法读取口令文件")
	}
	if len(data) > maxPassphraseFileRead {
		zeroBytes(data)
		return nil, usageErr("口令文件过大（最多读取 1 MiB + 2 字节）")
	}
	switch {
	case len(data) >= 2 && data[len(data)-2] == '\r' && data[len(data)-1] == '\n':
		data = data[:len(data)-2]
	case len(data) >= 1 && data[len(data)-1] == '\n':
		data = data[:len(data)-1]
	case len(data) >= 1 && data[len(data)-1] == '\r':
		data = data[:len(data)-1]
	}
	if len(data) == 0 {
		return nil, usageErr("口令文件为空（去掉一个行结束符后没有内容）")
	}
	return data, nil
}

// loadKeyfile reads the optional raw secret. An empty path means absent. It
// never includes the path or contents in an error.
func loadKeyfile(path string, given bool) ([]byte, error) {
	if !given {
		return nil, nil
	}
	if path == "" {
		return nil, usageErr("--keyfile 需要非空路径")
	}
	info, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, ioErr("keyfile 不存在")
		}
		return nil, ioErr("无法访问 keyfile")
	}
	if !info.Mode().IsRegular() {
		return nil, usageErr("keyfile 必须是普通文件（不接受符号链接、目录或特殊文件）")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, ioErr("无法打开 keyfile")
	}
	defer f.Close()
	openedInfo, err := f.Stat()
	if err != nil {
		return nil, ioErr("无法检查 keyfile")
	}
	if !openedInfo.Mode().IsRegular() || !os.SameFile(info, openedInfo) {
		return nil, usageErr("keyfile 在读取前发生了变化或不是普通文件")
	}
	data, err := io.ReadAll(io.LimitReader(f, maxKeyfileRead+1))
	if err != nil {
		zeroBytes(data)
		return nil, ioErr("无法读取 keyfile")
	}
	if len(data) == 0 {
		return nil, usageErr("keyfile 为空")
	}
	if len(data) > maxKeyfileRead {
		zeroBytes(data)
		return nil, usageErr("keyfile 超过 16 MiB 上限")
	}
	return data, nil
}

// obtainPassphrase uses --passphrase-file when supplied, otherwise a no-echo
// terminal prompt. It never reads passphrase data from stdin when stdin is not
// a terminal and --passphrase-file is absent.
func obtainPassphrase(o options, confirm bool, prompt string, stderr io.Writer) ([]byte, error) {
	if o.passphraseFileGiven {
		if o.passphraseFile == "" {
			return nil, usageErr("--passphrase-file 需要非空路径")
		}
		return loadPassphraseFile(o.passphraseFile)
	}
	first, err := readTerminalPassphrase(prompt, stderr)
	if err != nil {
		if errors.Is(err, errNoTerminal) {
			return nil, usageErr("没有可用终端且未提供 --passphrase-file")
		}
		return nil, ioErr("无法从终端读取口令")
	}
	if !confirm {
		if len(first) == 0 {
			zeroBytes(first)
			return nil, usageErr("口令不能为空")
		}
		return first, nil
	}
	second, err := readTerminalPassphrase("请再次输入口令: ", stderr)
	if err != nil {
		zeroBytes(first)
		if errors.Is(err, errNoTerminal) {
			return nil, usageErr("没有可用终端且未提供 --passphrase-file")
		}
		return nil, ioErr("无法从终端读取口令")
	}
	if len(first) != len(second) || subtle.ConstantTimeCompare(first, second) != 1 {
		zeroBytes(first)
		zeroBytes(second)
		return nil, usageErr("两次输入的口令不一致")
	}
	zeroBytes(second)
	if len(first) == 0 {
		return nil, usageErr("口令不能为空")
	}
	return first, nil
}

func createStagingFile(absOut string) (*os.File, string, error) {
	parent := filepath.Dir(absOut)
	base := filepath.Base(absOut)
	// privatefs applies the restrictive Windows DACL at creation time; on
	// other systems it creates the file with mode 0600. An ACL/permission
	// failure is fatal and is never replaced by a less-private fallback.
	f, name, err := privatefs.CreateTempFile(parent, base+".argoseal-partial-")
	if err != nil {
		return nil, "", ioErr("无法在输出目录创建私有 staging 文件")
	}
	return f, name, nil
}

// addCleanupFailure annotates a primary error when best-effort staging cleanup
// also failed. It keeps the primary exit code and errors.Is chain intact.
func addCleanupFailure(primary error) error {
	if primary == nil {
		return ioErr("清理 staging 文件失败")
	}
	var ce *cliError
	if errors.As(primary, &ce) {
		ce.msg += "；另外，清理 staging 文件失败"
		return primary
	}
	return fmt.Errorf("%w；另外，清理 staging 文件失败", primary)
}

func cmdSeal(args []string, stdout, stderr io.Writer) (err error) {
	o, err := parseArgs(args, sealFlags)
	if err != nil {
		return err
	}
	if o.help {
		fmt.Fprint(stdout, sealHelpText)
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

	if _, err := argoseal.Seal(f, src, pass, key, &argoseal.SealOptions{Params: params}); err != nil {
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

func cmdOpen(args []string, stdout, stderr io.Writer) (err error) {
	o, err := parseArgs(args, openFlags)
	if err != nil {
		return err
	}
	if o.help {
		fmt.Fprint(stdout, openHelpText)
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

	if _, err := argoseal.Open(f, src, pass, key, nil); err != nil {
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

func cmdPack(args []string, stdout, stderr io.Writer) (err error) {
	o, err := parseArgs(args, packFlags)
	if err != nil {
		return err
	}
	if o.help {
		fmt.Fprint(stdout, packHelpText)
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

	// srcReal is the cleaned, EvalSymlinks-resolved source verified above; the
	// original spelling (which may carry a trailing slash/dot) is never passed
	// to Pack again.
	if _, err := argoseal.Pack(f, srcReal, pass, key, &argoseal.SealOptions{Params: params}); err != nil {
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

func cmdUnpack(args []string, stdout, stderr io.Writer) error {
	o, err := parseArgs(args, unpackFlags)
	if err != nil {
		return err
	}
	if o.help {
		fmt.Fprint(stdout, unpackHelpText)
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
	_, err = argoseal.Unpack(absOut, src, pass, key, nil)
	return err
}

type inspectJSONParams struct {
	MemoryKiB uint32 `json:"memory_kib"`
	Time      uint32 `json:"time"`
	Threads   uint8  `json:"threads"`
	ROMRounds uint16 `json:"rom_rounds"`
}

type inspectJSONDoc struct {
	Authenticated   bool              `json:"authenticated"`
	Warning         string            `json:"warning"`
	Format          string            `json:"format"`
	Version         uint16            `json:"version"`
	SuiteID         uint16            `json:"suite_id"`
	KDFID           uint16            `json:"kdf_id"`
	Flags           uint16            `json:"flags"`
	PayloadKind     uint8             `json:"payload_kind"`
	PayloadKindName string            `json:"payload_kind_name"`
	HeaderLen       uint32            `json:"header_len"`
	ChunkSize       uint32            `json:"chunk_size"`
	Params          inspectJSONParams `json:"params"`
	SaltHex         string            `json:"salt_hex"`
	NoncePrefixHex  string            `json:"nonce_prefix_hex"`
	WrappedDEKHex   string            `json:"wrapped_dek_hex"`
	HeaderTagHex    string            `json:"header_tag_hex"`
}

const inspectWarning = "未认证声明：inspect 只解析 Header，不解密、不验证口令、keyfile 或任何认证标签；这些字段可能被篡改。"

func payloadKindName(k uint8) string {
	switch k {
	case argoseal.KindOpaque:
		return "opaque"
	case argoseal.KindTar:
		return "tar"
	default:
		return "unknown"
	}
}

func cmdInspect(args []string, stdout, stderr io.Writer) error {
	o, err := parseArgs(args, inspectFlags)
	if err != nil {
		return err
	}
	if o.help {
		fmt.Fprint(stdout, inspectHelpText)
		return nil
	}
	input, err := requireOnePositional(o, "输入文件")
	if err != nil {
		return err
	}
	if err := checkRegularSource(input); err != nil {
		return err
	}
	f, err := os.Open(input)
	if err != nil {
		return ioErr("无法打开输入文件")
	}
	defer f.Close()
	br := bufio.NewReader(f)
	if isA2Magic(br) {
		return writeA2Inspect(br, o.json, stdout)
	}
	if isT1Magic(br) {
		return writeT1Inspect(br, o.json, stdout)
	}
	h, err := argoseal.Inspect(br, nil)
	if err != nil {
		return err
	}
	if o.json {
		doc := inspectJSONDoc{
			Authenticated:   false,
			Warning:         inspectWarning,
			Format:          "ArgoSeal-A1",
			Version:         h.Version,
			SuiteID:         h.Suite,
			KDFID:           h.KDF,
			Flags:           h.Flags,
			PayloadKind:     h.PayloadKind,
			PayloadKindName: payloadKindName(h.PayloadKind),
			HeaderLen:       argoseal.HeaderSize,
			ChunkSize:       h.ChunkSize,
			Params: inspectJSONParams{
				MemoryKiB: h.Params.MemoryKiB,
				Time:      h.Params.Time,
				Threads:   h.Params.Threads,
				ROMRounds: h.Params.ROMRounds,
			},
			SaltHex:        hex.EncodeToString(h.Salt[:]),
			NoncePrefixHex: hex.EncodeToString(h.NoncePrefix[:]),
			WrappedDEKHex:  hex.EncodeToString(h.WrappedDEK[:]),
			HeaderTagHex:   hex.EncodeToString(h.HeaderTag[:]),
		}
		out, mErr := json.MarshalIndent(doc, "", "  ")
		if mErr != nil {
			return internalErr("无法编码 inspect JSON")
		}
		out = append(out, '\n')
		if _, wErr := stdout.Write(out); wErr != nil {
			return ioErr("写标准输出失败")
		}
		return nil
	}
	var b strings.Builder
	fmt.Fprintf(&b, "警告: %s\n", inspectWarning)
	fmt.Fprintf(&b, "authenticated: false\n")
	fmt.Fprintf(&b, "format: ArgoSeal-A1 (version=%d, suite_id=%d, kdf_id=%d, flags=%d)\n", h.Version, h.Suite, h.KDF, h.Flags)
	fmt.Fprintf(&b, "header_len: %d\n", argoseal.HeaderSize)
	fmt.Fprintf(&b, "payload_kind: %d (%s)\n", h.PayloadKind, payloadKindName(h.PayloadKind))
	fmt.Fprintf(&b, "chunk_size: %d\n", h.ChunkSize)
	fmt.Fprintf(&b, "params: memory_kib=%d time=%d threads=%d rom_rounds=%d\n", h.Params.MemoryKiB, h.Params.Time, h.Params.Threads, h.Params.ROMRounds)
	fmt.Fprintf(&b, "salt_hex: %s\n", hex.EncodeToString(h.Salt[:]))
	fmt.Fprintf(&b, "nonce_prefix_hex: %s\n", hex.EncodeToString(h.NoncePrefix[:]))
	fmt.Fprintf(&b, "wrapped_dek_hex: %s\n", hex.EncodeToString(h.WrappedDEK[:]))
	fmt.Fprintf(&b, "header_tag_hex: %s\n", hex.EncodeToString(h.HeaderTag[:]))
	if _, wErr := io.WriteString(stdout, b.String()); wErr != nil {
		return ioErr("写标准输出失败")
	}
	return nil
}

func cmdSelftest(args []string, stdout, stderr io.Writer) error {
	o, err := parseArgs(args, selftestFlags)
	if err != nil {
		return err
	}
	if o.help {
		fmt.Fprint(stdout, selftestHelpText)
		return nil
	}
	if len(o.positionals) != 0 {
		return usageErr("selftest 不接受位置参数")
	}
	if err := argoseal.SelfTest(); err != nil {
		return internalErr("selftest 失败: %v", err)
	}
	if err := argoseal.T1SelfTest(); err != nil {
		return internalErr("selftest 失败: %v", err)
	}
	if err := argoseal.A2SelfTest(); err != nil {
		return internalErr("selftest 失败: %v", err)
	}
	fmt.Fprintln(stdout, "argoseal selftest: 通过（A1；T1/T1X；A2 Vault/KEM 槽、A2-S/A2-X 往返与篡改）")
	return nil
}
