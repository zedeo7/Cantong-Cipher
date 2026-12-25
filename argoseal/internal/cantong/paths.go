package cantong

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"argoseal"

	"golang.org/x/text/cases"
)

// checkRegularSource validates a CLI input file before credentials are read.
// It follows symlinks for explicitly named input files (same policy as the
// argoseal CLI); archive entries and pack source trees are never followed.
func checkRegularSource(path, what string) error {
	info, err := os.Stat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return ioErr("%s不存在", what)
		}
		return ioErr("无法访问%s", what)
	}
	if !info.Mode().IsRegular() {
		return usageErr("%s必须是普通文件", what)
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
		return "", fmt.Errorf("%w: 目标已存在，不会覆盖", argoseal.ErrDestinationExists)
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
// path and appends the remaining (not yet existing) components. This lets the
// output-outside-source-tree check see through symlinked parent paths.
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

// foldPath conservatively folds case on every platform, so an output path
// that aliases the source tree on a case-insensitive filesystem is rejected
// even when packing on a case-sensitive volume.
func foldPath(p string) string {
	return cases.Fold().String(filepath.Clean(p))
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

// precheckPackSource checks the source root without following it and returns
// the real (symlink-resolved) directory path plus its FileInfo identity.
func precheckPackSource(srcDir string) (string, os.FileInfo, error) {
	if srcDir == "" {
		return "", nil, usageErr("pack 源目录不能为空")
	}
	// Clean before Lstat so "link/", "link/." and similar POSIX spellings
	// cannot force the symlink itself to be resolved as a directory.
	srcDir = filepath.Clean(srcDir)
	info, err := os.Lstat(srcDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", nil, ioErr("源目录不存在")
		}
		return "", nil, ioErr("无法访问源目录")
	}
	if isLinkOrReparse(info) {
		return "", nil, policyErr("pack 源根不能是符号链接或重解析点")
	}
	if !info.IsDir() {
		return "", nil, usageErr("pack 源必须是目录")
	}
	abs, err := filepath.Abs(srcDir)
	if err != nil {
		return "", nil, ioErr("无法解析源目录路径")
	}
	real, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return "", nil, ioErr("无法解析源目录路径")
	}
	realInfo, err := os.Stat(real)
	if err != nil {
		return "", nil, ioErr("无法访问源目录")
	}
	if !realInfo.IsDir() {
		return "", nil, policyErr("pack 源根解析后不是目录")
	}
	return real, realInfo, nil
}

// checkPackOutputOutsideSource rejects an output (and therefore its staging
// file, created in the same parent directory) inside the source tree. It uses
// canonicalized paths so a symlinked/junctioned parent cannot hide the alias,
// and additionally compares inode/file identity of the output's existing
// ancestors with the source root to catch simple volume aliases.
func checkPackOutputOutsideSource(srcReal string, srcInfo os.FileInfo, absOut string) error {
	outReal, err := canonicalizeMaybeMissing(absOut)
	if err != nil {
		return ioErr("无法解析输出路径")
	}
	if pathWithin(srcReal, outReal) {
		return policyErr("pack 输出（包括 staging）不得位于源目录树内")
	}
	parentReal, err := canonicalizeMaybeMissing(filepath.Dir(absOut))
	if err != nil {
		return ioErr("无法解析输出父目录")
	}
	if pathWithin(srcReal, parentReal) {
		return policyErr("pack 输出（包括 staging）不得位于源目录树内")
	}
	ancestor := filepath.Dir(absOut)
	for {
		ai, statErr := os.Stat(ancestor)
		if statErr == nil {
			if os.SameFile(srcInfo, ai) {
				return policyErr("pack 输出（包括 staging）不得位于源目录树内")
			}
		} else if !errors.Is(statErr, os.ErrNotExist) {
			return ioErr("无法检查输出父目录身份")
		}
		next := filepath.Dir(ancestor)
		if next == ancestor {
			break
		}
		ancestor = next
	}
	return nil
}

const maxPassphraseFileRead = (1 << 20) + 2

// loadPassphraseFile reads at most 1 MiB + 2 bytes and removes exactly one
// trailing CRLF, LF or CR (same rules as the argoseal CLI).
func loadPassphraseFile(path string) ([]byte, error) {
	if path == "" {
		return nil, usageErr("--passphrase-file 需要非空路径")
	}
	if err := checkRegularSource(path, "口令文件"); err != nil {
		return nil, err
	}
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
		zeroBytes(data)
		return nil, usageErr("口令文件为空（去掉一个行结束符后没有内容）")
	}
	return data, nil
}

// obtainPassphrase uses --passphrase-file when supplied, otherwise reads one
// line from a real terminal without echo. Redirected stdin is never read as a
// passphrase.
func obtainPassphrase(file string, given bool, prompt string, stderr io.Writer) ([]byte, error) {
	if given {
		return loadPassphraseFile(file)
	}
	pass, err := readTerminalPassphrase(prompt, stderr)
	if err != nil {
		if errors.Is(err, errNoTerminal) {
			return nil, usageErr("没有可用终端且未提供 --passphrase-file")
		}
		return nil, ioErr("无法从终端读取口令")
	}
	if len(pass) == 0 {
		zeroBytes(pass)
		return nil, usageErr("口令不能为空")
	}
	return pass, nil
}

const maxVaultFileBytes = 1 << 20

// readVaultFile loads a Vault (regular file, at most 1 MiB) for ParseVault.
func readVaultFile(path string) ([]byte, error) {
	if err := checkRegularSource(path, "Vault"); err != nil {
		return nil, err
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, ioErr("无法打开 Vault")
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxVaultFileBytes+1))
	if err != nil {
		return nil, ioErr("无法读取 Vault")
	}
	if len(data) > maxVaultFileBytes {
		zeroBytes(data)
		return nil, fmt.Errorf("%w: Vault 超过 1 MiB 上限", argoseal.ErrResourceLimit)
	}
	return data, nil
}
