package cantong

import (
	"archive/tar"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"argoseal"
)

// The exported wrappers in this file are the deliberately small surface that
// ctzip uses. Native decode always goes through UnpackFile; none of these APIs
// reinterpret A2 bytes or bypass the name tracker/staging rules.

// ParseByteSize is the prototype's binary-suffix byte-size parser.
func ParseByteSize(s string) (uint64, error) { return parseByteSize(s) }

// SanitizeMessage turns a diagnostic into one bounded terminal-safe line.
func SanitizeMessage(s string) string { return sanitizeMessage(s) }

// RunPackCLI runs the unchanged cantong pack argument handler and returns its
// error for the caller to classify.
func RunPackCLI(args []string, stdout, stderr io.Writer) error {
	return cmdPack(args, stdout, stderr)
}

// RunUnpackCLI runs the unchanged cantong unpack argument handler.
func RunUnpackCLI(args []string, stdout, stderr io.Writer) error {
	return cmdUnpack(args, stdout, stderr)
}

// CheckRegularSource, DestinationAbsent, CheckOutputParent,
// PrecheckPackSource and CheckPackOutputOutsideSource expose the filesystem
// preflight rules shared with pack/unpack.
func CheckRegularSource(path, what string) error { return checkRegularSource(path, what) }

func DestinationAbsent(path string) (string, error) { return destinationAbsent(path) }

func CheckOutputParent(absOut string) error { return checkOutputParent(absOut) }

func PrecheckPackSource(srcDir string) (string, os.FileInfo, error) {
	return precheckPackSource(srcDir)
}

func CheckPackOutputOutsideSource(srcReal string, srcInfo os.FileInfo, absOut string) error {
	return checkPackOutputOutsideSource(srcReal, srcInfo, absOut)
}

// ValidateEntryName applies the prototype tar path rules (NFC, portable
// forbidden characters, no traversal, segment/length limits).
func ValidateEntryName(raw string, isDir bool) (string, error) {
	return validateArchiveName(raw, isDir)
}

// WriteTar emits the same deterministic, validated tar stream used by native
// pack. ctzip uses it to turn a trusted source tree into portable ZIP members.
func WriteTar(w io.Writer, srcDir string) error {
	tw := tar.NewWriter(w)
	if err := writeTarStream(tw, srcDir); err != nil {
		return err
	}
	return tw.Close()
}

// ExtractTarStream applies the full prototype tar extraction policy to an
// already decoded raw tar stream and private staging directory.
func ExtractTarStream(r io.Reader, staging string, maxOutput uint64) error {
	return extractTarStream(r, staging, maxOutput)
}

// ExtractTarStreamGeneric is for standalone tar files, not for authenticated
// CTP1 payloads. It shares every name/type/staging/limit rule with the native
// extractor, but tolerates only all-zero tar padding after the end marker.
func ExtractTarStreamGeneric(r io.Reader, staging string, maxOutput uint64) error {
	return extractTarStreamMode(r, staging, maxOutput, true)
}

// LoadPassphraseFile reads a password file with the prototype's size and
// trailing-newline rules. Callers must zero the returned bytes after use.
func LoadPassphraseFile(path string) ([]byte, error) {
	return loadPassphraseFile(path)
}

// OpenVaultFile unlocks and parses a Vault using the same regular-file,
// passphrase-file and no-echo-terminal rules as native pack/unpack.
func OpenVaultFile(vaultPath, passFile string, passGiven bool, stderr io.Writer) (*argoseal.Vault, error) {
	vaultBytes, err := readVaultFile(vaultPath)
	if err != nil {
		return nil, err
	}
	pass, err := obtainPassphrase(passFile, passGiven, "请输入 Vault 口令: ", stderr)
	if err != nil {
		zeroBytes(vaultBytes)
		return nil, err
	}
	defer zeroBytes(pass)
	vault, err := argoseal.ParseVault(vaultBytes, pass, nil)
	zeroBytes(vaultBytes)
	if err != nil {
		return nil, err
	}
	return vault, nil
}

// Extractor is the format-independent safe write side used by ctzip for
// tar/zip/7z/rar. It owns all path/type/collision/limit policy; format readers
// only supply entries and bytes. All writes happen in a private staging tree.
type Extractor struct {
	staging      string
	tracker      *nameTracker
	exactDirs    map[string]string // collision key -> exact canonical directory spelling
	explicitDirs map[string]bool   // collision key -> directory was explicitly listed
	entries      uint64
	used         uint64
	maxOutput    uint64
}

// NewExtractor creates a zero-state extraction session. maxOutput bounds the
// total number of regular-file content bytes written by AddFile (inclusive).
func NewExtractor(staging string, maxOutput uint64) *Extractor {
	return &Extractor{
		staging:      staging,
		tracker:      newNameTracker(),
		exactDirs:    make(map[string]string),
		explicitDirs: make(map[string]bool),
		maxOutput:    maxOutput,
	}
}

func (e *Extractor) rememberParents(name string) {
	parts := strings.Split(name, "/")
	prefix := ""
	for i := 0; i < len(parts)-1; i++ {
		if i == 0 {
			prefix = parts[i]
		} else {
			prefix += "/" + parts[i]
		}
		e.exactDirs[collisionKey(prefix)] = prefix
	}
}

func (e *Extractor) begin(raw string, isDir bool) (string, error) {
	e.entries++
	if e.entries > maxTarEntries {
		return "", fmt.Errorf("%w: 条目数超过上限 %d", argoseal.ErrResourceLimit, maxTarEntries)
	}
	var name string
	var err error
	if isDir {
		name, err = e.tracker.add(raw, true)
	} else {
		name, err = e.tracker.add(raw, false)
	}
	if err != nil {
		return "", err
	}
	dstPath := filepath.Join(e.staging, filepath.FromSlash(name))
	if !pathWithin(e.staging, dstPath) || foldPath(dstPath) == foldPath(e.staging) {
		return "", fmt.Errorf("%w: 条目 %s 解析后不在 staging 目录内", argoseal.ErrUnsafeArchive, quoteName(name))
	}
	return name, nil
}

// AddDir validates and creates one archive directory (no permissions from the
// archive are restored).
func (e *Extractor) AddDir(raw string) error {
	name, err := validateArchiveName(raw, true)
	if err != nil {
		return err
	}
	key := collisionKey(name)
	if existing, ok := e.tracker.entries[key]; ok {
		if existing == entryDir && e.exactDirs[key] == name && !e.explicitDirs[key] {
			// A directory record may follow a file that implicitly created that
			// exact directory. External RAR/7z writers commonly place explicit
			// directory records after their files. It is accepted once; a second
			// explicit directory, a case-fold alias, or a file/dir conflict fails.
			e.entries++
			if e.entries > maxTarEntries {
				return fmt.Errorf("%w: 条目数超过上限 %d", argoseal.ErrResourceLimit, maxTarEntries)
			}
			e.explicitDirs[key] = true
			return nil
		}
		return fmt.Errorf("%w: entry %s collides with an earlier entry or implicit directory", argoseal.ErrArchiveCollision, quoteName(name))
	}
	name, err = e.begin(raw, true)
	if err != nil {
		return err
	}
	e.exactDirs[collisionKey(name)] = name
	e.explicitDirs[collisionKey(name)] = true
	e.rememberParents(name)
	dstPath := filepath.Join(e.staging, filepath.FromSlash(name))
	if err := os.MkdirAll(dstPath, 0700); err != nil {
		return ioErr("创建解包目录失败: %v", err)
	}
	return nil
}

// AddFile validates one regular file and streams it to staging. declared < 0
// means the format did not reveal a size (RAR's UnKnownSize); otherwise the
// actual byte count must match it exactly. The total actual content count is
// enforced independently of declared metadata. Read errors are returned for
// the format adapter to classify; write/staging failures carry exit code 5.
func (e *Extractor) AddFile(raw string, declared int64, r io.Reader) error {
	if declared < -1 {
		return fmt.Errorf("%w: 条目 %s 的声明大小为负数", argoseal.ErrFormat, quoteName(raw))
	}
	name, err := e.begin(raw, false)
	if err != nil {
		return err
	}
	e.rememberParents(name)
	if declared >= 0 {
		if e.used > e.maxOutput || uint64(declared) > e.maxOutput-e.used {
			return fmt.Errorf("%w: 解压内容总量超过 --max-output %d 字节", argoseal.ErrResourceLimit, e.maxOutput)
		}
	}
	dstPath := filepath.Join(e.staging, filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(dstPath), 0700); err != nil {
		return ioErr("创建解包父目录失败: %v", err)
	}
	f, err := os.OpenFile(dstPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		if os.IsExist(err) {
			return fmt.Errorf("%w: 条目 %s 已存在", argoseal.ErrArchiveCollision, quoteName(name))
		}
		return ioErr("创建解包文件失败: %v", err)
	}
	var actual uint64
	buf := make([]byte, 32*1024)
	noProgress := 0
	for {
		want := len(buf)
		if declared >= 0 {
			if actual == uint64(declared) {
				var extra [1]byte
				n, rerr := r.Read(extra[:])
				if n > 0 {
					_ = f.Close()
					return fmt.Errorf("%w: 条目 %s 长于其声明大小", argoseal.ErrFormat, quoteName(name))
				}
				if rerr == io.EOF {
					break
				}
				if rerr != nil {
					_ = f.Close()
					return rerr
				}
				noProgress++
				if noProgress > 100 {
					_ = f.Close()
					return io.ErrNoProgress
				}
				continue
			}
			if rem := uint64(declared) - actual; rem < uint64(want) {
				want = int(rem)
			}
		}
		n, rerr := r.Read(buf[:want])
		if n > 0 {
			noProgress = 0
			if e.used > e.maxOutput || actual > e.maxOutput-e.used || uint64(n) > e.maxOutput-e.used-actual {
				_ = f.Close()
				return fmt.Errorf("%w: 解压内容总量超过 --max-output %d 字节", argoseal.ErrResourceLimit, e.maxOutput)
			}
			wn, werr := f.Write(buf[:n])
			actual += uint64(wn)
			if werr != nil || wn != n {
				_ = f.Close()
				if werr == nil {
					werr = io.ErrShortWrite
				}
				return ioErr("写入解包文件 %s 失败: %v", quoteName(name), werr)
			}
		} else {
			noProgress++
			if noProgress > 100 {
				_ = f.Close()
				return io.ErrNoProgress
			}
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			_ = f.Close()
			return rerr
		}
	}
	if declared >= 0 && actual != uint64(declared) {
		_ = f.Close()
		return fmt.Errorf("%w: 条目 %s 短于其声明大小", argoseal.ErrFormat, quoteName(name))
	}
	if e.used+actual > e.maxOutput {
		_ = f.Close()
		return fmt.Errorf("%w: 解压内容总量超过 --max-output %d 字节", argoseal.ErrResourceLimit, e.maxOutput)
	}
	if err := f.Close(); err != nil {
		return ioErr("关闭解包文件失败: %v", err)
	}
	e.used += actual
	return nil
}
