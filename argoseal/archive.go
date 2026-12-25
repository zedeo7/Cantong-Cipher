package argoseal

import (
	"archive/tar"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"argoseal/internal/privatefs"

	"golang.org/x/text/cases"
	"golang.org/x/text/unicode/norm"
)

type entryKind uint8

const (
	entryFile entryKind = iota + 1
	entryDir
)

// quoteName renders an untrusted archive name for an error message. It is
// always quoted (so control characters are escaped) and bounded in length.
func quoteName(name string) string {
	const maxBytes = 96
	if len(name) <= maxBytes {
		return strconv.Quote(name)
	}
	s := name[:maxBytes]
	for len(s) > 0 && !utf8.ValidString(s) {
		s = s[:len(s)-1]
	}
	return strconv.Quote(s + "…")
}

func collisionKey(name string) string {
	return norm.NFC.String(cases.Fold().String(norm.NFC.String(name)))
}

var windowsReserved = map[string]struct{}{
	"CON": {}, "PRN": {}, "AUX": {}, "NUL": {},
	"COM1": {}, "COM2": {}, "COM3": {}, "COM4": {}, "COM5": {}, "COM6": {}, "COM7": {}, "COM8": {}, "COM9": {},
	"LPT1": {}, "LPT2": {}, "LPT3": {}, "LPT4": {}, "LPT5": {}, "LPT6": {}, "LPT7": {}, "LPT8": {}, "LPT9": {},
	"CONIN$": {}, "CONOUT$": {}, "CLOCK$": {},
	"COM¹": {}, "COM²": {}, "COM³": {},
	"LPT¹": {}, "LPT²": {}, "LPT³": {},
}

func isWindowsReservedSegment(seg string) bool {
	base := seg
	if i := strings.IndexByte(base, '.'); i >= 0 {
		base = base[:i]
	}
	base = strings.TrimRight(base, " ")
	_, ok := windowsReserved[strings.ToUpper(base)]
	return ok
}

// validateArchiveName applies SPEC 6.2 and returns the name without the one
// trailing slash permitted for directory entries. It never repairs a name.
func validateArchiveName(raw string, isDir bool) (string, error) {
	name := raw
	if isDir {
		name = strings.TrimSuffix(name, "/")
	} else if strings.HasSuffix(name, "/") {
		return "", fmt.Errorf("%w: non-directory entry %s has a trailing slash", ErrUnsafeArchive, quoteName(raw))
	}
	if name == "" {
		return "", fmt.Errorf("%w: empty archive entry name", ErrUnsafeArchive)
	}
	if !utf8.ValidString(name) {
		return "", fmt.Errorf("%w: entry name %s is not valid UTF-8", ErrUnsafeArchive, quoteName(name))
	}
	if len(name) > 1024 {
		return "", fmt.Errorf("%w: entry name is longer than 1024 bytes (%s...)", ErrResourceLimit, quoteName(name))
	}
	if !norm.NFC.IsNormalString(name) {
		return "", fmt.Errorf("%w: entry name %s is not NFC", ErrUnsafeArchive, quoteName(name))
	}
	for _, r := range name {
		switch {
		case r == '\\' || r == ':' || r == 0:
			return "", fmt.Errorf("%w: entry name %s contains a forbidden character", ErrUnsafeArchive, quoteName(name))
		case r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f):
			return "", fmt.Errorf("%w: entry name %s contains a control character", ErrUnsafeArchive, quoteName(name))
		case r == '<' || r == '>' || r == '"' || r == '|' || r == '?' || r == '*':
			return "", fmt.Errorf("%w: entry name %s contains a forbidden character", ErrUnsafeArchive, quoteName(name))
		}
	}
	if strings.HasPrefix(name, "/") {
		return "", fmt.Errorf("%w: entry name %s is absolute", ErrUnsafeArchive, quoteName(name))
	}
	segments := strings.Split(name, "/")
	if len(segments) < 1 || len(segments) > 64 {
		return "", fmt.Errorf("%w: entry name has %d path segments (limit 64): %s", ErrResourceLimit, len(segments), quoteName(name))
	}
	for _, seg := range segments {
		if seg == "" {
			return "", fmt.Errorf("%w: entry name %s has an empty path segment", ErrUnsafeArchive, quoteName(name))
		}
		if len(seg) > 255 {
			return "", fmt.Errorf("%w: entry name has a segment longer than 255 bytes: %s", ErrResourceLimit, quoteName(name))
		}
		if seg == "." || seg == ".." {
			return "", fmt.Errorf("%w: entry name %s contains a dot segment", ErrUnsafeArchive, quoteName(name))
		}
		if strings.HasSuffix(seg, " ") || strings.HasSuffix(seg, ".") {
			return "", fmt.Errorf("%w: entry name %s has a segment ending in space or dot", ErrUnsafeArchive, quoteName(name))
		}
		if isWindowsReservedSegment(seg) {
			return "", fmt.Errorf("%w: entry name %s uses a Windows reserved device name", ErrUnsafeArchive, quoteName(name))
		}
	}
	return name, nil
}

// nameTracker validates names and detects duplicate, case-folded/NFC-colliding
// and file-versus-directory conflicts, including implicit parent directories.
//
// Every explicit name and every new implicit parent is a map key. Both the
// number of keys and the bytes retained for those keys are budgeted so a tar
// with many deep, unrelated paths cannot amplify a small input into millions
// of full-prefix strings.
const (
	defaultNameTrackerMaxKeys     = 1_000_000
	defaultNameTrackerMaxKeyBytes = 64 << 20
)

type nameTracker struct {
	entries     map[string]entryKind
	maxKeys     int
	maxKeyBytes int
	keyBytes    int
}

func newNameTracker() *nameTracker {
	return newNameTrackerWithLimits(defaultNameTrackerMaxKeys, defaultNameTrackerMaxKeyBytes)
}

func newNameTrackerWithLimits(maxKeys, maxKeyBytes int) *nameTracker {
	return &nameTracker{
		entries:     make(map[string]entryKind),
		maxKeys:     maxKeys,
		maxKeyBytes: maxKeyBytes,
	}
}

func (t *nameTracker) addName(name string, kind entryKind) error {
	key := collisionKey(name)
	if _, exists := t.entries[key]; exists {
		return fmt.Errorf("%w: entry %s collides with an earlier entry or implicit directory", ErrArchiveCollision, quoteName(name))
	}
	segments := strings.Split(name, "/")
	prefix := ""
	newKeys := make([]string, 0, len(segments))
	newBytes := len(key)
	for i := 0; i < len(segments)-1; i++ {
		if i == 0 {
			prefix = segments[i]
		} else {
			prefix += "/" + segments[i]
		}
		pk := collisionKey(prefix)
		if existing, ok := t.entries[pk]; ok {
			if existing != entryDir {
				return fmt.Errorf("%w: entry %s uses %s as a parent directory, but it is not a directory", ErrArchiveCollision, quoteName(name), quoteName(prefix))
			}
			continue
		}
		newKeys = append(newKeys, pk)
		newBytes += len(pk)
	}
	// Check the whole insertion before mutating the map so a budget failure is
	// atomic and leaves earlier collision-tracking state untouched.
	if len(t.entries)+len(newKeys)+1 > t.maxKeys || t.keyBytes+newBytes > t.maxKeyBytes {
		return fmt.Errorf("%w: archive name tracker key budget exceeded (max keys=%d, max key bytes=%d)", ErrResourceLimit, t.maxKeys, t.maxKeyBytes)
	}
	for _, newKey := range newKeys {
		t.entries[newKey] = entryDir
	}
	t.entries[key] = kind
	t.keyBytes += newBytes
	return nil
}

func (t *nameTracker) add(raw string, isDir bool) (string, error) {
	// Classify an entry whose NFC/case-folded key already exists as a
	// collision before the standalone NFC check below. This matters for a
	// decomposed (NFD) spelling of an earlier NFC entry: the pair is a
	// collision, while a lone NFD name is still rejected as non-NFC.
	collisionSpelling := raw
	if isDir {
		collisionSpelling = strings.TrimSuffix(collisionSpelling, "/")
	}
	if collisionSpelling != "" {
		if _, exists := t.entries[collisionKey(collisionSpelling)]; exists {
			return "", fmt.Errorf("%w: entry %s collides (after NFC/case folding) with an earlier entry or implicit directory", ErrArchiveCollision, quoteName(raw))
		}
	}
	name, err := validateArchiveName(raw, isDir)
	if err != nil {
		return "", err
	}
	kind := entryFile
	if isDir {
		kind = entryDir
	}
	if err := t.addName(name, kind); err != nil {
		return "", err
	}
	return name, nil
}

// Pack writes a canonical tar stream of srcDir into dst as payload_kind=2. The
// source root must be a real directory and every entry must be a plain file or
// directory. It never follows links and never closes dst.
func Pack(dst io.Writer, srcDir string, passphrase, keyfile []byte, opts *SealOptions) (*Header, error) {
	if srcDir == "" {
		return nil, fmt.Errorf("%w: empty source directory", ErrInvalidArgument)
	}
	// Clean before Lstat: on POSIX, a trailing slash or "/." forces the final
	// component to be resolved as a directory and would hide a symlink root
	// from Lstat. Clean removes those spellings without resolving the link.
	srcDir = filepath.Clean(srcDir)
	rootInfo, err := os.Lstat(srcDir)
	if err != nil {
		return nil, err
	}
	if isLinkOrReparse(rootInfo) {
		return nil, fmt.Errorf("%w: source root must not be a symlink or reparse point", ErrUnsafeArchive)
	}
	if !rootInfo.IsDir() {
		return nil, fmt.Errorf("%w: pack source is not a directory", ErrInvalidArgument)
	}

	w, err := newEncryptWriter(dst, passphrase, keyfile, opts, KindTar)
	if err != nil {
		return nil, err
	}
	h := w.Header()
	tw := tar.NewWriter(w)
	tracker := newNameTracker()

	fail := func(err error) (*Header, error) {
		w.Abort()
		return &h, err
	}

	walkErr := filepath.WalkDir(srcDir, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		if d.Type()&os.ModeSymlink != 0 || isLinkOrReparse(info) {
			display := filepath.ToSlash(path)
			if rel, relErr := filepath.Rel(srcDir, path); relErr == nil {
				display = filepath.ToSlash(rel)
			}
			return fmt.Errorf("%w: source entry %s is a symlink or reparse point", ErrUnsafeArchive, quoteName(display))
		}
		if path == srcDir {
			// Never skip validation just because this is the walk root: the
			// root may have been replaced after the initial Lstat. A different
			// object or a non-directory would make a "successful" archive of
			// the wrong tree (or an empty archive).
			if !info.IsDir() || !os.SameFile(rootInfo, info) {
				return fmt.Errorf("%w: source root is not the original real directory", ErrUnsafeArchive)
			}
			return nil
		}
		rel, err := filepath.Rel(srcDir, path)
		if err != nil {
			return err
		}
		raw := filepath.ToSlash(rel)
		switch {
		case info.IsDir():
			name, err := tracker.add(raw, true)
			if err != nil {
				return err
			}
			th := &tar.Header{
				Typeflag: tar.TypeDir,
				Name:     name,
				Mode:     0700,
				Uid:      0,
				Gid:      0,
				Size:     0,
				ModTime:  time.Time{},
				Format:   tar.FormatPAX,
			}
			return tw.WriteHeader(th)
		case info.Mode().IsRegular():
			name, err := tracker.add(raw, false)
			if err != nil {
				return err
			}
			f, err := os.Open(path)
			if err != nil {
				return err
			}
			openedInfo, statErr := f.Stat()
			if statErr != nil {
				_ = f.Close()
				return statErr
			}
			if !openedInfo.Mode().IsRegular() || !os.SameFile(info, openedInfo) {
				_ = f.Close()
				return fmt.Errorf("%w: source entry %s changed type while being packed", ErrUnsafeArchive, quoteName(raw))
			}
			th := &tar.Header{
				Typeflag: tar.TypeReg,
				Name:     name,
				Mode:     0600,
				Uid:      0,
				Gid:      0,
				Size:     info.Size(),
				ModTime:  time.Time{},
				Format:   tar.FormatPAX,
			}
			if err := tw.WriteHeader(th); err != nil {
				_ = f.Close()
				return err
			}
			n, copyErr := io.CopyN(tw, f, info.Size())
			closeErr := f.Close()
			if copyErr != nil {
				return fmt.Errorf("argoseal: read source entry %s: %w", quoteName(raw), copyErr)
			}
			if n != info.Size() {
				return fmt.Errorf("argoseal: source entry %s changed size while being packed: %w", quoteName(raw), io.ErrUnexpectedEOF)
			}
			if closeErr != nil {
				return closeErr
			}
			return nil
		default:
			return fmt.Errorf("%w: source entry %s is not a regular file or directory", ErrUnsafeArchive, quoteName(raw))
		}
	})
	if walkErr != nil {
		return fail(walkErr)
	}
	if err := tw.Close(); err != nil {
		return fail(err)
	}
	if err := w.Close(); err != nil {
		return &h, err
	}
	return &h, nil
}

// tarHeaderKind performs all type/extension checks that do not depend on the
// entry name. It returns whether the entry is a directory.
func tarHeaderKind(h *tar.Header) (bool, error) {
	isReg := h.Typeflag == tar.TypeReg || h.Typeflag == tar.TypeRegA
	isDir := h.Typeflag == tar.TypeDir
	if !isReg && !isDir {
		return false, fmt.Errorf("%w: entry %s has unsupported tar type %q", ErrUnsafeArchive, quoteName(h.Name), h.Typeflag)
	}
	if h.Linkname != "" {
		return false, fmt.Errorf("%w: entry %s has a non-empty link target", ErrUnsafeArchive, quoteName(h.Name))
	}
	if h.Size < 0 {
		return false, fmt.Errorf("%w: entry %s has negative size", ErrFormat, quoteName(h.Name))
	}
	if isDir && h.Size != 0 {
		return false, fmt.Errorf("%w: directory entry %s has non-zero size", ErrFormat, quoteName(h.Name))
	}
	if h.Format != tar.FormatUSTAR && h.Format != tar.FormatPAX {
		return false, fmt.Errorf("%w: entry %s uses tar format %v; only USTAR and PAX are accepted", ErrUnsupported, quoteName(h.Name), h.Format)
	}
	if len(h.Xattrs) != 0 {
		return false, fmt.Errorf("%w: entry %s carries xattrs", ErrUnsafeArchive, quoteName(h.Name))
	}
	for k := range h.PAXRecords {
		if k != "path" {
			return false, fmt.Errorf("%w: entry %s carries PAX extension %s", ErrUnsafeArchive, quoteName(h.Name), quoteName(k))
		}
	}
	return isDir, nil
}

// classifyTarReadError preserves ArgoSeal errors surfaced through tar.Reader
// and turns archive/tar's own structural errors into ErrFormat.
func classifyTarReadError(err error) error {
	for _, s := range []error{
		ErrAuthentication, ErrFormat, ErrUnsupported, ErrTruncated, ErrTrailingData,
		ErrResourceLimit, ErrInvalidArgument, ErrUnsafeArchive, ErrArchiveCollision, ErrDestinationExists,
	} {
		if errors.Is(err, s) {
			return err
		}
	}
	if errors.Is(err, io.ErrUnexpectedEOF) || strings.HasPrefix(err.Error(), "archive/tar:") {
		return fmt.Errorf("%w: malformed tar data", ErrFormat)
	}
	return err
}

// Unpack authenticates and extracts a payload_kind=2 archive into a new
// directory. Plaintext is written only below a private staging directory next
// to the destination. The destination is committed with a no-replace rename
// only after the tar stream and the outer Footer have both been validated.
func Unpack(dstDir string, src io.Reader, passphrase, keyfile []byte, opts *UnpackOptions) (hdr *Header, err error) {
	if dstDir == "" {
		return nil, fmt.Errorf("%w: empty destination directory", ErrInvalidArgument)
	}
	var kdfLimits *Limits
	var extLimits ExtractLimits
	if opts != nil {
		kdfLimits = opts.Limits
		extLimits = opts.ExtractLimits
	}
	extLimits, lerr := extLimits.normalized()
	if lerr != nil {
		return nil, lerr
	}

	dr, err := NewDecryptReader(src, passphrase, keyfile, &OpenOptions{Limits: kdfLimits})
	if err != nil {
		return nil, err
	}
	h := dr.Header()
	if h.PayloadKind != KindTar {
		dr.release()
		return &h, fmt.Errorf("%w: unpack requires payload_kind=2, got %d", ErrUnsupported, h.PayloadKind)
	}

	absDst, err := filepath.Abs(dstDir)
	if err != nil {
		dr.release()
		return &h, err
	}
	parent := filepath.Dir(absDst)
	base := filepath.Base(absDst)
	if base == "." || base == string(filepath.Separator) || base == "" {
		dr.release()
		return &h, fmt.Errorf("%w: invalid destination directory", ErrInvalidArgument)
	}
	if _, err := os.Lstat(absDst); err == nil {
		dr.release()
		return &h, fmt.Errorf("%w: destination already exists", ErrDestinationExists)
	} else if !errors.Is(err, os.ErrNotExist) {
		dr.release()
		return &h, err
	}
	pfi, err := os.Stat(parent)
	if err != nil {
		dr.release()
		return &h, err
	}
	if !pfi.IsDir() {
		dr.release()
		return &h, fmt.Errorf("%w: destination parent is not a directory", ErrInvalidArgument)
	}

	staging, err := privatefs.CreateTempDir(parent, base+".argoseal-partial-")
	if err != nil {
		dr.release()
		return &h, fmt.Errorf("argoseal: create private staging directory: %w", err)
	}
	committed := false
	defer func() {
		if committed {
			return
		}
		if rmErr := os.RemoveAll(staging); rmErr != nil {
			err = errors.Join(err, fmt.Errorf("argoseal: cleanup staging directory: %w", rmErr))
			hdr = nil
		}
	}()

	tr := tar.NewReader(dr)
	tracker := newNameTracker()
	var entries uint64
	var total uint64
	for {
		th, nextErr := tr.Next()
		if nextErr == io.EOF {
			break
		}
		if nextErr != nil {
			dr.release()
			return &h, classifyTarReadError(nextErr)
		}
		entries++
		if entries > extLimits.MaxEntries {
			dr.release()
			return &h, fmt.Errorf("%w: tar entry count exceeds limit %d", ErrResourceLimit, extLimits.MaxEntries)
		}
		isDir, herr := tarHeaderKind(th)
		if herr != nil {
			dr.release()
			return &h, herr
		}
		name, nerr := tracker.add(th.Name, isDir)
		if nerr != nil {
			dr.release()
			return &h, nerr
		}
		dstPath := filepath.Join(staging, filepath.FromSlash(name))
		if isDir {
			if mkErr := os.MkdirAll(dstPath, 0700); mkErr != nil {
				dr.release()
				return &h, fmt.Errorf("argoseal: create directory entry: %w", mkErr)
			}
			continue
		}
		size := uint64(th.Size)
		if size > extLimits.MaxFileBytes {
			dr.release()
			return &h, fmt.Errorf("%w: entry %s size %d exceeds file limit %d", ErrResourceLimit, quoteName(name), size, extLimits.MaxFileBytes)
		}
		// total never exceeds MaxTotalBytes (we reject before adding), but the
		// explicit guard also makes the subtraction provably free of underflow
		// if that invariant is ever changed.
		if total > extLimits.MaxTotalBytes || size > extLimits.MaxTotalBytes-total {
			dr.release()
			return &h, fmt.Errorf("%w: extraction total bytes would exceed limit %d", ErrResourceLimit, extLimits.MaxTotalBytes)
		}
		if mkErr := os.MkdirAll(filepath.Dir(dstPath), 0700); mkErr != nil {
			dr.release()
			return &h, fmt.Errorf("argoseal: create parent directory: %w", mkErr)
		}
		f, openErr := os.OpenFile(dstPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if openErr != nil {
			dr.release()
			if errors.Is(openErr, fs.ErrExist) {
				return &h, fmt.Errorf("%w: entry %s already exists", ErrArchiveCollision, quoteName(name))
			}
			return &h, fmt.Errorf("argoseal: create file entry: %w", openErr)
		}
		n, copyErr := io.CopyN(f, tr, th.Size)
		syncErr := f.Sync()
		closeErr := f.Close()
		if copyErr != nil {
			dr.release()
			copyErr = classifyTarReadError(copyErr)
			if errors.Is(copyErr, io.ErrUnexpectedEOF) {
				copyErr = fmt.Errorf("%w: tar entry %s is shorter than its declared size", ErrFormat, quoteName(name))
			}
			return &h, copyErr
		}
		if n != th.Size {
			dr.release()
			return &h, fmt.Errorf("%w: tar entry %s is shorter than its declared size", ErrFormat, quoteName(name))
		}
		if syncErr != nil {
			dr.release()
			return &h, fmt.Errorf("argoseal: sync file entry: %w", syncErr)
		}
		if closeErr != nil {
			dr.release()
			return &h, fmt.Errorf("argoseal: close file entry: %w", closeErr)
		}
		total += size
	}

	// tar.Reader may stop at the end-of-archive markers while authenticated
	// plaintext remains in the DecryptReader. Close drains and discards it and
	// verifies the Footer, counts and EOF. Its result must be checked.
	if closeErr := dr.Close(); closeErr != nil {
		return &h, closeErr
	}
	if err := RenameNoReplace(staging, absDst); err != nil {
		return &h, err
	}
	committed = true
	return &h, nil
}
