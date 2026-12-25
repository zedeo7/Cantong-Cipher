package cantong

import (
	"archive/tar"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"unicode/utf8"

	"argoseal"

	"golang.org/x/text/cases"
	"golang.org/x/text/unicode/norm"
)

// The validation and collision rules below intentionally mirror the A1/A2
// archive extraction rules (argoseal/archive.go). They are duplicated instead
// of exported so the existing library API and its behaviour remain untouched.
// Keeping names NFC, case-fold unique and free of Windows-reserved spellings
// makes an archive pack on one OS and unpack predictably on another.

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

// validateArchiveName validates one tar path (always '/'-separated), returning
// it without the single trailing slash permitted for directory entries. It
// never repairs a name.
func validateArchiveName(raw string, isDir bool) (string, error) {
	name := raw
	if isDir {
		name = strings.TrimSuffix(name, "/")
	} else if strings.HasSuffix(name, "/") {
		return "", fmt.Errorf("%w: non-directory entry %s has a trailing slash", argoseal.ErrUnsafeArchive, quoteName(raw))
	}
	if name == "" {
		return "", fmt.Errorf("%w: empty archive entry name", argoseal.ErrUnsafeArchive)
	}
	if !utf8.ValidString(name) {
		return "", fmt.Errorf("%w: entry name %s is not valid UTF-8", argoseal.ErrUnsafeArchive, quoteName(name))
	}
	if len(name) > 1024 {
		return "", fmt.Errorf("%w: entry name is longer than 1024 bytes (%s...)", argoseal.ErrResourceLimit, quoteName(name))
	}
	if !norm.NFC.IsNormalString(name) {
		return "", fmt.Errorf("%w: entry name %s is not NFC", argoseal.ErrUnsafeArchive, quoteName(name))
	}
	for _, r := range name {
		switch {
		case r == '\\' || r == ':' || r == 0:
			return "", fmt.Errorf("%w: entry name %s contains a forbidden character", argoseal.ErrUnsafeArchive, quoteName(name))
		case r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f):
			return "", fmt.Errorf("%w: entry name %s contains a control character", argoseal.ErrUnsafeArchive, quoteName(name))
		case r == '<' || r == '>' || r == '"' || r == '|' || r == '?' || r == '*':
			return "", fmt.Errorf("%w: entry name %s contains a forbidden character", argoseal.ErrUnsafeArchive, quoteName(name))
		}
	}
	if strings.HasPrefix(name, "/") {
		return "", fmt.Errorf("%w: entry name %s is absolute", argoseal.ErrUnsafeArchive, quoteName(name))
	}
	segments := strings.Split(name, "/")
	if len(segments) < 1 || len(segments) > 64 {
		return "", fmt.Errorf("%w: entry name has %d path segments (limit 64): %s", argoseal.ErrResourceLimit, len(segments), quoteName(name))
	}
	for _, seg := range segments {
		if seg == "" {
			return "", fmt.Errorf("%w: entry name %s has an empty path segment", argoseal.ErrUnsafeArchive, quoteName(name))
		}
		if len(seg) > 255 {
			return "", fmt.Errorf("%w: entry name has a segment longer than 255 bytes: %s", argoseal.ErrResourceLimit, quoteName(name))
		}
		if seg == "." || seg == ".." {
			return "", fmt.Errorf("%w: entry name %s contains a dot segment", argoseal.ErrUnsafeArchive, quoteName(name))
		}
		if strings.HasSuffix(seg, " ") || strings.HasSuffix(seg, ".") {
			return "", fmt.Errorf("%w: entry name %s has a segment ending in space or dot", argoseal.ErrUnsafeArchive, quoteName(name))
		}
		if isWindowsReservedSegment(seg) {
			return "", fmt.Errorf("%w: entry name %s uses a Windows reserved device name", argoseal.ErrUnsafeArchive, quoteName(name))
		}
	}
	return name, nil
}

// Every explicit name and every new implicit parent is a map key. Both the
// number of keys and the bytes retained for those keys are budgeted so a tar
// with many deep, unrelated paths cannot amplify a small input into millions of
// full-prefix strings.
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
	return &nameTracker{
		entries:     make(map[string]entryKind),
		maxKeys:     defaultNameTrackerMaxKeys,
		maxKeyBytes: defaultNameTrackerMaxKeyBytes,
	}
}

func (t *nameTracker) addName(name string, kind entryKind) error {
	key := collisionKey(name)
	if _, exists := t.entries[key]; exists {
		return fmt.Errorf("%w: entry %s collides with an earlier entry or implicit directory", argoseal.ErrArchiveCollision, quoteName(name))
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
				return fmt.Errorf("%w: entry %s uses %s as a parent directory, but it is not a directory", argoseal.ErrArchiveCollision, quoteName(name), quoteName(prefix))
			}
			continue
		}
		newKeys = append(newKeys, pk)
		newBytes += len(pk)
	}
	// Check the whole insertion before mutating the map so a budget failure is
	// atomic and leaves earlier collision-tracking state untouched.
	if len(t.entries)+len(newKeys)+1 > t.maxKeys || t.keyBytes+newBytes > t.maxKeyBytes {
		return fmt.Errorf("%w: archive name tracker key budget exceeded (max keys=%d, max key bytes=%d)", argoseal.ErrResourceLimit, t.maxKeys, t.maxKeyBytes)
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
			return "", fmt.Errorf("%w: entry %s collides (after NFC/case folding) with an earlier entry or implicit directory", argoseal.ErrArchiveCollision, quoteName(raw))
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

// tarHeaderKind performs all type/extension checks that do not depend on the
// entry name. It returns whether the entry is a directory. Only plain regular
// files and directories are accepted; links, devices, FIFOs, PAX xattrs and
// every PAX extension other than a long "path" are rejected.
func tarHeaderKind(h *tar.Header) (bool, error) {
	isReg := h.Typeflag == tar.TypeReg || h.Typeflag == tar.TypeRegA
	isDir := h.Typeflag == tar.TypeDir
	if !isReg && !isDir {
		return false, fmt.Errorf("%w: entry %s has unsupported tar type %q", argoseal.ErrUnsafeArchive, quoteName(h.Name), h.Typeflag)
	}
	if h.Linkname != "" {
		return false, fmt.Errorf("%w: entry %s has a non-empty link target", argoseal.ErrUnsafeArchive, quoteName(h.Name))
	}
	if h.Size < 0 {
		return false, fmt.Errorf("%w: entry %s has negative size", argoseal.ErrFormat, quoteName(h.Name))
	}
	if isDir && h.Size != 0 {
		return false, fmt.Errorf("%w: directory entry %s has non-zero size", argoseal.ErrFormat, quoteName(h.Name))
	}
	if h.Format != tar.FormatUSTAR && h.Format != tar.FormatPAX {
		return false, fmt.Errorf("%w: entry %s uses tar format %v; only USTAR and PAX are accepted", argoseal.ErrUnsupported, quoteName(h.Name), h.Format)
	}
	if len(h.Xattrs) != 0 {
		return false, fmt.Errorf("%w: entry %s carries xattrs", argoseal.ErrUnsafeArchive, quoteName(h.Name))
	}
	for k := range h.PAXRecords {
		if k != "path" {
			return false, fmt.Errorf("%w: entry %s carries PAX extension %s", argoseal.ErrUnsafeArchive, quoteName(h.Name), quoteName(k))
		}
	}
	return isDir, nil
}

// classifyTarReadError preserves ArgoSeal errors surfaced through tar.Reader
// and turns archive/tar's own structural errors into ErrFormat.
func classifyTarReadError(err error) error {
	for _, s := range []error{
		argoseal.ErrAuthentication, argoseal.ErrFormat, argoseal.ErrUnsupported, argoseal.ErrTruncated, argoseal.ErrTrailingData,
		argoseal.ErrResourceLimit, argoseal.ErrInvalidArgument, argoseal.ErrUnsafeArchive, argoseal.ErrArchiveCollision, argoseal.ErrDestinationExists,
	} {
		if errors.Is(err, s) {
			return err
		}
	}
	var ce *cliError
	if errors.As(err, &ce) {
		return err
	}
	if errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, io.EOF) || strings.HasPrefix(err.Error(), "archive/tar:") {
		return fmt.Errorf("%w: malformed tar data (%v)", argoseal.ErrFormat, err)
	}
	return err
}
