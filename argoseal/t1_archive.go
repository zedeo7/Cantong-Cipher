package argoseal

import (
	"archive/tar"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"argoseal/internal/privatefs"
)

// t1PackWithSuite is the T1/T1X counterpart of Pack. It produces the same
// canonical tar stream and validates source entries with the shared A1 rules;
// only the framing/writer layer differs.
func t1PackWithSuite(dst io.Writer, srcDir string, passphrase, keyfile []byte, opts *T1SealOptions, suite uint16) (*T1Header, error) {
	if srcDir == "" {
		return nil, fmt.Errorf("%w: empty source directory", ErrInvalidArgument)
	}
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

	w, err := newT1EncryptWriter(dst, passphrase, keyfile, opts, KindTar, suite)
	if err != nil {
		return nil, err
	}
	h := w.Header()
	tw := tar.NewWriter(w)
	tracker := newNameTracker()
	fail := func(err error) (*T1Header, error) {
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
				Typeflag: tar.TypeDir, Name: name, Mode: 0700,
				Uid: 0, Gid: 0, Size: 0, ModTime: time.Time{}, Format: tar.FormatPAX,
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
				Typeflag: tar.TypeReg, Name: name, Mode: 0600,
				Uid: 0, Gid: 0, Size: info.Size(), ModTime: time.Time{}, Format: tar.FormatPAX,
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

// T1Pack writes a canonical tar stream of srcDir into dst as a suite=2 T1
// archive with payload_kind=2. It never closes dst.
func T1Pack(dst io.Writer, srcDir string, passphrase, keyfile []byte, opts *T1SealOptions) (*T1Header, error) {
	return t1PackWithSuite(dst, srcDir, passphrase, keyfile, opts, T1Suite)
}

// T1XPack writes a canonical tar stream into dst as a suite=3 T1X archive with
// payload_kind=2.
//
// EXPERIMENTAL: T1X applies the unverified T64-1 tensor transform and provides
// no additional security claim.
func T1XPack(dst io.Writer, srcDir string, passphrase, keyfile []byte, opts *T1SealOptions) (*T1Header, error) {
	return t1PackWithSuite(dst, srcDir, passphrase, keyfile, opts, T1XSuite)
}

func t1UnpackWithSuite(dstDir string, src io.Reader, passphrase, keyfile []byte, opts *T1UnpackOptions, suite uint16) (hdr *T1Header, err error) {
	if dstDir == "" {
		return nil, fmt.Errorf("%w: empty destination directory", ErrInvalidArgument)
	}
	var kdfLimits *Limits
	var extLimits ExtractLimits
	var maxOutput uint64
	if opts != nil {
		kdfLimits = opts.Limits
		extLimits = opts.ExtractLimits
		maxOutput = opts.MaxOutputBytes
	}
	extLimits, lerr := extLimits.normalized()
	if lerr != nil {
		return nil, lerr
	}
	dr, err := newT1DecryptReader(src, passphrase, keyfile, &T1OpenOptions{Limits: kdfLimits, MaxOutputBytes: maxOutput}, suite)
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
	if closeErr := dr.Close(); closeErr != nil {
		return &h, closeErr
	}
	if err := RenameNoReplace(staging, absDst); err != nil {
		return &h, err
	}
	committed = true
	return &h, nil
}

// T1Unpack authenticates and extracts a suite=2 T1 kind=2 archive into a new
// directory. Plaintext is written only below private staging and the final
// directory is committed with a no-replace rename after full validation.
func T1Unpack(dstDir string, src io.Reader, passphrase, keyfile []byte, opts *T1UnpackOptions) (*T1Header, error) {
	return t1UnpackWithSuite(dstDir, src, passphrase, keyfile, opts, T1Suite)
}

// T1XUnpack authenticates and extracts a suite=3 T1X kind=2 archive into a new
// directory.
//
// EXPERIMENTAL: T1X applies the unverified T64-1 tensor transform and provides
// no additional security claim.
func T1XUnpack(dstDir string, src io.Reader, passphrase, keyfile []byte, opts *T1UnpackOptions) (*T1Header, error) {
	return t1UnpackWithSuite(dstDir, src, passphrase, keyfile, opts, T1XSuite)
}
