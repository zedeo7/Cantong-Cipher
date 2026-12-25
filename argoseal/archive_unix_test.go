//go:build !windows

package argoseal

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestPackRejectsFIFO(t *testing.T) {
	root := t.TempDir()
	src := filepath.Join(root, "src")
	if err := os.Mkdir(src, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "ok.txt"), []byte("ok"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(filepath.Join(src, "pipe"), 0600); err != nil {
		t.Skipf("Mkfifo unavailable: %v", err)
	}
	var out bytes.Buffer
	_, err := Pack(&out, src, []byte(unitPass), unitKey, testSealOpts())
	if !errors.Is(err, ErrUnsafeArchive) {
		t.Fatalf("Pack with FIFO in source error = %v, want ErrUnsafeArchive", err)
	}
	if out.Len() > 0 {
		if _, oerr := tryOpen(out.Bytes(), []byte(unitPass), unitKey, nil); oerr == nil {
			t.Fatalf("failed Pack with FIFO produced an archive that opens successfully")
		}
	}
}

// TestPackRejectsSymlinkRootVariants is the POSIX regression for the root
// symlink bypass: without filepath.Clean, "link/" and "link/." make Lstat
// resolve the link as a directory, hiding the symlink root.
func TestPackRejectsSymlinkRootVariants(t *testing.T) {
	root := t.TempDir()
	targetDir := filepath.Join(root, "target-dir")
	if err := os.Mkdir(targetDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(targetDir, "outside-marker.txt"), []byte("must not be packed"), 0600); err != nil {
		t.Fatal(err)
	}
	targetFile := filepath.Join(root, "target-file.txt")
	if err := os.WriteFile(targetFile, []byte("must not be packed"), 0600); err != nil {
		t.Fatal(err)
	}
	dirLink := filepath.Join(root, "dir-link")
	if err := os.Symlink(targetDir, dirLink); err != nil {
		t.Skipf("symlink creation unavailable: %v", err)
	}
	fileLink := filepath.Join(root, "file-link")
	if err := os.Symlink(targetFile, fileLink); err != nil {
		t.Skipf("file symlink creation unavailable: %v", err)
	}
	forms := func(link string) []string {
		return []string{link, link + string(os.PathSeparator), link + string(os.PathSeparator) + "."}
	}
	for _, link := range []string{dirLink, fileLink} {
		for _, src := range forms(link) {
			var out bytes.Buffer
			_, err := Pack(&out, src, []byte(unitPass), unitKey, testSealOpts())
			if !errors.Is(err, ErrUnsafeArchive) {
				t.Errorf("Pack(%q) error = %v, want ErrUnsafeArchive", src, err)
			}
			// The root is rejected before any header or Footer is written.
			if out.Len() != 0 {
				t.Errorf("Pack(%q) wrote %d bytes before rejecting the symlink root", src, out.Len())
			}
		}
	}
}

func TestPackAcceptsHardLinksAsRegularFiles(t *testing.T) {
	root := t.TempDir()
	src := filepath.Join(root, "src")
	if err := os.Mkdir(src, 0700); err != nil {
		t.Fatal(err)
	}
	a := filepath.Join(src, "a.txt")
	content := []byte("hard link content")
	if err := os.WriteFile(a, content, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(a, filepath.Join(src, "b.txt")); err != nil {
		t.Skipf("hard links unavailable: %v", err)
	}
	var arc bytes.Buffer
	if _, err := Pack(&arc, src, []byte(unitPass), unitKey, testSealOpts()); err != nil {
		t.Fatalf("Pack hard-linked files: %v", err)
	}
	dst := filepath.Join(root, "unpacked")
	if _, err := Unpack(dst, bytes.NewReader(arc.Bytes()), []byte(unitPass), unitKey, nil); err != nil {
		t.Fatalf("Unpack hard-linked files: %v", err)
	}
	for _, name := range []string{"a.txt", "b.txt"} {
		got, err := os.ReadFile(filepath.Join(dst, name))
		if err != nil || !bytes.Equal(got, content) {
			t.Errorf("hard link member %s extracted incorrectly: %q err=%v", name, got, err)
		}
	}
	// They are stored as separate regular files (not as a tar link entry).
	if info, err := os.Lstat(filepath.Join(dst, "b.txt")); err != nil || !info.Mode().IsRegular() {
		t.Errorf("hard link member b.txt is not a regular extracted file")
	}
}
