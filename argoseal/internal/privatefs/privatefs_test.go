package privatefs

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestCreateTempFileAndDir(t *testing.T) {
	parent := t.TempDir()
	f, name, err := CreateTempFile(parent, "argoseal-private-test-")
	if err != nil {
		t.Fatalf("CreateTempFile: %v", err)
	}
	if filepath.Dir(name) != parent {
		t.Errorf("temporary file parent = %q, want %q", filepath.Dir(name), parent)
	}
	if !strings.HasPrefix(filepath.Base(name), "argoseal-private-test-") {
		t.Errorf("temporary file name %q does not start with the requested prefix", name)
	}
	if runtime.GOOS != "windows" {
		info, statErr := f.Stat()
		if statErr != nil || info.Mode().Perm() != 0600 {
			t.Errorf("temporary file mode = %v (err=%v), want 0600", info.Mode().Perm(), statErr)
		}
	}
	if _, err := f.Write([]byte("private staging data")); err != nil {
		t.Fatalf("write temporary file: %v", err)
	}
	if err := f.Sync(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(name)
	if err != nil || string(got) != "private staging data" {
		t.Fatalf("read back temporary file: %q err=%v", got, err)
	}
	// The current process must be able to rename and delete the staging file.
	renamedName := name + ".renamed"
	if err := os.Rename(name, renamedName); err != nil {
		t.Fatalf("rename temporary file: %v", err)
	}
	if _, err := os.Stat(name); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("old temporary file name still exists after rename: %v", err)
	}
	if _, err := os.Stat(renamedName); err != nil {
		t.Errorf("renamed temporary file missing: %v", err)
	}

	dir, err := CreateTempDir(parent, "argoseal-private-dir-")
	if err != nil {
		t.Fatalf("CreateTempDir: %v", err)
	}
	if filepath.Dir(dir) != parent || !strings.HasPrefix(filepath.Base(dir), "argoseal-private-dir-") {
		t.Errorf("unexpected temporary directory %q", dir)
	}
	info, err := os.Stat(dir)
	if err != nil || !info.IsDir() {
		t.Fatalf("temporary directory not created: %v", err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0700 {
		t.Errorf("temporary directory mode = %o, want 0700", info.Mode().Perm())
	}
	child := filepath.Join(dir, "child.txt")
	if err := os.WriteFile(child, []byte("child"), 0600); err != nil {
		t.Fatalf("write child of temporary directory: %v", err)
	}
	// Two calls must not reuse a name.
	f2, name2, err := CreateTempFile(parent, "argoseal-private-test-")
	if err != nil {
		t.Fatal(err)
	}
	_ = f2.Close()
	if name2 == name {
		t.Errorf("two CreateTempFile calls returned the same name %q", name)
	}
	if err := os.Remove(renamedName); err != nil {
		t.Fatalf("remove renamed temporary file: %v", err)
	}
	if err := os.Remove(name2); err != nil {
		t.Fatalf("remove second temporary file: %v", err)
	}
	if err := os.RemoveAll(dir); err != nil {
		t.Fatalf("remove temporary directory tree: %v", err)
	}
}

func TestTemporaryPrefixValidation(t *testing.T) {
	parent := t.TempDir()
	for _, prefix := range []string{"", ".", "..", "a/b", `a\b`, "a*b", "a\x00b"} {
		if f, name, err := CreateTempFile(parent, prefix); err == nil {
			_ = f.Close()
			_ = os.Remove(name)
			t.Errorf("CreateTempFile accepted invalid prefix %q", prefix)
		}
		if name, err := CreateTempDir(parent, prefix); err == nil {
			_ = os.RemoveAll(name)
			t.Errorf("CreateTempDir accepted invalid prefix %q", prefix)
		}
	}
	if f, name, err := CreateTempFile("", "prefix-"); err == nil {
		_ = f.Close()
		_ = os.Remove(name)
		t.Errorf("CreateTempFile accepted an empty parent")
	}
	if name, err := CreateTempDir("", "prefix-"); err == nil {
		_ = os.RemoveAll(name)
		t.Errorf("CreateTempDir accepted an empty parent")
	}
}
