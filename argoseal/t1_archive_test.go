package argoseal

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func makeT1PackSource(t *testing.T) string {
	t.Helper()
	root := filepath.Join(t.TempDir(), "source")
	if err := os.MkdirAll(filepath.Join(root, "目录", "nested", "deeper"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "empty-dir"), 0700); err != nil {
		t.Fatal(err)
	}
	files := map[string][]byte{
		"empty.txt":                               {},
		"目录/文件-é.txt":                             []byte("unicode and nested payload"),
		"目录/nested/deeper/小文件.txt":                bytes.Repeat([]byte("T1 pack tar content 0123456789\n"), 100),
		strings.Repeat("long-name-", 16) + ".txt": bytes.Repeat([]byte("long PAX name\n"), 20),
	}
	for rel, content := range files {
		path := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, content, 0600); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func assertT1PackExtracted(t *testing.T, src, dst string) {
	t.Helper()
	wantFiles := 4
	gotFiles := 0
	err := filepath.WalkDir(src, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, path)
		if err != nil {
			return err
		}
		if rel == "." {
			return nil
		}
		target := filepath.Join(dst, rel)
		info, err := os.Lstat(target)
		if err != nil {
			return err
		}
		if d.IsDir() {
			if !info.IsDir() {
				t.Errorf("%s: extracted entry is not a directory", rel)
			}
			return nil
		}
		gotFiles++
		a, err := os.ReadFile(filepath.Join(src, rel))
		if err != nil {
			return err
		}
		b, err := os.ReadFile(target)
		if err != nil {
			return err
		}
		if !bytes.Equal(a, b) {
			t.Errorf("%s: extracted file content differs", rel)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if gotFiles != wantFiles {
		t.Errorf("checked %d extracted files, want %d", gotFiles, wantFiles)
	}
}

func t1StagingEntries(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var leftovers []string
	for _, e := range entries {
		if strings.Contains(e.Name(), ".argoseal-partial-") {
			leftovers = append(leftovers, e.Name())
		}
	}
	return leftovers
}

func TestT1PackUnpackRoundTripKindAndStaging(t *testing.T) {
	src := makeT1PackSource(t)
	pass := []byte("ArgoSeal T1 pack archive passphrase")
	keyfile := []byte("T1 pack keyfile")
	var t1TarArchive []byte
	for _, suite := range []uint16{T1Suite, T1XSuite} {
		var sealed bytes.Buffer
		var h *T1Header
		var err error
		opts := &T1SealOptions{Params: selftestParams(), Codec: T1CodecAuto}
		if suite == T1Suite {
			h, err = T1Pack(&sealed, src, pass, keyfile, opts)
		} else {
			h, err = T1XPack(&sealed, src, pass, keyfile, opts)
		}
		if err != nil {
			t.Fatalf("suite %d pack: %v", suite, err)
		}
		if h.PayloadKind != KindTar || h.Suite != suite {
			t.Fatalf("suite %d header not kind=2: %+v", suite, h)
		}
		if suite == T1Suite {
			t1TarArchive = append([]byte(nil), sealed.Bytes()...)
		}
		parent := t.TempDir()
		dst := filepath.Join(parent, "out")
		if suite == T1Suite {
			h, err = T1Unpack(dst, bytes.NewReader(sealed.Bytes()), pass, keyfile, nil)
		} else {
			h, err = T1XUnpack(dst, bytes.NewReader(sealed.Bytes()), pass, keyfile, nil)
		}
		if err != nil {
			t.Fatalf("suite %d unpack: %v", suite, err)
		}
		if h.PayloadKind != KindTar {
			t.Errorf("suite %d unpack header kind=%d", suite, h.PayloadKind)
		}
		assertT1PackExtracted(t, src, dst)
		if leftovers := t1StagingEntries(t, parent); len(leftovers) != 0 {
			t.Errorf("suite %d successful unpack left staging entries: %v", suite, leftovers)
		}
	}

	// T1Unpack rejects kind=1 before creating staging, without a destination.
	var opaque bytes.Buffer
	if _, err := T1Seal(&opaque, bytes.NewReader([]byte("opaque kind 1 data")), pass, keyfile, &T1SealOptions{Params: selftestParams()}); err != nil {
		t.Fatal(err)
	}
	parent := t.TempDir()
	dst := filepath.Join(parent, "opaque-out")
	if _, err := T1Unpack(dst, bytes.NewReader(opaque.Bytes()), pass, keyfile, nil); !errors.Is(err, ErrUnsupported) {
		t.Errorf("T1Unpack kind=1: err=%v, want ErrUnsupported", err)
	}
	if _, err := os.Lstat(dst); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("T1Unpack kind=1 created destination: %v", err)
	}
	if leftovers := t1StagingEntries(t, parent); len(leftovers) != 0 {
		t.Errorf("T1Unpack kind=1 left staging entries: %v", leftovers)
	}

	// A failed resource limit during extraction removes staging and does not
	// create the final directory.
	parent2 := t.TempDir()
	dst2 := filepath.Join(parent2, "limited-out")
	if _, err := T1Unpack(dst2, bytes.NewReader(t1TarArchive), pass, keyfile, &T1UnpackOptions{MaxOutputBytes: 16}); !errors.Is(err, ErrResourceLimit) {
		t.Errorf("T1Unpack over MaxOutputBytes: err=%v, want ErrResourceLimit", err)
	}
	if _, err := os.Lstat(dst2); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("failed limited T1Unpack created destination: %v", err)
	}
	if leftovers := t1StagingEntries(t, parent2); len(leftovers) != 0 {
		t.Errorf("failed limited T1Unpack left staging entries: %v", leftovers)
	}

	// Existing destination is never replaced.
	existing := filepath.Join(parent, "existing")
	if err := os.WriteFile(existing, []byte("KEEP"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := T1Unpack(existing, bytes.NewReader(opaque.Bytes()), pass, keyfile, nil); err == nil {
		t.Error("T1Unpack accepted an existing destination")
	}
	if got, _ := os.ReadFile(existing); string(got) != "KEEP" {
		t.Errorf("existing destination was modified: %q", got)
	}
}
