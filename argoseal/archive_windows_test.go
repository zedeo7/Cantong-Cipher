//go:build windows

package argoseal

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestPackRejectsJunction(t *testing.T) {
	root := t.TempDir()
	target := filepath.Join(root, "target")
	if err := os.Mkdir(target, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(target, "secret-outside.txt"), []byte("outside"), 0600); err != nil {
		t.Fatal(err)
	}
	src := filepath.Join(root, "src")
	if err := os.Mkdir(src, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "inside.txt"), []byte("inside"), 0600); err != nil {
		t.Fatal(err)
	}
	junction := filepath.Join(src, "junction")
	cmd := exec.Command("cmd", "/c", "mklink", "/J", junction, target)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Skipf("could not create a junction for the test: %v (%s)", err, out)
	}
	var out bytes.Buffer
	_, err := Pack(&out, src, []byte(unitPass), unitKey, testSealOpts())
	if !errors.Is(err, ErrUnsafeArchive) {
		t.Fatalf("Pack with a junction in the source error = %v, want ErrUnsafeArchive", err)
	}
	if out.Len() > 0 {
		if _, oerr := tryOpen(out.Bytes(), []byte(unitPass), unitKey, nil); oerr == nil {
			t.Fatalf("failed Pack with a junction produced an archive that opens successfully")
		}
	}
	// The target outside the source tree must not have been packed or changed.
	if got, err := os.ReadFile(filepath.Join(target, "secret-outside.txt")); err != nil || string(got) != "outside" {
		t.Fatalf("junction target was modified: %q err=%v", got, err)
	}
}

func TestPackRejectsJunctionRootVariants(t *testing.T) {
	root := t.TempDir()
	target := filepath.Join(root, "target-dir")
	if err := os.Mkdir(target, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(target, "outside-marker.txt"), []byte("must not be packed"), 0600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "junction-root")
	cmd := exec.Command("cmd", "/c", "mklink", "/J", link, target)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Skipf("could not create a junction for the test: %v (%s)", err, out)
	}
	forms := []string{
		link,
		link + string(os.PathSeparator),
		link + string(os.PathSeparator) + ".",
		link + "/.",
	}
	for _, src := range forms {
		var out bytes.Buffer
		_, err := Pack(&out, src, []byte(unitPass), unitKey, testSealOpts())
		if !errors.Is(err, ErrUnsafeArchive) {
			t.Errorf("Pack(%q) error = %v, want ErrUnsafeArchive", src, err)
		}
		if out.Len() != 0 {
			t.Errorf("Pack(%q) wrote %d bytes before rejecting the junction root", src, out.Len())
		}
	}
}
