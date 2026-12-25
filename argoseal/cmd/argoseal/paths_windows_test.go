//go:build windows

package main

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

func windowsShortPath(path string) (string, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return "", err
	}
	buf := make([]uint16, 32768)
	n, err := windows.GetShortPathName(p, &buf[0], uint32(len(buf)))
	if err != nil {
		return "", err
	}
	if n == 0 || int(n) > len(buf) {
		return "", errors.New("GetShortPathName returned an invalid length")
	}
	return windows.UTF16ToString(buf[:n]), nil
}

func TestPrecheckPackSourceRejectsJunctionRootVariants(t *testing.T) {
	root := t.TempDir()
	target := filepath.Join(root, "target-dir")
	if err := os.Mkdir(target, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(target, "marker.txt"), []byte("outside"), 0600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "junction-root")
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", link, target).CombinedOutput(); err != nil {
		t.Skipf("could not create a junction for the test: %v (%s)", err, out)
	}
	for _, src := range []string{
		link,
		link + string(os.PathSeparator),
		link + string(os.PathSeparator) + ".",
		link + "/.",
	} {
		_, err := precheckPackSource(src)
		requirePolicyError(t, err, "precheckPackSource("+src+")")
	}
	// A real directory still resolves to its real path after the clean-first fix.
	real, err := precheckPackSource(target + string(os.PathSeparator))
	if err != nil {
		t.Fatalf("precheckPackSource(real directory with trailing separator): %v", err)
	}
	realInfo, realErr := os.Stat(real)
	targetInfo, targetErr := os.Stat(target)
	if realErr != nil || targetErr != nil || !os.SameFile(realInfo, targetInfo) {
		t.Errorf("precheckPackSource returned %q, want the same directory as target %q (errs %v/%v)", real, target, realErr, targetErr)
	}
}

func TestPackOutputIdentityAliasesOnWindows(t *testing.T) {
	root := t.TempDir()
	srcName := "SourceDirectoryWithLongNameForShortAlias"
	nestedName := "NestedDirectoryWithLongNameForShortAlias"
	src := filepath.Join(root, srcName)
	nested := filepath.Join(src, nestedName)
	if err := os.MkdirAll(nested, 0700); err != nil {
		t.Fatal(err)
	}

	// Different-case spelling of an actually existing nested directory.
	requirePolicyError(t, checkPackOutputOutsideSource(src, filepath.Join(nested, "out.aseal")), "direct nested output")
	requirePolicyError(t, checkPackOutputOutsideSource(src, filepath.Join(strings.ToUpper(nested), "out.aseal")), "different-case nested output")

	// 8.3 short-name alias: it is the same directory identity but a different
	// lexical spelling, which is what the os.SameFile ancestor check adds.
	short, err := windowsShortPath(nested)
	if err != nil {
		t.Logf("GetShortPathName unavailable for identity probe: %v", err)
	} else if strings.EqualFold(short, nested) {
		t.Logf("8.3 short path is disabled or identical here (%q); identity probe relies on the case and junction aliases", short)
	} else {
		requirePolicyError(t, checkPackOutputOutsideSource(src, filepath.Join(short, "out.aseal")), "8.3 short-path nested output")
		if !samePath(src, nested) {
			// sanity: the short path must not already be lexically within src
			if pathWithin(src, filepath.Join(short, "out.aseal")) {
				t.Fatalf("test setup error: short path unexpectedly matched lexically")
			}
		}
	}

	// Junction alias to the source root as the output's parent. Its ancestor
	// chain contains the same directory identity as src.
	alias := filepath.Join(root, "alias-junction")
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", alias, src).CombinedOutput(); err != nil {
		t.Logf("could not create junction alias for identity probe: %v (%s)", err, out)
	} else {
		requirePolicyError(t, checkPackOutputOutsideSource(src, filepath.Join(alias, "out.aseal")), "junction alias output parent")
		requirePolicyError(t, checkPackOutputOutsideSource(src, filepath.Join(alias, nestedName, "out.aseal")), "junction alias nested output parent")
	}

	// A sibling output outside the tree remains allowed.
	if err := checkPackOutputOutsideSource(src, filepath.Join(root, "out.aseal")); err != nil {
		t.Errorf("sibling output rejected: %v", err)
	}
}
