package main

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func requirePolicyError(t *testing.T, err error, context string) {
	t.Helper()
	var ce *cliError
	if !errors.As(err, &ce) || ce.code != exitPolicy {
		t.Fatalf("%s: error = %v, want policy error (exit %d)", context, err, exitPolicy)
	}
}

func TestPathChecksAreConservativelyCaseFoldedOnEveryPlatform(t *testing.T) {
	same := [][2]string{
		{"Root/Source", "root/source"},
		{"Root/Source", "ROOT/SOURCE"},
		{"Root/Source/", "root/source"},
		{"C:/Data/Photos", "c:/data/photos"},
		{"Straße/Source", "STRASSE/source"}, // Unicode full case folding (ß -> ss)
	}
	for _, pair := range same {
		if !samePath(pair[0], pair[1]) {
			t.Errorf("samePath(%q, %q) = false on %s; must be conservatively case-insensitive", pair[0], pair[1], runtime.GOOS)
		}
	}
	if samePath("Root/Source", "Root/Source2") {
		t.Errorf("samePath treated a different path as equal")
	}

	within := [][2]string{
		{"Root/Source", "root/source/out.aseal"},
		{"Root/Source", "ROOT/SOURCE/nested/deep/out.aseal"},
		{"Root/Source", "root/source"},
		{"Straße/Source", "STRASSE/source/out.aseal"},
	}
	for _, pair := range within {
		if !pathWithin(pair[0], pair[1]) {
			t.Errorf("pathWithin(%q, %q) = false on %s; must reject conservatively", pair[0], pair[1], runtime.GOOS)
		}
	}
	outside := [][2]string{
		{"Root/Source", "Root/Source2/out.aseal"},
		{"Root/Source", "Root/Other/out.aseal"},
		{"Root/Source", "Root/Source/../Other/out.aseal"},
		{"Root/Source", "Root/Source/.."},
	}
	for _, pair := range outside {
		if pathWithin(pair[0], pair[1]) {
			t.Errorf("pathWithin(%q, %q) = true, want false", pair[0], pair[1])
		}
	}
}

func TestPackOutputOutsideSourceRejectsLexicalCaseAliases(t *testing.T) {
	root := t.TempDir()
	src := filepath.Join(root, "SourceDirectory")
	nested := filepath.Join(src, "NestedDirectory")
	if err := os.MkdirAll(nested, 0700); err != nil {
		t.Fatal(err)
	}
	// Case-only alias of the source root in the output path. This must be
	// rejected even on a case-sensitive filesystem (conservative over-reject).
	aliases := []string{
		filepath.Join(strings.ToLower(src), "out.aseal"),
		filepath.Join(strings.ToUpper(src), "out.aseal"),
		filepath.Join(root, "sourcedirectory", "out.aseal"),
		filepath.Join(root, "sourcedirectory", "nested", "out.aseal"),
		filepath.Join(nested, "out.aseal"),
	}
	for _, out := range aliases {
		requirePolicyError(t, checkPackOutputOutsideSource(src, out), "case alias output "+out)
	}
	// A sibling output, and the parent directory containing the source, are
	// not inside the source tree.
	for _, out := range []string{
		filepath.Join(root, "out.aseal"),
		filepath.Join(root, "another", "out.aseal"),
	} {
		if err := checkPackOutputOutsideSource(src, out); err != nil {
			t.Errorf("sibling output %q was rejected: %v", out, err)
		}
	}
}

func TestPackOutputOutsideSourceRejectsExistingNestedDirectory(t *testing.T) {
	root := t.TempDir()
	src := filepath.Join(root, "Source")
	nested := filepath.Join(src, "nested")
	if err := os.MkdirAll(nested, 0700); err != nil {
		t.Fatal(err)
	}
	requirePolicyError(t, checkPackOutputOutsideSource(src, filepath.Join(nested, "out.aseal")), "existing nested directory")

	if runtime.GOOS != "windows" {
		// On Unix, a symlink to the source root is a real inode alias for the
		// output parent. EvalSymlinks/fold and identity checks must both reject.
		alias := filepath.Join(root, "alias-to-source")
		if err := os.Symlink(src, alias); err != nil {
			t.Skipf("symlink creation unavailable: %v", err)
		}
		requirePolicyError(t, checkPackOutputOutsideSource(src, filepath.Join(alias, "out.aseal")), "symlink alias to source root")
		requirePolicyError(t, checkPackOutputOutsideSource(src, filepath.Join(alias, "nested", "out.aseal")), "symlink alias to nested source directory")
	}
}
