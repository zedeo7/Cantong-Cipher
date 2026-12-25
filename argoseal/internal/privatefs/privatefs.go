// Package privatefs creates and names temporary filesystem objects while they
// contain credential-derived or not-yet-authenticated plaintext.
//
// On Windows the object is created with a protected, restrictive DACL from the
// start (never by inheriting a possibly broad parent DACL and calling Chmod
// afterwards). On other systems the usual 0600/0700 permissions are applied
// explicitly.
package privatefs

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"
)

// validateCommon validates the caller-supplied parent and literal prefix. It
// returns the cleaned parent. The prefix is deliberately restricted to one
// path component so it can never redirect creation outside parent.
func validateCommon(parent, prefix string) (string, error) {
	if parent == "" {
		return "", errors.New("privatefs: empty parent directory")
	}
	if prefix == "" || prefix == "." || prefix == ".." ||
		strings.ContainsAny(prefix, `/\*`) || strings.ContainsRune(prefix, 0) {
		return "", fmt.Errorf("privatefs: invalid temporary-name prefix %q", prefix)
	}
	return filepath.Clean(parent), nil
}
