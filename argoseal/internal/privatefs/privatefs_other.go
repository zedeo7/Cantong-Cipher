//go:build !windows

package privatefs

import (
	"fmt"
	"os"
)

// CreateTempFile creates a new, exclusively named file in parent whose name
// starts with prefix. It returns the open file and its path. On success the
// file has mode 0600 (subject to the platform's usual permission semantics).
func CreateTempFile(parent, prefix string) (*os.File, string, error) {
	parent, err := validateCommon(parent, prefix)
	if err != nil {
		return nil, "", err
	}
	f, err := os.CreateTemp(parent, prefix)
	if err != nil {
		return nil, "", fmt.Errorf("privatefs: create temporary file: %w", err)
	}
	name := f.Name()
	if err := f.Chmod(0600); err != nil {
		_ = f.Close()
		_ = os.Remove(name)
		return nil, "", fmt.Errorf("privatefs: set temporary file mode 0600: %w", err)
	}
	return f, name, nil
}

// CreateTempDir creates a new, exclusively named directory in parent whose
// name starts with prefix and returns its path. On success the directory has
// mode 0700 (subject to the platform's usual permission semantics).
func CreateTempDir(parent, prefix string) (string, error) {
	parent, err := validateCommon(parent, prefix)
	if err != nil {
		return "", err
	}
	name, err := os.MkdirTemp(parent, prefix)
	if err != nil {
		return "", fmt.Errorf("privatefs: create temporary directory: %w", err)
	}
	if err := os.Chmod(name, 0700); err != nil {
		_ = os.RemoveAll(name)
		return "", fmt.Errorf("privatefs: set temporary directory mode 0700: %w", err)
	}
	return name, nil
}
