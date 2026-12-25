//go:build linux

package argoseal

import (
	"errors"
	"fmt"

	"golang.org/x/sys/unix"
)

// RenameNoReplace commits a file or directory using renameat2 with
// RENAME_NOREPLACE. Linux file systems that do not support the flag fail the
// commit explicitly; there is no unsafe fallback that could overwrite a target.
func RenameNoReplace(oldpath, newpath string) error {
	err := unix.Renameat2(unix.AT_FDCWD, oldpath, unix.AT_FDCWD, newpath, unix.RENAME_NOREPLACE)
	if err == nil {
		return nil
	}
	if errors.Is(err, unix.EEXIST) {
		return fmt.Errorf("%w: %v", ErrDestinationExists, err)
	}
	return fmt.Errorf("argoseal: renameat2(RENAME_NOREPLACE) failed: %w", err)
}
