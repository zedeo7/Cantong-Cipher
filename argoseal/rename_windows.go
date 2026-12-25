//go:build windows

package argoseal

import (
	"errors"
	"fmt"

	"golang.org/x/sys/windows"
)

// RenameNoReplace commits a file or directory without replacing an existing
// destination. On Windows it uses MoveFileEx without REPLACE_EXISTING and with
// WRITE_THROUGH. It never deletes the destination first.
func RenameNoReplace(oldpath, newpath string) error {
	from, err := windows.UTF16PtrFromString(oldpath)
	if err != nil {
		return fmt.Errorf("argoseal: invalid source path for commit: %w", err)
	}
	to, err := windows.UTF16PtrFromString(newpath)
	if err != nil {
		return fmt.Errorf("argoseal: invalid destination path for commit: %w", err)
	}
	err = windows.MoveFileEx(from, to, windows.MOVEFILE_WRITE_THROUGH)
	if err == nil {
		return nil
	}
	if errors.Is(err, windows.ERROR_ALREADY_EXISTS) || errors.Is(err, windows.ERROR_FILE_EXISTS) {
		return fmt.Errorf("%w: %v", ErrDestinationExists, err)
	}
	return fmt.Errorf("argoseal: commit without replacement failed: %w", err)
}
