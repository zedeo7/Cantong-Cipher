//go:build !windows && !linux

package argoseal

import (
	"errors"
	"fmt"
	"os"
)

// RenameNoReplace is the fallback for platforms without an atomic
// no-replace rename primitive. It first checks with Lstat that the destination
// does not exist, then calls os.Rename.
//
// KNOWN LIMITATION: on these platforms there is a race between the Lstat check
// and os.Rename, so a destination created concurrently could be replaced. That
// is why this fallback is used only outside Windows and Linux. It never
// pre-deletes an existing destination.
func RenameNoReplace(oldpath, newpath string) error {
	if _, err := os.Lstat(newpath); err == nil {
		return fmt.Errorf("%w: %s", ErrDestinationExists, newpath)
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("argoseal: inspect destination before commit: %w", err)
	}
	if err := os.Rename(oldpath, newpath); err != nil {
		return fmt.Errorf("argoseal: commit without replacement failed: %w", err)
	}
	return nil
}
