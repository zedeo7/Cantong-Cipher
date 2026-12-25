//go:build !windows

package cantong

import "os"

// isLinkOrReparse reports whether info is a symbolic link. Other special
// entries (FIFO, socket, device) are rejected separately by the
// regular-file/directory checks in writeTarStream.
func isLinkOrReparse(info os.FileInfo) bool {
	return info.Mode()&os.ModeSymlink != 0
}
