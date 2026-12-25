//go:build !windows

package argoseal

import "os"

// isLinkOrReparse reports whether info is a symbolic link. On Unix-like
// systems other special entries (FIFO, socket, device) are rejected separately
// by the regular-file/directory checks in Pack.
func isLinkOrReparse(info os.FileInfo) bool {
	return info.Mode()&os.ModeSymlink != 0
}
