//go:build windows

package argoseal

import (
	"os"
	"syscall"

	"golang.org/x/sys/windows"
)

// isLinkOrReparse reports whether info is a symlink or any other Windows
// reparse point (including junctions). WalkDir and pack never follow them.
func isLinkOrReparse(info os.FileInfo) bool {
	if info.Mode()&os.ModeSymlink != 0 {
		return true
	}
	if data, ok := info.Sys().(*syscall.Win32FileAttributeData); ok {
		return data.FileAttributes&uint32(windows.FILE_ATTRIBUTE_REPARSE_POINT) != 0
	}
	return false
}
