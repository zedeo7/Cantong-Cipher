//go:build windows

package main

import (
	"os"
	"syscall"

	"golang.org/x/sys/windows"
)

// isLinkOrReparseCLI matches the package-level pack safety rule and also
// catches junctions whose os.Lstat mode is a directory on newer Go releases.
func isLinkOrReparseCLI(info os.FileInfo) bool {
	if info.Mode()&os.ModeSymlink != 0 {
		return true
	}
	if data, ok := info.Sys().(*syscall.Win32FileAttributeData); ok {
		return data.FileAttributes&uint32(windows.FILE_ATTRIBUTE_REPARSE_POINT) != 0
	}
	return false
}
