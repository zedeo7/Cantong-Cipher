//go:build !ctzip_desktop

package main

import "os"

// main is the console CLI entry point. The Windows GUI-subsystem launcher uses
// the ctzip_desktop build tag and supplies its own main in desktop_windows.go.
func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }
