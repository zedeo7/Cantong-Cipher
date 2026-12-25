//go:build !windows && !linux

package cantong

import "io"

// readTerminalPassphrase is unimplemented on platforms other than Windows and
// Linux. The CLI falls back to requiring --passphrase-file and never silently
// reads a passphrase from stdin.
func readTerminalPassphrase(prompt string, w io.Writer) ([]byte, error) {
	return nil, errNoTerminal
}
