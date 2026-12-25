//go:build windows

package cantong

import (
	"fmt"
	"io"
	"os"
	"strings"

	"golang.org/x/sys/windows"
)

// readTerminalPassphrase reads one line from a Windows console with echo
// disabled. If stdin is redirected (GetConsoleMode fails), it returns
// errNoTerminal without reading stdin. ReadConsoleW is used rather than
// ReadFile so non-ASCII input is decoded as UTF-16 and then stored as UTF-8.
func readTerminalPassphrase(prompt string, w io.Writer) ([]byte, error) {
	h := windows.Handle(os.Stdin.Fd())
	var oldMode uint32
	if err := windows.GetConsoleMode(h, &oldMode); err != nil {
		return nil, errNoTerminal
	}
	newMode := (oldMode &^ windows.ENABLE_ECHO_INPUT) |
		windows.ENABLE_LINE_INPUT | windows.ENABLE_PROCESSED_INPUT
	if err := windows.SetConsoleMode(h, newMode); err != nil {
		return nil, errNoTerminal
	}
	defer func() { _ = windows.SetConsoleMode(h, oldMode) }()

	if _, err := fmt.Fprint(w, prompt); err != nil {
		return nil, err
	}
	buf := make([]uint16, 32768)
	var read uint32
	if err := windows.ReadConsole(h, &buf[0], uint32(len(buf)), &read, nil); err != nil {
		_, _ = fmt.Fprintln(w)
		return nil, err
	}
	_, _ = fmt.Fprintln(w)
	if read == 0 {
		return []byte{}, nil
	}
	s := windows.UTF16ToString(buf[:read])
	// Remove the line ending produced by Enter only; other whitespace and a
	// trailing CR typed as part of a password file are different entry points.
	s = strings.TrimRight(s, "\r\n")
	return []byte(s), nil
}
