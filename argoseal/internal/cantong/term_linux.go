//go:build linux

package cantong

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"strings"

	"golang.org/x/sys/unix"
)

// readTerminalPassphrase reads one line from a Linux terminal with ECHO
// disabled. If stdin is not a terminal, IoctlGetTermios fails and it returns
// errNoTerminal without reading stdin, so redirected data is never consumed.
func readTerminalPassphrase(prompt string, w io.Writer) ([]byte, error) {
	fd := int(os.Stdin.Fd())
	oldTermios, err := unix.IoctlGetTermios(fd, unix.TCGETS)
	if err != nil {
		return nil, errNoTerminal
	}
	newTermios := *oldTermios
	newTermios.Lflag &^= unix.ECHO
	if err := unix.IoctlSetTermios(fd, unix.TCSETS, &newTermios); err != nil {
		return nil, errNoTerminal
	}
	defer func() { _ = unix.IoctlSetTermios(fd, unix.TCSETS, oldTermios) }()

	if _, err := fmt.Fprint(w, prompt); err != nil {
		return nil, err
	}
	line, readErr := bufio.NewReader(os.Stdin).ReadString('\n')
	_, _ = fmt.Fprintln(w)
	if readErr != nil && len(line) == 0 {
		return nil, readErr
	}
	line = strings.TrimSuffix(line, "\n")
	line = strings.TrimSuffix(line, "\r")
	return []byte(line), nil
}
