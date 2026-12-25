package argoseal

import (
	"bytes"
	"errors"
	"fmt"
)

// selftestParams uses the fast KAT cost parameters. They are deliberately much
// cheaper than the CLI default so self-test stays interactive.
func selftestParams() Params {
	return Params{MemoryKiB: 64, Time: 1, Threads: 1, ROMRounds: 8}
}

func selftestRoundTrip(pass, keyfile, plain []byte) ([]byte, *Header, error) {
	var sealed bytes.Buffer
	h, err := Seal(&sealed, bytes.NewReader(plain), pass, keyfile, &SealOptions{Params: selftestParams()})
	if err != nil {
		return nil, nil, err
	}
	var opened bytes.Buffer
	oh, err := Open(&opened, bytes.NewReader(sealed.Bytes()), pass, keyfile, nil)
	if err != nil {
		return nil, nil, err
	}
	if !bytes.Equal(opened.Bytes(), plain) {
		return nil, nil, fmt.Errorf("round-trip plaintext mismatch")
	}
	if oh.PayloadKind != KindOpaque {
		return nil, nil, fmt.Errorf("round-trip payload_kind = %d, want %d", oh.PayloadKind, KindOpaque)
	}
	return sealed.Bytes(), h, nil
}

// SelfTest exercises the frozen KDF vector, streaming round trips at empty,
// short and multi-block sizes, and representative Header/data/Footer tampering
// plus a wrong passphrase. It uses only in-memory buffers and no user files or
// network resources.
func SelfTest() error {
	if err := runKAT(); err != nil {
		return fmt.Errorf("selftest: %w", err)
	}

	pass := []byte("ArgoSeal selftest passphrase")
	keyfile := []byte("ArgoSeal selftest keyfile")
	for _, size := range []int{0, 1, 17, 2*ChunkSize + 777} {
		plain := make([]byte, size)
		for i := range plain {
			plain[i] = byte((i*131 + 17) & 0xff)
		}
		if _, _, err := selftestRoundTrip(pass, keyfile, plain); err != nil {
			return fmt.Errorf("selftest: round trip of %d bytes: %w", size, err)
		}
	}

	// Use a multi-block archive for the tamper checks.
	plain := make([]byte, 2*ChunkSize+13)
	for i := range plain {
		plain[i] = byte((i*29 + 7) & 0xff)
	}
	archive, _, err := selftestRoundTrip(pass, keyfile, plain)
	if err != nil {
		return fmt.Errorf("selftest: baseline archive: %w", err)
	}

	tamperCases := []struct {
		name       string
		offsetFrom int // if negative: relative to end
	}{
		{"header salt", 38},
		{"header tag", HeaderSize - 1},
		{"data ciphertext", HeaderSize + recordHeaderSize},
		{"footer tag", -1},
	}
	for _, tc := range tamperCases {
		bad := append([]byte(nil), archive...)
		off := tc.offsetFrom
		if off < 0 {
			off = len(bad) + off
		}
		bad[off] ^= 0x01
		var out bytes.Buffer
		_, err := Open(&out, bytes.NewReader(bad), pass, keyfile, nil)
		if !errors.Is(err, ErrAuthentication) {
			return fmt.Errorf("selftest: %s tamper: got %v, want ErrAuthentication", tc.name, err)
		}
	}
	var out bytes.Buffer
	if _, err := Open(&out, bytes.NewReader(archive), []byte("this is the wrong passphrase"), keyfile, nil); !errors.Is(err, ErrAuthentication) {
		return fmt.Errorf("selftest: wrong passphrase: got %v, want ErrAuthentication", err)
	}
	if _, err := Open(&out, bytes.NewReader(archive), pass, nil, nil); !errors.Is(err, ErrAuthentication) {
		return fmt.Errorf("selftest: missing keyfile: got %v, want ErrAuthentication", err)
	}
	return nil
}
