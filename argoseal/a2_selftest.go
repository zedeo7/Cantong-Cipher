package argoseal

import (
	"bytes"
	"errors"
	"fmt"
)

// Fixed A2 KDF vector constants from docs/vectors-a2.json. A2SelfTest repeats
// the expected values literally and derives only the left-hand side.
const (
	a2KatStableHFullHex = "189734d1ab98dec89c29abf0db3d5179db6be7f06bcc633a11ab1670b555bd02"
	a2KatStableKAEADHex = "5885904f7a6e08140952af30a168600e69950e4b238b5f9b27e410bbb7d9f90c"
	a2KatTensorHFullHex = "c81d4215e85f5a704ac646b9409596aa4f8b3c165021b931c5453e32b91be17e"
	a2KatTensorKAEADHex = "4a179c1e44cc3eb1e609f2f0753da370316bbe824c629932f52b25fb55e573e6"
)

func a2FixedAK() [32]byte {
	var ak [32]byte
	for i := range ak {
		ak[i] = byte(i)
	}
	return ak
}

func runA2KDFKAT() error {
	var prefix [16]byte
	for i := range prefix {
		prefix[i] = byte(0x10 + i)
	}
	ak := a2FixedAK()
	for _, tc := range []struct {
		name, hfull, kaead string
	}{
		{"A2-S", a2KatStableHFullHex, a2KatStableKAEADHex},
		{"A2-X", a2KatTensorHFullHex, a2KatTensorKAEADHex},
	} {
		hfull, err := katBytes(tc.hfull)
		if err != nil {
			return fmt.Errorf("A2 KDF KAT %s: %w", tc.name, err)
		}
		info := make([]byte, 0, len(a2LabelAEADKey)+len(hfull))
		info = append(info, a2LabelAEADKey...)
		info = append(info, hfull...)
		k := a2HKDF32(ak[:], prefix[:], info)
		zero(info)
		if !katEqual(k[:], tc.kaead) {
			zero(k[:])
			return fmt.Errorf("A2 KDF KAT %s: K_aead mismatch", tc.name)
		}
		zero(k[:])
	}
	return nil
}

// A2SelfTest checks the fixed A2 KDF constants, a tiny-parameter Vault
// round trip, A2-S/A2-X round trips, AEAD tampering and suite isolation using
// only in-memory data. It never accesses user files or the network.
func A2SelfTest() error {
	if err := runA2KDFKAT(); err != nil {
		return fmt.Errorf("A2 selftest: %w", err)
	}
	pass := []byte("ArgoSeal A2 selftest passphrase")
	vaultBytes, rec, err := CreateVault(pass, Params{MemoryKiB: 64, Time: 1, Threads: 1}, nil)
	if err != nil {
		return fmt.Errorf("A2 selftest: create vault: %w", err)
	}
	v, err := ParseVault(vaultBytes, pass, nil)
	if err != nil {
		return fmt.Errorf("A2 selftest: parse vault: %w", err)
	}
	defer v.Close()
	vr := v.Recipient()
	if vr == nil || !bytes.Equal(vr.PublicKey, rec.PublicKey) || vr.Hint != rec.Hint {
		return fmt.Errorf("A2 selftest: vault recipient mismatch")
	}
	if _, err := ParseVault(vaultBytes, []byte("this is the wrong A2 passphrase"), nil); !errors.Is(err, ErrAuthentication) {
		return fmt.Errorf("A2 selftest: wrong vault passphrase: %v", err)
	}
	plain := bytes.Repeat([]byte("A2 selftest payload 0123456789\n"), 128)
	var stable, tensor bytes.Buffer
	if _, err := A2Seal(&stable, bytes.NewReader(plain), []*RecipientPublic{rec}, &A2SealOptions{Codec: T1CodecAuto}); err != nil {
		return fmt.Errorf("A2 selftest: A2Seal: %w", err)
	}
	var out bytes.Buffer
	if _, err := A2Open(&out, bytes.NewReader(stable.Bytes()), v, nil); err != nil {
		return fmt.Errorf("A2 selftest: A2Open: %w", err)
	}
	if !bytes.Equal(out.Bytes(), plain) {
		return fmt.Errorf("A2 selftest: A2 plaintext mismatch")
	}
	if _, err := A2XSeal(&tensor, bytes.NewReader(plain), []*RecipientPublic{rec}, nil); err != nil {
		return fmt.Errorf("A2 selftest: A2XSeal: %w", err)
	}
	out.Reset()
	if _, err := A2XOpen(&out, bytes.NewReader(tensor.Bytes()), v, nil); err != nil {
		return fmt.Errorf("A2 selftest: A2XOpen: %w", err)
	}
	if !bytes.Equal(out.Bytes(), plain) {
		return fmt.Errorf("A2 selftest: A2X plaintext mismatch")
	}
	if _, err := A2Open(&out, bytes.NewReader(tensor.Bytes()), v, nil); !errors.Is(err, ErrUnsupported) {
		return fmt.Errorf("A2 selftest: A2Open accepted suite 5: %v", err)
	}
	if _, err := A2XOpen(&out, bytes.NewReader(stable.Bytes()), v, nil); !errors.Is(err, ErrUnsupported) {
		return fmt.Errorf("A2 selftest: A2XOpen accepted suite 4: %v", err)
	}
	headerLen := A2HeaderSize(1)
	bad := append([]byte(nil), stable.Bytes()...)
	bad[headerLen+8] ^= 0x01
	out.Reset()
	if _, err := A2Open(&out, bytes.NewReader(bad), v, nil); !errors.Is(err, ErrAuthentication) {
		return fmt.Errorf("A2 selftest: tampered A2 data: %v", err)
	}
	bad = append([]byte(nil), tensor.Bytes()...)
	bad[headerLen+8] ^= 0x01
	out.Reset()
	if _, err := A2XOpen(&out, bytes.NewReader(bad), v, nil); !errors.Is(err, ErrAuthentication) {
		return fmt.Errorf("A2 selftest: tampered A2-X data: %v", err)
	}
	return nil
}
