package argoseal

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"fmt"
	"io"
	"runtime"
	"sync"
	"unicode/utf8"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/hkdf"
	"golang.org/x/crypto/sha3"
	"golang.org/x/text/unicode/norm"
)

const (
	maxPassphraseBytes     = 16384
	maxNormalizedPassBytes = 4096
	minNewPassphraseRunes  = 12
	maxKeyfileBytes        = 16 << 20
	romSize                = 4 << 20
	romBlockSize           = 64
	romBlocks              = romSize / romBlockSize
)

// zero overwrites b. It is used on the intermediate secret buffers we own;
// Go strings and copies made by the GC are outside this guarantee.
func zero(b []byte) {
	for i := range b {
		b[i] = 0
	}
	runtime.KeepAlive(b)
}

// normalizePassphrase validates UTF-8, applies NFC exactly once, enforces the
// byte limits and (for new encryption only) the 12-code-point minimum.
func normalizePassphrase(pass []byte, encrypting bool) ([]byte, error) {
	if len(pass) == 0 {
		return nil, fmt.Errorf("%w: passphrase is empty", ErrInvalidArgument)
	}
	if len(pass) > maxPassphraseBytes {
		return nil, fmt.Errorf("%w: passphrase exceeds %d bytes", ErrInvalidArgument, maxPassphraseBytes)
	}
	if !utf8.Valid(pass) {
		return nil, fmt.Errorf("%w: passphrase is not valid UTF-8", ErrInvalidArgument)
	}
	// Always copy: norm.NFC.Bytes may return the input slice unchanged when it
	// is already NFC, and callers wipe the normalized copy after derivation.
	// Wiping must never mutate the caller's passphrase buffer.
	normalized := append([]byte(nil), norm.NFC.Bytes(pass)...)
	if len(normalized) < 1 || len(normalized) > maxNormalizedPassBytes {
		return nil, fmt.Errorf("%w: normalized passphrase must be 1..%d bytes", ErrInvalidArgument, maxNormalizedPassBytes)
	}
	if encrypting && utf8.RuneCount(normalized) < minNewPassphraseRunes {
		return nil, fmt.Errorf("%w: new passphrase needs at least %d Unicode code points", ErrInvalidArgument, minNewPassphraseRunes)
	}
	return normalized, nil
}

// keyfileState validates the optional keyfile bytes. A nil slice means the
// keyfile is absent. A non-nil empty slice was explicitly supplied and is an
// error: it must never silently mean "absent".
func keyfileState(keyfile []byte) (present bool, err error) {
	if keyfile == nil {
		return false, nil
	}
	if len(keyfile) == 0 {
		return false, fmt.Errorf("%w: keyfile is empty", ErrInvalidArgument)
	}
	if len(keyfile) > maxKeyfileBytes {
		return false, fmt.Errorf("%w: keyfile exceeds %d bytes", ErrInvalidArgument, maxKeyfileBytes)
	}
	return true, nil
}

// romOnce publishes the public ROM after a single initialization. The array is
// never modified after publication and is never exposed outside this package.
var (
	romOnce sync.Once
	rom     [romSize]byte
)

func publicROM() *[romSize]byte {
	romOnce.Do(func() {
		shake := sha3.NewShake256()
		_, _ = shake.Write(labelROM)
		if _, err := io.ReadFull(shake, rom[:]); err != nil {
			// SHAKE256 never returns an error for an in-memory read. Keep the
			// invariant explicit rather than silently publishing a partial ROM.
			panic("argoseal: public ROM generation failed: " + err.Error())
		}
	})
	return &rom
}

// kdfTrace holds deterministic KDF outputs. Only tests and the self-test use
// the full trace; production code retains only the KEK.
type kdfTrace struct {
	P0  [64]byte
	P1  [64]byte
	A   [32]byte
	KEK [32]byte
}

func hmac512(key []byte, parts ...[]byte) [64]byte {
	m := hmac.New(sha512.New, key)
	for _, p := range parts {
		_, _ = m.Write(p)
	}
	var out [64]byte
	copy(out[:], m.Sum(nil))
	return out
}

// deriveKDF implements SPEC section 4. It calls argon2.IDKey exactly once.
// passNorm must already be NFC-normalized by normalizePassphrase.
func deriveKDF(passNorm []byte, keyfile []byte, keyfilePresent bool, kc [54]byte, salt [16]byte, p Params) (kdfTrace, error) {
	var tr kdfTrace
	if keyfilePresent != (keyfile != nil) || (keyfilePresent && len(keyfile) == 0) {
		return tr, fmt.Errorf("%w: inconsistent keyfile state", ErrInvalidArgument)
	}

	// KF = SHA-512(L_KF || BE64(len(keyfile)) || keyfile), only when present.
	var kf [64]byte
	var tail []byte
	if keyfilePresent {
		h := sha512.New()
		_, _ = h.Write(labelKF)
		var lenBuf [8]byte
		binary.BigEndian.PutUint64(lenBuf[:], uint64(len(keyfile)))
		_, _ = h.Write(lenBuf[:])
		_, _ = h.Write(keyfile)
		copy(kf[:], h.Sum(nil))
		tail = make([]byte, 0, 72)
		tail = append(tail, lenBuf[:]...)
		tail = append(tail, kf[:]...)
		defer func() {
			zero(tail)
			zero(kf[:])
		}()
	}

	// P0 = SHA-512(L_PRE || KCTX || flagByte || BE32(len(pw)) || pw || tail)
	var flag [1]byte
	if keyfilePresent {
		flag[0] = 0x01
	}
	h0 := sha512.New()
	_, _ = h0.Write(labelPre)
	_, _ = h0.Write(kc[:])
	_, _ = h0.Write(flag[:])
	var pwLen [4]byte
	binary.BigEndian.PutUint32(pwLen[:], uint32(len(passNorm)))
	_, _ = h0.Write(pwLen[:])
	_, _ = h0.Write(passNorm)
	_, _ = h0.Write(tail)
	copy(tr.P0[:], h0.Sum(nil))

	// T = for j in 0..rom_rounds-1: BE16(sel_j[0:2]) || ROM[idx*64:(idx+1)*64]
	rounds := int(p.ROMRounds)
	tBuf := make([]byte, 0, rounds*(2+romBlockSize))
	block := publicROM()
	var jBuf [4]byte
	for j := 0; j < rounds; j++ {
		binary.BigEndian.PutUint32(jBuf[:], uint32(j))
		sel := hmac512(tr.P0[:], labelRSel, kc[:], jBuf[:])
		tBuf = append(tBuf, sel[0], sel[1])
		idx := int(binary.BigEndian.Uint16(sel[0:2]))
		tBuf = append(tBuf, block[idx*romBlockSize:(idx+1)*romBlockSize]...)
		zero(sel[:])
	}
	var roundsBuf [4]byte
	binary.BigEndian.PutUint32(roundsBuf[:], uint32(rounds))
	tr.P1 = hmac512(tr.P0[:], labelRMix, kc[:], roundsBuf[:], tBuf)
	zero(tBuf)

	// Exactly one Argon2id invocation; parameter ranges were checked earlier.
	argonOut := argon2.IDKey(tr.P1[:], salt[:], p.Time, p.MemoryKiB, p.Threads, 32)
	copy(tr.A[:], argonOut)
	zero(argonOut)

	info := make([]byte, 0, len(labelKEK)+len(kc))
	info = append(info, labelKEK...)
	info = append(info, kc[:]...)
	rd := hkdf.New(sha256.New, tr.A[:], salt[:], info)
	if _, err := io.ReadFull(rd, tr.KEK[:]); err != nil {
		zero(info)
		return tr, fmt.Errorf("argoseal: HKDF expansion failed: %w", err)
	}
	zero(info)

	// Intermediate secret copies that are no longer needed. P0/P1/A/KEK stay in
	// the returned trace so the caller can use and then clear them.
	zero(pwLen[:])
	zero(roundsBuf[:])
	return tr, nil
}

// clearTrace wipes a trace after the caller is done with it.
func clearTrace(tr *kdfTrace) {
	if tr == nil {
		return
	}
	zero(tr.P0[:])
	zero(tr.P1[:])
	zero(tr.A[:])
	zero(tr.KEK[:])
}

// clearKEK wipes a KEK/DEK-sized buffer.
func clearKey(k *[32]byte) {
	zero(k[:])
}

// hkdfInfo is kept as a helper for tests that assert the exact HKDF info
// encoding (label || KCTX).
func hkdfInfo(kc [54]byte) []byte {
	out := make([]byte, 0, len(labelKEK)+len(kc))
	out = append(out, labelKEK...)
	out = append(out, kc[:]...)
	return out
}
