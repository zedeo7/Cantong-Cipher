package argoseal

import (
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"fmt"
	"io"
	"sync"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/hkdf"
	"golang.org/x/crypto/sha3"
)

// The T1 ROM is a separate public 4 MiB table from A1's. Its labels differ, so
// the two tables must never be shared.
var (
	t1ROMOnce sync.Once
	t1ROM     [romSize]byte
)

func t1PublicROM() *[romSize]byte {
	t1ROMOnce.Do(func() {
		shake := sha3.NewShake256()
		_, _ = shake.Write(t1LabelROM)
		if _, err := io.ReadFull(shake, t1ROM[:]); err != nil {
			panic("argoseal: T1 public ROM generation failed: " + err.Error())
		}
	})
	return &t1ROM
}

// t1KDFTrace holds deterministic KDF outputs for tests, KATs and the selftest.
// Production code keeps only the KEK and clears the trace afterwards.
type t1KDFTrace struct {
	P0  [64]byte
	P1  [64]byte
	A   [32]byte
	KEK [32]byte
	T   []byte
}

func clearT1Trace(tr *t1KDFTrace) {
	if tr == nil {
		return
	}
	zero(tr.P0[:])
	zero(tr.P1[:])
	zero(tr.A[:])
	zero(tr.KEK[:])
	zero(tr.T)
	tr.T = nil
}

// deriveT1KDF implements SPEC-T1 section 3 and calls argon2.IDKey exactly once.
// passNorm must already have been NFC-normalized by normalizePassphrase.
func deriveT1KDF(passNorm []byte, keyfile []byte, keyfilePresent bool, kc [54]byte, salt [16]byte, p Params) (t1KDFTrace, error) {
	var tr t1KDFTrace
	if keyfilePresent != (keyfile != nil) || (keyfilePresent && len(keyfile) == 0) {
		return tr, fmt.Errorf("%w: inconsistent keyfile state", ErrInvalidArgument)
	}

	var kf [64]byte
	var tail []byte
	if keyfilePresent {
		h := sha512.New()
		_, _ = h.Write(t1LabelKF)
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

	var flag [1]byte
	if keyfilePresent {
		flag[0] = 0x01
	}
	h0 := sha512.New()
	_, _ = h0.Write(t1LabelPre)
	_, _ = h0.Write(kc[:])
	_, _ = h0.Write(flag[:])
	var pwLen [4]byte
	binary.BigEndian.PutUint32(pwLen[:], uint32(len(passNorm)))
	_, _ = h0.Write(pwLen[:])
	_, _ = h0.Write(passNorm)
	_, _ = h0.Write(tail)
	copy(tr.P0[:], h0.Sum(nil))

	rounds := int(p.ROMRounds)
	tBuf := make([]byte, 0, rounds*(2+romBlockSize))
	block := t1PublicROM()
	var jBuf [4]byte
	for j := 0; j < rounds; j++ {
		binary.BigEndian.PutUint32(jBuf[:], uint32(j))
		sel := hmac512(tr.P0[:], t1LabelRSel, kc[:], jBuf[:])
		tBuf = append(tBuf, sel[0], sel[1])
		idx := int(binary.BigEndian.Uint16(sel[0:2]))
		tBuf = append(tBuf, block[idx*romBlockSize:(idx+1)*romBlockSize]...)
		zero(sel[:])
	}
	tr.T = tBuf
	var roundsBuf [4]byte
	binary.BigEndian.PutUint32(roundsBuf[:], uint32(rounds))
	tr.P1 = hmac512(tr.P0[:], t1LabelRMix, kc[:], roundsBuf[:], tBuf)

	argonOut := argon2.IDKey(tr.P1[:], salt[:], p.Time, p.MemoryKiB, p.Threads, 32)
	copy(tr.A[:], argonOut)
	zero(argonOut)

	info := make([]byte, 0, len(t1LabelKEK)+len(kc))
	info = append(info, t1LabelKEK...)
	info = append(info, kc[:]...)
	rd := hkdf.New(sha256.New, tr.A[:], salt[:], info)
	if _, err := io.ReadFull(rd, tr.KEK[:]); err != nil {
		zero(info)
		return tr, fmt.Errorf("argoseal: T1 HKDF expansion failed: %w", err)
	}
	zero(info)
	zero(pwLen[:])
	zero(roundsBuf[:])
	return tr, nil
}
