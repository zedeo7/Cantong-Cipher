// Package main's h512.go is an independent, deliberately small Go reference
// implementation of the G3.11 H512 canonical-v1 core formulas for G3.12 T6.
//
// This is research/KAT code only. It is not a production package, does not
// implement a full ARGSEAL4 envelope, does not use X-Wing/KEM code, and does not
// freeze suite 6. It uses only Go's standard-library HMAC and SHA-2 packages.
package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"errors"
)

const (
	ssSize    = 32
	ctxSize   = 34
	nonceSize = 24
	xSize     = 128
)

// H512 canonical-v1 domain labels from G3.11_H512_ENVELOPE.md §1.1. Each is
// ASCII and includes its terminating NUL; the NUL is part of every HMAC input.
const (
	labelPadKey = "ARGSEAL4/h512/pad-key/v1\x00"
	labelTagKey = "ARGSEAL4/h512/tag-key/v1\x00"
	labelAK     = "ARGSEAL4/h512/ak-wrap-key/v1\x00"
	labelPad    = "ARGSEAL4/h512/pad/v1\x00"
	labelTag    = "ARGSEAL4/h512/xseed-tag/v1\x00"
)

var (
	// ErrInvalidLength reports a wrong byte length for a fixed-width input.
	ErrInvalidLength = errors.New("h512 reference: invalid input length")
	// ErrTagMismatch reports a failed complete-64-byte tag comparison.
	ErrTagMismatch = errors.New("h512 reference: tag mismatch")
)

// Keys are the H512 per-recipient derived keys. KRaw is ss1||ss2.
type Keys struct {
	KRaw [64]byte
	KPad [64]byte
	KTag [64]byte
	KAK  [32]byte
}

// Result is the complete G3.12 T6 KAT core output for one input tuple.
type Result struct {
	Keys Keys
	Pad  [128]byte
	C    [128]byte
	T    [64]byte
	KIn  [64]byte
	KOut [64]byte
}

func hmacSHA512(key []byte, parts ...[]byte) [64]byte {
	m := hmac.New(sha512.New, key)
	for _, p := range parts {
		_, _ = m.Write(p)
	}
	var out [64]byte
	copy(out[:], m.Sum(nil))
	return out
}

func hmacSHA256(key []byte, parts ...[]byte) [32]byte {
	m := hmac.New(sha256.New, key)
	for _, p := range parts {
		_, _ = m.Write(p)
	}
	var out [32]byte
	copy(out[:], m.Sum(nil))
	return out
}

// DeriveKeys implements:
//
//	K_raw = ss1 || ss2
//	K_pad = HMAC-SHA512(K_raw, L_PADKEY || ctx)
//	K_tag = HMAC-SHA512(K_raw, L_TAGKEY || ctx)
//	K_ak  = HMAC-SHA256(K_raw, L_AK     || ctx)
//
// ctx is the already-built 34-byte context (HBIND||BE16(slot_index)); constructing
// HBIND/header fields and X-Wing encapsulations is outside this reference.
func DeriveKeys(ss1, ss2, ctx []byte) (Keys, error) {
	var k Keys
	if len(ss1) != ssSize || len(ss2) != ssSize || len(ctx) != ctxSize {
		return k, ErrInvalidLength
	}
	copy(k.KRaw[:ssSize], ss1)
	copy(k.KRaw[ssSize:], ss2)
	k.KPad = hmacSHA512(k.KRaw[:], []byte(labelPadKey), ctx)
	k.KTag = hmacSHA512(k.KRaw[:], []byte(labelTagKey), ctx)
	k.KAK = hmacSHA256(k.KRaw[:], []byte(labelAK), ctx)
	return k, nil
}

// Pad128 implements the two full HMAC-SHA512 blocks:
//
//	Pad = HMAC-SHA512(K_pad, L_PAD || ctx || nonce || BE32(0))
//	    || HMAC-SHA512(K_pad, L_PAD || ctx || nonce || BE32(1))
//
// The counter is an unsigned 32-bit big-endian integer.
func Pad128(kPad, ctx, nonce []byte) ([128]byte, error) {
	var out [128]byte
	if len(kPad) != 64 || len(ctx) != ctxSize || len(nonce) != nonceSize {
		return out, ErrInvalidLength
	}
	var counter [4]byte
	for i := uint32(0); i < 2; i++ {
		binary.BigEndian.PutUint32(counter[:], i)
		block := hmacSHA512(kPad, []byte(labelPad), ctx, nonce, counter[:])
		copy(out[int(i)*64:int(i+1)*64], block[:])
	}
	return out, nil
}

// ComputeTag implements the full, untruncated 64-byte tag:
//
//	T = HMAC-SHA512(K_tag, L_TAG || ctx || nonce || C)
func ComputeTag(kTag, ctx, nonce, c []byte) ([64]byte, error) {
	var out [64]byte
	if len(kTag) != 64 || len(ctx) != ctxSize || len(nonce) != nonceSize || len(c) != xSize {
		return out, ErrInvalidLength
	}
	return hmacSHA512(kTag, []byte(labelTag), ctx, nonce, c), nil
}

// VerifyTag checks a full 64-byte tag in constant time. It does not decrypt C.
func VerifyTag(kTag, ctx, nonce, c, tag []byte) bool {
	if len(tag) != 64 {
		return false
	}
	expected, err := ComputeTag(kTag, ctx, nonce, c)
	if err != nil {
		return false
	}
	return hmac.Equal(expected[:], tag)
}

// SealX computes Pad, C=X xor Pad, T and the K_in/K_out projections. It does
// not derive or return an AK, does not wrap an AK and does not construct an
// ARGSEAL4 header or archive records.
func SealX(ss1, ss2, ctx, nonce, x []byte) (Result, error) {
	var r Result
	if len(x) != xSize {
		return r, ErrInvalidLength
	}
	keys, err := DeriveKeys(ss1, ss2, ctx)
	if err != nil {
		return r, err
	}
	pad, err := Pad128(keys.KPad[:], ctx, nonce)
	if err != nil {
		return r, err
	}
	r.Keys = keys
	r.Pad = pad
	for i := 0; i < xSize; i++ {
		r.C[i] = x[i] ^ pad[i]
	}
	r.T, err = ComputeTag(keys.KTag[:], ctx, nonce, r.C[:])
	if err != nil {
		return Result{}, err
	}
	copy(r.KIn[:], x[:64])
	copy(r.KOut[:], x[64:])
	return r, nil
}

// Open verifies the full 64-byte tag and only then recovers X=C xor Pad. On any
// failure it returns no plaintext X and zero K_in/K_out values.
func Open(ss1, ss2, ctx, nonce, c, tag []byte) (x []byte, kIn, kOut [64]byte, err error) {
	if len(c) != xSize || len(tag) != 64 {
		return nil, kIn, kOut, ErrInvalidLength
	}
	keys, err := DeriveKeys(ss1, ss2, ctx)
	if err != nil {
		return nil, kIn, kOut, err
	}
	if !VerifyTag(keys.KTag[:], ctx, nonce, c, tag) {
		return nil, kIn, kOut, ErrTagMismatch
	}
	pad, err := Pad128(keys.KPad[:], ctx, nonce)
	if err != nil {
		return nil, kIn, kOut, err
	}
	x = make([]byte, xSize)
	for i := range x {
		x[i] = c[i] ^ pad[i]
	}
	copy(kIn[:], x[:64])
	copy(kOut[:], x[64:])
	return x, kIn, kOut, nil
}
