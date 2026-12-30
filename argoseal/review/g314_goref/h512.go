// Independent Go reference for the G3.14 H512 canonical-v1.2 core formula.
//
// Research/KAT code only. This is not a production package, does not implement
// X-Wing/KEM or a full ARGSEAL4 envelope, and does not assign or freeze a
// production suite. All
// cryptographic operations come from Go's standard-library HMAC and SHA-512.
package main

import (
	"crypto/hmac"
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

// Final v1.2 label profile from g314_spec/h512_spec_v1_2.json:
//   - K_ak uses the new envelope/AK domain label L_H512V2_AK /v2;
//   - the four shared core KDF labels PADKEY/TAGKEY/PAD/TAG remain /v1.
//
// This is why K_pad/K_tag/Pad/C/T stay byte-identical to v1.1 for the same
// direct ctx while K_ak changes.
const (
	labelPadKey = "ARGSEAL4/h512/pad-key/v1\x00"
	labelTagKey = "ARGSEAL4/h512/tag-key/v1\x00"
	labelAK     = "ARGSEAL4/h512/ak-wrap-key/v2\x00"
	labelPad    = "ARGSEAL4/h512/pad/v1\x00"
	labelTag    = "ARGSEAL4/h512/xseed-tag/v1\x00"
)

var (
	// ErrInvalidLength reports a wrong byte length for a fixed-width input.
	ErrInvalidLength = errors.New("h512 v1.2 reference: invalid input length")
	// ErrTagMismatch reports a failed full-64-byte-tag comparison.
	ErrTagMismatch = errors.New("h512 v1.2 reference: tag mismatch")
)

// Keys are the v1.2 per-slot derived keys. KAK is Trunc32(HMAC-SHA512(...)).
type Keys struct {
	KRaw [64]byte
	KPad [64]byte
	KTag [64]byte
	KAK  [32]byte
}

// Result is the complete G3.14 T6 KAT core output for one input tuple.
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

// DeriveKeys implements canonical v1.2:
//
//	K_raw = ss1 || ss2
//	K_pad = HMAC-SHA512(K_raw, L_PADKEY || ctx)
//	K_tag = HMAC-SHA512(K_raw, L_TAGKEY || ctx)
//	K_ak  = Trunc32(HMAC-SHA512(K_raw, L_AK || ctx))
//
// The only formula change from v1.1 is K_ak: the first 32 bytes of the
// HMAC-SHA512 result replace the old HMAC-SHA256 output. ctx is the direct
// 34-byte core-KAT input; HBIND/X-Wing/header construction is out of scope.
func DeriveKeys(ss1, ss2, ctx []byte) (Keys, error) {
	var k Keys
	if len(ss1) != ssSize || len(ss2) != ssSize || len(ctx) != ctxSize {
		return k, ErrInvalidLength
	}
	copy(k.KRaw[:ssSize], ss1)
	copy(k.KRaw[ssSize:], ss2)
	k.KPad = hmacSHA512(k.KRaw[:], []byte(labelPadKey), ctx)
	k.KTag = hmacSHA512(k.KRaw[:], []byte(labelTagKey), ctx)
	ak64 := hmacSHA512(k.KRaw[:], []byte(labelAK), ctx)
	copy(k.KAK[:], ak64[:32])
	return k, nil
}

// Pad128 computes the two full HMAC-SHA512 blocks for counters 0 and 1, each
// encoded as unsigned 32-bit big-endian.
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

// ComputeTag computes the complete 64-byte tag.
func ComputeTag(kTag, ctx, nonce, c []byte) ([64]byte, error) {
	var out [64]byte
	if len(kTag) != 64 || len(ctx) != ctxSize || len(nonce) != nonceSize || len(c) != xSize {
		return out, ErrInvalidLength
	}
	return hmacSHA512(kTag, []byte(labelTag), ctx, nonce, c), nil
}

// VerifyTag checks a full 64-byte tag in constant time and does not decrypt C.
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

// SealX computes Pad, C=X xor Pad, T and K_in/K_out. It does not construct an
// AK, wrapped_ak, header_tag, ARGSEAL4 header or archive record.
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

// Open verifies the full 64-byte tag before deriving Pad or returning any X.
// Failure returns nil X and zero K_in/K_out values.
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
