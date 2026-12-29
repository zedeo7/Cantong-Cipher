package argoseal

// T64-2 / TEM-512 is the EXPERIMENTAL suite-5 tensor transform from
// docs/SPEC-A2.md §5, candidate revision rev.1 (public C20c constant masks).
// It is not an AEAD, has no nonce or tweak, and must only be
// used *inside* the outer authenticated record layer. Nothing here is a claim
// that the construction is secure. The unexported cipher type is consumed by
// the A2 core; the T64V2* functions at the bottom are validation hooks for the
// standalone G0-G2 lab (cmd/t64lab), not a production API.

import (
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"io"
	"math/bits"

	"golang.org/x/crypto/hkdf"
	"golang.org/x/crypto/sha3"
)

const (
	t64v2BlockSize = 64
	t64v2LabelIn   = "ARGSEAL3/tensor64-v2/key-in/v1\x00"
	t64v2LabelOut  = "ARGSEAL3/tensor64-v2/key-out/v1\x00"
	// t64v2PermConstDomain is the exact SHAKE256 input for the rev.1 public
	// permutation constants: ASCII label followed by one 0x00 byte.
	t64v2PermConstDomain = "ARGSEAL3/tensor64-v2/perm-const/v1\x00"
)

// t64v2Params is P = BE16(5)||BE16(2)||BE16(1)||BE16(1) from SPEC-A2 §3 step 6.
var t64v2Params = [8]byte{0x00, 0x05, 0x00, 0x02, 0x00, 0x01, 0x00, 0x01}

// t64v2RC0 and t64v2RC1 are the rev.1 public round-constant masks for the
// wrapped public permutation C20c, generated as
//
//	SHAKE256("ARGSEAL3/tensor64-v2/perm-const/v1" || 0x00, 128) = RC0 || RC1.
//
// They are public constants and contain no secret material.
var (
	t64v2RC0 [64]byte
	t64v2RC1 [64]byte
)

// t64v2Cipher holds only the two 64-byte whitening keys. The public part of the
// permutation (C20 and Λ_tensor) is key-independent and lives in package-level
// code/tables; no secret is ever used as a table index.
type t64v2Cipher struct {
	kIn  [64]byte
	kOut [64]byte
}

// newT64V2Cipher derives K_in and K_out per SPEC-A2 §3 step 6 and §5.2:
//
//	K_in  = HKDF-SHA-512(IKM=AK, salt=H_full, info=labelIn  || P, 64)
//	K_out = HKDF-SHA-512(IKM=AK, salt=H_full, info=labelOut || P, 64)
//
// ak and headerHash may be any 32-byte values, including all-zero; the caller is
// responsible for supplying the real Archive Key and SHA-256 of the full Header.
func newT64V2Cipher(ak [32]byte, headerHash [32]byte) (*t64v2Cipher, error) {
	c := new(t64v2Cipher)
	if err := t64v2DeriveKey(&c.kIn, &ak, &headerHash, t64v2LabelIn); err != nil {
		c.clear()
		return nil, err
	}
	if err := t64v2DeriveKey(&c.kOut, &ak, &headerHash, t64v2LabelOut); err != nil {
		c.clear()
		return nil, err
	}
	return c, nil
}

// t64v2DeriveKey implements HKDF-SHA-512(IKM=ak, salt=headerHash, info=label||P, L=64).
func t64v2DeriveKey(dst *[64]byte, ak, headerHash *[32]byte, label string) error {
	info := make([]byte, 0, len(label)+len(t64v2Params))
	info = append(info, label...)
	info = append(info, t64v2Params[:]...)
	r := hkdf.New(sha512.New, ak[:], headerHash[:], info)
	n, err := io.ReadFull(r, dst[:])
	if err != nil {
		return errors.New("argoseal: T64-2 HKDF-SHA-512 key derivation failed: " + err.Error())
	}
	if n != len(dst) {
		return errors.New("argoseal: T64-2 HKDF-SHA-512 returned a short key")
	}
	return nil
}

// clear erases the two whitening keys. It is safe to call more than once.
func (c *t64v2Cipher) clear() {
	for i := range c.kIn {
		c.kIn[i] = 0
		c.kOut[i] = 0
	}
}

// forwardFrame returns a freshly allocated slice containing frame with every
// complete 64-byte block transformed by T64-2_Enc and the 1..63-byte tail copied
// verbatim. frame is never modified or aliased by the result. An empty frame
// yields an empty (new) slice.
func (c *t64v2Cipher) forwardFrame(frame []byte) []byte {
	out := make([]byte, len(frame))
	copy(out, frame)
	for off := 0; off+t64v2BlockSize <= len(frame); off += t64v2BlockSize {
		t64v2EncryptBlock(&c.kIn, &c.kOut, out[off:off+t64v2BlockSize], out[off:off+t64v2BlockSize])
	}
	return out
}

// inverseFrame returns a freshly allocated slice containing frame with every
// complete 64-byte block transformed by T64-2_Dec and the 1..63-byte tail copied
// verbatim. frame is never modified or aliased by the result.
func (c *t64v2Cipher) inverseFrame(frame []byte) []byte {
	out := make([]byte, len(frame))
	copy(out, frame)
	for off := 0; off+t64v2BlockSize <= len(frame); off += t64v2BlockSize {
		t64v2DecryptBlock(&c.kIn, &c.kOut, out[off:off+t64v2BlockSize], out[off:off+t64v2BlockSize])
	}
	return out
}

// t64v2EncryptBlock computes P_T(src xor K_in) xor K_out into dst. src and dst
// may be the same 64-byte slice; src is read completely before dst is written.
func t64v2EncryptBlock(kIn, kOut *[64]byte, dst, src []byte) {
	var b [64]byte
	for i := 0; i < 64; i++ {
		b[i] = src[i] ^ kIn[i]
	}
	t64v2C20cInPlace(&b)
	t64v2LambdaInPlace(&b)
	t64v2C20cInPlace(&b)
	for i := 0; i < 64; i++ {
		dst[i] = b[i] ^ kOut[i]
	}
}

// t64v2DecryptBlock computes P_T^{-1}(src xor K_out) xor K_in into dst.
func t64v2DecryptBlock(kIn, kOut *[64]byte, dst, src []byte) {
	var b [64]byte
	for i := 0; i < 64; i++ {
		b[i] = src[i] ^ kOut[i]
	}
	t64v2C20cInPlaceInv(&b)
	t64v2LambdaInPlaceInv(&b)
	t64v2C20cInPlaceInv(&b)
	for i := 0; i < 64; i++ {
		dst[i] = b[i] ^ kIn[i]
	}
}

// t64v2QR is the ChaCha QuarterRound from SPEC-A2 §5.1, with all additions mod
// 2^32 and fixed rotations 16, 12, 8, 7. There is no key, counter or constant
// input in C20.
func t64v2QR(a, b, c, d uint32) (uint32, uint32, uint32, uint32) {
	a += b
	d ^= a
	d = bits.RotateLeft32(d, 16)
	c += d
	b ^= c
	b = bits.RotateLeft32(b, 12)
	a += b
	d ^= a
	d = bits.RotateLeft32(d, 8)
	c += d
	b ^= c
	b = bits.RotateLeft32(b, 7)
	return a, b, c, d
}

// t64v2QRInv is the exact inverse of t64v2QR: operations undone in reverse
// order, with rotate-right in place of rotate-left.
func t64v2QRInv(a, b, c, d uint32) (uint32, uint32, uint32, uint32) {
	b = bits.RotateLeft32(b, -7)
	b ^= c
	c -= d
	d = bits.RotateLeft32(d, -8)
	d ^= a
	a -= b
	b = bits.RotateLeft32(b, -12)
	b ^= c
	c -= d
	d = bits.RotateLeft32(d, -16)
	d ^= a
	a -= b
	return a, b, c, d
}

// t64v2C20InPlace applies the raw 20-round ChaCha permutation to the 64-byte
// state: 10 double rounds, columns then diagonals, no feed-forward addition and
// no constant/key/counter injection. Words are decoded little-endian.
func t64v2C20InPlace(b *[64]byte) {
	var x [16]uint32
	for i := 0; i < 16; i++ {
		x[i] = binary.LittleEndian.Uint32(b[4*i:])
	}
	for r := 0; r < 10; r++ {
		// Column round: (0,4,8,12), (1,5,9,13), (2,6,10,14), (3,7,11,15).
		for i := 0; i < 4; i++ {
			x[i], x[i+4], x[i+8], x[i+12] = t64v2QR(x[i], x[i+4], x[i+8], x[i+12])
		}
		// Diagonal round: (0,5,10,15), (1,6,11,12), (2,7,8,13), (3,4,9,14).
		for i := 0; i < 4; i++ {
			a := i
			bb := 4 + ((i + 1) & 3)
			cc := 8 + ((i + 2) & 3)
			dd := 12 + ((i + 3) & 3)
			x[a], x[bb], x[cc], x[dd] = t64v2QR(x[a], x[bb], x[cc], x[dd])
		}
	}
	for i := 0; i < 16; i++ {
		binary.LittleEndian.PutUint32(b[4*i:], x[i])
	}
}

// t64v2C20InPlaceInv reverses t64v2C20InPlace. Each double round is undone
// diagonal round first, then column round, with the inverse QuarterRound.
func t64v2C20InPlaceInv(b *[64]byte) {
	var x [16]uint32
	for i := 0; i < 16; i++ {
		x[i] = binary.LittleEndian.Uint32(b[4*i:])
	}
	for r := 0; r < 10; r++ {
		for i := 0; i < 4; i++ {
			a := i
			bb := 4 + ((i + 1) & 3)
			cc := 8 + ((i + 2) & 3)
			dd := 12 + ((i + 3) & 3)
			x[a], x[bb], x[cc], x[dd] = t64v2QRInv(x[a], x[bb], x[cc], x[dd])
		}
		for i := 0; i < 4; i++ {
			x[i], x[i+4], x[i+8], x[i+12] = t64v2QRInv(x[i], x[i+4], x[i+8], x[i+12])
		}
	}
	for i := 0; i < 16; i++ {
		binary.LittleEndian.PutUint32(b[4*i:], x[i])
	}
}

// GF(2^8) with AES polynomial x^8+x^4+x^3+x+1 (0x1B). Multiplication by the
// fixed AES MixColumns coefficients is precomputed in public tables; the table
// index is state data, never key material.
var (
	t64v2M     = [4][4]byte{{2, 3, 1, 1}, {1, 2, 3, 1}, {1, 1, 2, 3}, {3, 1, 1, 2}}
	t64v2MInv  = [4][4]byte{{14, 11, 13, 9}, {9, 14, 11, 13}, {13, 9, 14, 11}, {11, 13, 9, 14}}
	t64v2MulM2 [4][256]byte
	t64v2MulI  [4][256]byte
)

// t64v2GFMulSlow is the textbook Russian-peasant GF(2^8) multiplication modulo
// 0x11B. It is used only to build the public tables and by tests.
func t64v2GFMulSlow(a, b byte) byte {
	var p byte
	for i := 0; i < 8; i++ {
		if b&1 != 0 {
			p ^= a
		}
		hi := a & 0x80
		a <<= 1
		if hi != 0 {
			a ^= 0x1b
		}
		b >>= 1
	}
	return p
}

func init() {
	// rev.1 public permutation constants from SHAKE256. The domain string
	// already ends in the NUL byte required by the specification.
	shake := sha3.NewShake256()
	if _, err := shake.Write([]byte(t64v2PermConstDomain)); err != nil {
		panic("argoseal: T64-2 SHAKE256 constant generation failed: " + err.Error())
	}
	var rc [128]byte
	if _, err := io.ReadFull(shake, rc[:]); err != nil {
		panic("argoseal: T64-2 SHAKE256 constant generation failed: " + err.Error())
	}
	copy(t64v2RC0[:], rc[:64])
	copy(t64v2RC1[:], rc[64:128])

	// M and M^{-1} are circulant: entry (i,j) depends only on (j-i) mod 4.
	for k := 0; k < 4; k++ {
		cm := t64v2M[0][k]
		ci := t64v2MInv[0][k]
		for v := 0; v < 256; v++ {
			t64v2MulM2[k][v] = t64v2GFMulSlow(byte(v), cm)
			t64v2MulI[k][v] = t64v2GFMulSlow(byte(v), ci)
		}
	}
}

// t64v2ModeIndex returns the flat index 16*i+4*j+k of element n of the line
// indexed by line for the given tensor mode. line encodes the two fixed
// coordinates (for mode 0: 4*j+k; for mode 1: 4*i+k; for mode 2: 4*i+j).
func t64v2ModeIndex(mode, line, n int) int {
	switch mode {
	case 0: // vary i, fix j,k
		return 16*n + 4*(line>>2) + (line & 3)
	case 1: // vary j, fix i,k
		return 16*(line>>2) + 4*n + (line & 3)
	default: // vary k, fix i,j
		return 16*(line>>2) + 4*(line&3) + n
	}
}

// t64v2C20cInPlace applies the rev.1 wrapped public permutation
//
//	C20c(X) = C20(X xor RC0) xor RC1.
//
// C20 itself is unchanged: raw 20-round ChaCha permutation, no constants.
func t64v2C20cInPlace(b *[64]byte) {
	for i := 0; i < 64; i++ {
		b[i] ^= t64v2RC0[i]
	}
	t64v2C20InPlace(b)
	for i := 0; i < 64; i++ {
		b[i] ^= t64v2RC1[i]
	}
}

// t64v2C20cInPlaceInv applies C20c^{-1}(Y) = C20^{-1}(Y xor RC1) xor RC0.
func t64v2C20cInPlaceInv(b *[64]byte) {
	for i := 0; i < 64; i++ {
		b[i] ^= t64v2RC1[i]
	}
	t64v2C20InPlaceInv(b)
	for i := 0; i < 64; i++ {
		b[i] ^= t64v2RC0[i]
	}
}

// t64v2MDSInPlace applies, in order, the AES MDS matrix along tensor modes 0, 1
// and 2 of the 4x4x4 state (flat index 16*i+4*j+k). If inverse is true it
// applies M^{-1} along modes 2, 1 and 0 instead (the exact reverse order).
// Each mode mixes four bytes of a line: Y_i = xor_j M[i][j]*X_j. Lines of one
// mode are disjoint, so each mode can be applied in place.
func t64v2MDSInPlace(b *[64]byte, inverse bool) {
	modes := [3]int{0, 1, 2}
	if inverse {
		modes = [3]int{2, 1, 0}
	}
	out := *b
	for _, mode := range modes {
		for line := 0; line < 16; line++ {
			var x [4]byte
			for n := 0; n < 4; n++ {
				x[n] = out[t64v2ModeIndex(mode, line, n)]
			}
			for row := 0; row < 4; row++ {
				var acc byte
				for col := 0; col < 4; col++ {
					coeff := (col - row) & 3
					if inverse {
						acc ^= t64v2MulI[coeff][x[col]]
					} else {
						acc ^= t64v2MulM2[coeff][x[col]]
					}
				}
				out[t64v2ModeIndex(mode, line, row)] = acc
			}
		}
	}
	*b = out
}

// t64v2Sigma applies Y[sigma(n)] = X[n] with sigma(n) = (5n+17) mod 64.
func t64v2Sigma(b *[64]byte) {
	var out [64]byte
	for n := 0; n < 64; n++ {
		out[(5*n+17)&63] = b[n]
	}
	*b = out
}

// t64v2SigmaInv applies the inverse coordinate permutation X[n] = Y[sigma(n)].
func t64v2SigmaInv(b *[64]byte) {
	var out [64]byte
	for n := 0; n < 64; n++ {
		out[n] = b[(5*n+17)&63]
	}
	*b = out
}

// t64v2LambdaInPlace applies Λ_tensor = sigma after modes 0,1,2 MDS.
func t64v2LambdaInPlace(b *[64]byte) {
	t64v2MDSInPlace(b, false)
	t64v2Sigma(b)
}

// t64v2LambdaInPlaceInv applies Λ_tensor^{-1} = inverse sigma then inverse MDS
// along modes 2,1,0.
func t64v2LambdaInPlaceInv(b *[64]byte) {
	t64v2SigmaInv(b)
	t64v2MDSInPlace(b, true)
}

// ---------------------------------------------------------------------------
// Experimental validation hooks (for cmd/t64lab and tests only).
//
// These exported names exist because SPEC-A2 §7.1 requires test hooks for
// G0-G3. They are not stable API and do not turn T64-2 into an AEAD.
// ---------------------------------------------------------------------------

// T64V2C20 is a test hook exposing C20 on a 64-byte value.
func T64V2C20(x [64]byte) [64]byte {
	t64v2C20InPlace(&x)
	return x
}

// T64V2C20Inverse is a test hook exposing C20^{-1}.
func T64V2C20Inverse(x [64]byte) [64]byte {
	t64v2C20InPlaceInv(&x)
	return x
}

// T64V2Lambda is a test hook exposing Λ_tensor.
func T64V2Lambda(x [64]byte) [64]byte {
	t64v2LambdaInPlace(&x)
	return x
}

// T64V2LambdaInverse is a test hook exposing Λ_tensor^{-1}.
func T64V2LambdaInverse(x [64]byte) [64]byte {
	t64v2LambdaInPlaceInv(&x)
	return x
}

// T64V2C20c is a test hook exposing the rev.1 wrapped public permutation
// C20c(X) = C20(X xor RC0) xor RC1.
func T64V2C20c(x [64]byte) [64]byte {
	t64v2C20cInPlace(&x)
	return x
}

// T64V2C20cInverse is a test hook exposing C20c^{-1}.
func T64V2C20cInverse(x [64]byte) [64]byte {
	t64v2C20cInPlaceInv(&x)
	return x
}

// T64V2PublicPermutation is a test hook exposing the rev.1 public permutation
// P_T = C20c(Λ_tensor(C20c(X))).
func T64V2PublicPermutation(x [64]byte) [64]byte {
	t64v2C20cInPlace(&x)
	t64v2LambdaInPlace(&x)
	t64v2C20cInPlace(&x)
	return x
}

// T64V2PublicPermutationInverse is a test hook exposing P_T^{-1}.
func T64V2PublicPermutationInverse(x [64]byte) [64]byte {
	t64v2C20cInPlaceInv(&x)
	t64v2LambdaInPlaceInv(&x)
	t64v2C20cInPlaceInv(&x)
	return x
}

// T64V2Lab is an EXPERIMENTAL validation handle for the standalone G0-G2 lab.
// It aborts rather than being usable as a data-protection API; it is merely the
// same TEM-512 primitive with exported methods so cmd/t64lab can exercise it.
type T64V2Lab struct {
	c *t64v2Cipher
}

// NewT64V2Lab constructs a validation handle from a 32-byte AK and 32-byte
// H_full, using the exact production key derivation.
func NewT64V2Lab(ak [32]byte, headerHash [32]byte) (*T64V2Lab, error) {
	c, err := newT64V2Cipher(ak, headerHash)
	if err != nil {
		return nil, err
	}
	return &T64V2Lab{c: c}, nil
}

// Keys returns copies of K_in and K_out for KAT cross-checks.
func (l *T64V2Lab) Keys() (kIn, kOut [64]byte) {
	return l.c.kIn, l.c.kOut
}

// ForwardFrame applies the frame transform and returns a new slice.
func (l *T64V2Lab) ForwardFrame(frame []byte) []byte { return l.c.forwardFrame(frame) }

// InverseFrame applies the inverse frame transform and returns a new slice.
func (l *T64V2Lab) InverseFrame(frame []byte) []byte { return l.c.inverseFrame(frame) }

// Clear erases the derived keys.
func (l *T64V2Lab) Clear() { l.c.clear() }
