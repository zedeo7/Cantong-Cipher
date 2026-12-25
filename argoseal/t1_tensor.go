package argoseal

// T64-1 is the experimental 64-byte keyed permutation used only by the
// optional, non-default T1X (suite 3) transform. It is not AES, AEAD, a MAC, a
// KDF, a PRF or a hash, and its use is confined to the T1X tensor layer.
//
// SECURITY NOTE: this implementation uses direct AES S-box and inverse S-box
// lookups. Those lookups are data dependent and can leak through caches and
// timing. T1X/T64-1 makes no side-channel resistance claim. The design is not
// intended for non-research use without a constant-time reimplementation and
// independent review.

import (
	"crypto/sha256"
	"fmt"
	"io"
	"runtime"

	"golang.org/x/crypto/hkdf"
	"golang.org/x/crypto/sha3"
)

const (
	t64TensorBlockSize     = 64
	t64TensorRounds        = 16
	t64TensorKeySize       = 32
	t64TensorOKMSize       = 18 * t64TensorBlockSize              // K_pre, K_0..K_15, K_post
	t64TensorConstantsSize = t64TensorRounds * t64TensorBlockSize // 1024
)

// The trailing NUL is part of every T64-1 domain-separation label.
const (
	t64TensorLabelKey       = "ARGSEAL2/tensor64/key/v1\x00"
	t64TensorLabelRK        = "ARGSEAL2/tensor64/round-keys/v1\x00"
	t64TensorLabelConstants = "ARGSEAL2/tensor64/round-constants/v1\x00"
)

// t64TensorParams is P = BE16(3) || BE16(1) || BE16(16) || BE16(1):
// suite_id, transform_id, R and tensor_profile_version.
var t64TensorParams = [8]byte{0x00, 0x03, 0x00, 0x01, 0x00, 0x10, 0x00, 0x01}

// t64Cipher holds the expanded T64-1 key material for one archive.
type t64Cipher struct {
	pre      [t64TensorBlockSize]byte
	post     [t64TensorBlockSize]byte
	roundKey [t64TensorRounds][t64TensorBlockSize]byte // K_r XOR C_r
}

// t64TensorZero overwrites b. It is only a best-effort wipe of buffers owned by
// this file; copies made by the caller, the runtime or the garbage collector
// are outside its guarantee.
func t64TensorZero(b []byte) {
	for i := range b {
		b[i] = 0
	}
	runtime.KeepAlive(b)
}

// t64TensorInfo returns label || P. The label already includes its trailing
// NUL. The returned slice is freshly allocated and can be wiped by the caller.
func t64TensorInfo(label string) []byte {
	info := make([]byte, 0, len(label)+len(t64TensorParams))
	info = append(info, label...)
	info = append(info, t64TensorParams[:]...)
	return info
}

// t64TensorDeriveTK implements
//
//	TK = HKDF-SHA256(IKM=DEK, salt=H, info=L2_T64_KEY || P, L=32).
//
// It performs RFC 5869 Extract followed by Expand explicitly. H is the 32-byte
// SHA-256 of the complete T1X Header, not the Header itself.
func t64TensorDeriveTK(dek [t64TensorKeySize]byte, headerHash [32]byte) ([t64TensorKeySize]byte, error) {
	var tk [t64TensorKeySize]byte
	info := t64TensorInfo(t64TensorLabelKey)
	defer t64TensorZero(info)

	// RFC 5869: PRK = HMAC-SHA256(salt=H, IKM=DEK).
	prk := hkdf.Extract(sha256.New, dek[:], headerHash[:])
	defer t64TensorZero(prk)
	// Then OKM = HKDF-Expand(PRK, info=L2_T64_KEY || P, L=32).
	rd := hkdf.Expand(sha256.New, prk, info)
	if _, err := io.ReadFull(rd, tk[:]); err != nil {
		t64TensorZero(tk[:])
		return [t64TensorKeySize]byte{}, fmt.Errorf("argoseal: T64-1 TK derivation failed: %w", err)
	}
	return tk, nil
}

// t64TensorExpandOKM implements
//
//	OKM = HKDF-Expand(PRK=TK, info=L2_T64_RK || P, L=18*64).
//
// It is Expand only: no second Extract is applied to TK.
func t64TensorExpandOKM(tk [t64TensorKeySize]byte) ([t64TensorOKMSize]byte, error) {
	var okm [t64TensorOKMSize]byte
	info := t64TensorInfo(t64TensorLabelRK)
	defer t64TensorZero(info)

	rd := hkdf.Expand(sha256.New, tk[:], info)
	if _, err := io.ReadFull(rd, okm[:]); err != nil {
		t64TensorZero(okm[:])
		return [t64TensorOKMSize]byte{}, fmt.Errorf("argoseal: T64-1 round-key expansion failed: %w", err)
	}
	return okm, nil
}

// t64TensorRoundConstants returns
//
//	C = SHAKE256(L2_T64_CONST || BE16(16) || BE16(1), 64*16).
//
// Note that this input carries R and the profile version, but not suite_id,
// transform_id or the rest of P.
func t64TensorRoundConstants() ([t64TensorConstantsSize]byte, error) {
	var out [t64TensorConstantsSize]byte
	// BE16(16) || BE16(1).
	suffix := [4]byte{0x00, 0x10, 0x00, 0x01}
	shake := sha3.NewShake256()
	_, _ = shake.Write([]byte(t64TensorLabelConstants))
	_, _ = shake.Write(suffix[:])
	if _, err := io.ReadFull(shake, out[:]); err != nil {
		return [t64TensorConstantsSize]byte{}, fmt.Errorf("argoseal: T64-1 round-constant generation failed: %w", err)
	}
	return out, nil
}

// newT64Cipher derives TK with HKDF-SHA256 from the 32-byte DEK and the
// 32-byte SHA-256 of the complete T1X Header, expands the pre/round/post keys
// from TK with HKDF-Expand, and XORs the SHAKE256 round constants into the
// round keys. It returns a fresh archive-level cipher for the experimental
// T64-1 layer. Call clear when the cipher is no longer needed.
func newT64Cipher(dek [t64TensorKeySize]byte, headerHash [32]byte) (*t64Cipher, error) {
	tk, err := t64TensorDeriveTK(dek, headerHash)
	if err != nil {
		return nil, err
	}
	defer t64TensorZero(tk[:])

	okm, err := t64TensorExpandOKM(tk)
	if err != nil {
		return nil, err
	}
	defer t64TensorZero(okm[:])

	constants, err := t64TensorRoundConstants()
	if err != nil {
		return nil, err
	}

	c := &t64Cipher{}
	copy(c.pre[:], okm[0*t64TensorBlockSize:1*t64TensorBlockSize])
	for r := 0; r < t64TensorRounds; r++ {
		kb := okm[(r+1)*t64TensorBlockSize : (r+2)*t64TensorBlockSize]
		cb := constants[r*t64TensorBlockSize : (r+1)*t64TensorBlockSize]
		for i := 0; i < t64TensorBlockSize; i++ {
			c.roundKey[r][i] = kb[i] ^ cb[i]
		}
	}
	copy(c.post[:], okm[17*t64TensorBlockSize:18*t64TensorBlockSize])
	return c, nil
}

// clear wipes the expanded key material (pre-whitening, post-whitening and the
// round keys with constants already folded in). It is safe to call repeatedly
// and on a nil cipher. It does not clear anything the caller may have copied.
func (c *t64Cipher) clear() {
	if c == nil {
		return
	}
	t64TensorZero(c.pre[:])
	t64TensorZero(c.post[:])
	for r := range c.roundKey {
		t64TensorZero(c.roundKey[r][:])
	}
}

// t64TensorXtime multiplies a by x in GF(2^8) modulo x^8+x^4+x^3+x+1 (0x1B).
func t64TensorXtime(a byte) byte {
	hi := a & 0x80
	a <<= 1
	if hi != 0 {
		a ^= 0x1b
	}
	return a
}

// t64TensorGFMul is schoolbook multiplication in GF(2^8) with the AES
// polynomial. It is used for the fixed matrices and in tests; the field is not
// integer arithmetic modulo 256.
func t64TensorGFMul(a, b byte) byte {
	var result byte
	for i := 0; i < 8; i++ {
		if b&1 != 0 {
			result ^= a
		}
		a = t64TensorXtime(a)
		b >>= 1
	}
	return result
}

// AES S-box (FIPS 197). Direct table lookup; see the side-channel note at the
// top of this file.
var t64TensorSBox = [256]byte{
	0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
	0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
	0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
	0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
	0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
	0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
	0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
	0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
	0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
	0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
	0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
	0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
	0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
	0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
	0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
	0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
}

// AES inverse S-box (FIPS 197). Direct table lookup; see the side-channel note
// at the top of this file.
var t64TensorInvSBox = [256]byte{
	0x52, 0x09, 0x6a, 0xd5, 0x30, 0x36, 0xa5, 0x38, 0xbf, 0x40, 0xa3, 0x9e, 0x81, 0xf3, 0xd7, 0xfb,
	0x7c, 0xe3, 0x39, 0x82, 0x9b, 0x2f, 0xff, 0x87, 0x34, 0x8e, 0x43, 0x44, 0xc4, 0xde, 0xe9, 0xcb,
	0x54, 0x7b, 0x94, 0x32, 0xa6, 0xc2, 0x23, 0x3d, 0xee, 0x4c, 0x95, 0x0b, 0x42, 0xfa, 0xc3, 0x4e,
	0x08, 0x2e, 0xa1, 0x66, 0x28, 0xd9, 0x24, 0xb2, 0x76, 0x5b, 0xa2, 0x49, 0x6d, 0x8b, 0xd1, 0x25,
	0x72, 0xf8, 0xf6, 0x64, 0x86, 0x68, 0x98, 0x16, 0xd4, 0xa4, 0x5c, 0xcc, 0x5d, 0x65, 0xb6, 0x92,
	0x6c, 0x70, 0x48, 0x50, 0xfd, 0xed, 0xb9, 0xda, 0x5e, 0x15, 0x46, 0x57, 0xa7, 0x8d, 0x9d, 0x84,
	0x90, 0xd8, 0xab, 0x00, 0x8c, 0xbc, 0xd3, 0x0a, 0xf7, 0xe4, 0x58, 0x05, 0xb8, 0xb3, 0x45, 0x06,
	0xd0, 0x2c, 0x1e, 0x8f, 0xca, 0x3f, 0x0f, 0x02, 0xc1, 0xaf, 0xbd, 0x03, 0x01, 0x13, 0x8a, 0x6b,
	0x3a, 0x91, 0x11, 0x41, 0x4f, 0x67, 0xdc, 0xea, 0x97, 0xf2, 0xcf, 0xce, 0xf0, 0xb4, 0xe6, 0x73,
	0x96, 0xac, 0x74, 0x22, 0xe7, 0xad, 0x35, 0x85, 0xe2, 0xf9, 0x37, 0xe8, 0x1c, 0x75, 0xdf, 0x6e,
	0x47, 0xf1, 0x1a, 0x71, 0x1d, 0x29, 0xc5, 0x89, 0x6f, 0xb7, 0x62, 0x0e, 0xaa, 0x18, 0xbe, 0x1b,
	0xfc, 0x56, 0x3e, 0x4b, 0xc6, 0xd2, 0x79, 0x20, 0x9a, 0xdb, 0xc0, 0xfe, 0x78, 0xcd, 0x5a, 0xf4,
	0x1f, 0xdd, 0xa8, 0x33, 0x88, 0x07, 0xc7, 0x31, 0xb1, 0x12, 0x10, 0x59, 0x27, 0x80, 0xec, 0x5f,
	0x60, 0x51, 0x7f, 0xa9, 0x19, 0xb5, 0x4a, 0x0d, 0x2d, 0xe5, 0x7a, 0x9f, 0x93, 0xc9, 0x9c, 0xef,
	0xa0, 0xe0, 0x3b, 0x4d, 0xae, 0x2a, 0xf5, 0xb0, 0xc8, 0xeb, 0xbb, 0x3c, 0x83, 0x53, 0x99, 0x61,
	0x17, 0x2b, 0x04, 0x7e, 0xba, 0x77, 0xd6, 0x26, 0xe1, 0x69, 0x14, 0x63, 0x55, 0x21, 0x0c, 0x7d,
}

// t64TensorM is the fixed AES MixColumns matrix, and t64TensorMInv is its
// inverse over GF(2^8).
var (
	t64TensorM = [4][4]byte{
		{0x02, 0x03, 0x01, 0x01},
		{0x01, 0x02, 0x03, 0x01},
		{0x01, 0x01, 0x02, 0x03},
		{0x03, 0x01, 0x01, 0x02},
	}
	t64TensorMInv = [4][4]byte{
		{0x0e, 0x0b, 0x0d, 0x09},
		{0x09, 0x0e, 0x0b, 0x0d},
		{0x0d, 0x09, 0x0e, 0x0b},
		{0x0b, 0x0d, 0x09, 0x0e},
	}
)

// t64TensorMixMode applies the 4x4 matrix m to one mode of the 4x4x4 tensor
// X(i,j,k) = b[16*i+4*j+k]. mode is 0, 1 or 2: the output coordinate along
// that mode is contracted with the corresponding row of m.
func t64TensorMixMode(b []byte, mode int, m *[4][4]byte) {
	var out [t64TensorBlockSize]byte
	for i := 0; i < 4; i++ {
		for j := 0; j < 4; j++ {
			for k := 0; k < 4; k++ {
				var sum byte
				for a := 0; a < 4; a++ {
					si, sj, sk := i, j, k
					var coeff byte
					switch mode {
					case 0:
						si, coeff = a, m[i][a]
					case 1:
						sj, coeff = a, m[j][a]
					default:
						sk, coeff = a, m[k][a]
					}
					sum ^= t64TensorGFMul(coeff, b[16*si+4*sj+sk])
				}
				out[16*i+4*j+k] = sum
			}
		}
	}
	copy(b, out[:])
}

// t64TensorLambda applies mode 0, then mode 1, then mode 2 with M.
func t64TensorLambda(b []byte) {
	for mode := 0; mode < 3; mode++ {
		t64TensorMixMode(b, mode, &t64TensorM)
	}
}

// t64TensorLambdaInv applies mode 2, then mode 1, then mode 0 with M^{-1}.
func t64TensorLambdaInv(b []byte) {
	for mode := 2; mode >= 0; mode-- {
		t64TensorMixMode(b, mode, &t64TensorMInv)
	}
}

// t64TensorPi is π_r(n) = (5n + 17(r+1)) mod 64. The forward action is
// Y[π_r(n)] = X[n].
func t64TensorPi(r, n int) int {
	return (5*n + 17*(r+1)) % t64TensorBlockSize
}

// t64TensorPiInv is π_r^{-1}(m) = 13*(m - 17(r+1)) mod 64, with a
// non-negative modulus.
func t64TensorPiInv(r, m int) int {
	return ((13*(m-17*(r+1)))%t64TensorBlockSize + t64TensorBlockSize) % t64TensorBlockSize
}

// forwardBlock applies T64-1 to one complete 64-byte block in place.
func (c *t64Cipher) forwardBlock(b []byte) {
	for i := 0; i < t64TensorBlockSize; i++ {
		b[i] ^= c.pre[i]
	}
	var tmp [t64TensorBlockSize]byte
	for r := 0; r < t64TensorRounds; r++ {
		// S^64.
		for i := 0; i < t64TensorBlockSize; i++ {
			b[i] = t64TensorSBox[b[i]]
		}
		// Λ.
		t64TensorLambda(b)
		// π_r: output position π_r(n) receives input byte n.
		for n := 0; n < t64TensorBlockSize; n++ {
			tmp[t64TensorPi(r, n)] = b[n]
		}
		copy(b, tmp[:])
		// K_r XOR C_r (already folded into c.roundKey[r]).
		for i := 0; i < t64TensorBlockSize; i++ {
			b[i] ^= c.roundKey[r][i]
		}
	}
	for i := 0; i < t64TensorBlockSize; i++ {
		b[i] ^= c.post[i]
	}
}

// inverseBlock applies T64-1^{-1} to one complete 64-byte block in place.
func (c *t64Cipher) inverseBlock(b []byte) {
	for i := 0; i < t64TensorBlockSize; i++ {
		b[i] ^= c.post[i]
	}
	var tmp [t64TensorBlockSize]byte
	for r := t64TensorRounds - 1; r >= 0; r-- {
		// Undo K_r XOR C_r first.
		for i := 0; i < t64TensorBlockSize; i++ {
			b[i] ^= c.roundKey[r][i]
		}
		// Undo π_r: (π_r^{-1}(Y))[n] = Y[π_r(n)].
		for n := 0; n < t64TensorBlockSize; n++ {
			tmp[n] = b[t64TensorPi(r, n)]
		}
		copy(b, tmp[:])
		// Undo Λ, then S^64.
		t64TensorLambdaInv(b)
		for i := 0; i < t64TensorBlockSize; i++ {
			b[i] = t64TensorInvSBox[b[i]]
		}
	}
	for i := 0; i < t64TensorBlockSize; i++ {
		b[i] ^= c.pre[i]
	}
}

// forwardFrame returns a new slice containing the T64-1 forward transform of
// every complete 64-byte block of frame. The final len(frame)%64 bytes (if
// any) are copied unchanged. frame itself is never modified and the result
// never aliases frame. No padding is added and the length is unchanged. This
// must only be used inside T1X, before the outer AEAD.
func (c *t64Cipher) forwardFrame(frame []byte) []byte {
	out := make([]byte, len(frame))
	copy(out, frame)
	for off := 0; off+t64TensorBlockSize <= len(out); off += t64TensorBlockSize {
		c.forwardBlock(out[off : off+t64TensorBlockSize])
	}
	return out
}

// inverseFrame returns a new slice containing the T64-1 inverse transform of
// every complete 64-byte block of frame. The final len(frame)%64 bytes (if
// any) are copied unchanged. frame itself is never modified and the result
// never aliases frame. T1X callers must verify the outer AEAD tag before
// calling this.
func (c *t64Cipher) inverseFrame(frame []byte) []byte {
	out := make([]byte, len(frame))
	copy(out, frame)
	for off := 0; off+t64TensorBlockSize <= len(out); off += t64TensorBlockSize {
		c.inverseBlock(out[off : off+t64TensorBlockSize])
	}
	return out
}
