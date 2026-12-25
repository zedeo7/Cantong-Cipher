package argoseal

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math/rand"
	"testing"
)

// Test vectors and algebra checks for the experimental T64-1 layer. These
// tests exercise the tensor code directly through newT64Cipher; they do not
// build a real T1X Header, compress anything, or touch the T1X record format.

const (
	t64tKATHeaderHash = "9cf6168c2a17c44b7a3342596ea9cda2d16e3c36bed7e87e8bdcc83d458c5834"
	t64tKATTK         = "e6739bae8cf55c5af48836858f612fd20ad13aecff83875d72b583b891bf964a"
	t64tKATConstants  = "03732ab9ebef8cda6c60af6b972fb0bb"
	t64tKATOutput     = "deb205865d746823c6f3c41d206d04975e3c95680e9ebc7186f2b21b74326209" +
		"19ee18bab624d350934018dc8601102691dfe9e1e184c7e0651bf6a65e933842"
)

func t64tDecodeHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("bad test vector hex: %v", err)
	}
	return b
}

func t64tTestCipher(t *testing.T) *t64Cipher {
	t.Helper()
	var dek [32]byte
	var h [32]byte
	for i := range dek {
		dek[i] = byte(i)
	}
	for i := range h {
		h[i] = byte(0x80 + i)
	}
	c, err := newT64Cipher(dek, h)
	if err != nil {
		t.Fatalf("newT64Cipher: %v", err)
	}
	t.Cleanup(c.clear)
	return c
}

func TestT64TensorGFAlgebra(t *testing.T) {
	if got := t64TensorGFMul(0x57, 0x83); got != 0xc1 {
		t.Fatalf("0x57 * 0x83 = 0x%02x, want 0xc1", got)
	}
	if got := t64TensorGFMul(0x83, 0x57); got != 0xc1 {
		t.Fatalf("0x83 * 0x57 = 0x%02x, want 0xc1 (commutativity)", got)
	}
	if got := t64TensorGFMul(0x53, 0xca); got != 0x01 {
		t.Fatalf("0x53 * 0xCA = 0x%02x, want 0x01", got)
	}
	if got := t64TensorGFMul(0xca, 0x53); got != 0x01 {
		t.Fatalf("0xCA * 0x53 = 0x%02x, want 0x01", got)
	}
	if got := t64TensorXtime(0x57); got != 0xae {
		t.Fatalf("xtime(0x57) = 0x%02x, want 0xae", got)
	}
	// The inverse of a non-zero field element is a^254. Check it directly for
	// every non-zero byte and check that the special test vector is the inverse
	// returned by that rule, not merely some other factor.
	for x := 1; x < 256; x++ {
		inv := byte(1)
		for i := 0; i < 254; i++ {
			inv = t64TensorGFMul(inv, byte(x))
		}
		if got := t64TensorGFMul(byte(x), inv); got != 1 {
			t.Fatalf("0x%02x * 0x%02x (x^254) = 0x%02x, want 1", x, inv, got)
		}
		if x == 0x53 && inv != 0xca {
			t.Fatalf("0x53^254 = 0x%02x, want 0xca", inv)
		}
	}
	// Zero is not invertible; S-box construction maps it to zero by convention.
	if got := t64TensorGFMul(0, 0xff); got != 0 {
		t.Fatalf("0 * 0xff = 0x%02x, want 0", got)
	}
}

func TestT64TensorSBox(t *testing.T) {
	if got := t64TensorSBox[0x00]; got != 0x63 {
		t.Fatalf("S(0x00) = 0x%02x, want 0x63", got)
	}
	if got := t64TensorSBox[0x53]; got != 0xed {
		t.Fatalf("S(0x53) = 0x%02x, want 0xed", got)
	}
	if got := t64TensorSBox[0xff]; got != 0x16 {
		t.Fatalf("S(0xFF) = 0x%02x, want 0x16", got)
	}
	var seen [256]bool
	for x := 0; x < 256; x++ {
		y := t64TensorSBox[byte(x)]
		if seen[y] {
			t.Fatalf("S is not injective at x=0x%02x (output 0x%02x repeats)", x, y)
		}
		seen[y] = true
		if got := t64TensorInvSBox[y]; got != byte(x) {
			t.Fatalf("S^-1(S(0x%02x)) = 0x%02x, want 0x%02x", x, got, x)
		}
		if got := t64TensorSBox[t64TensorInvSBox[byte(x)]]; got != byte(x) {
			t.Fatalf("S(S^-1(0x%02x)) = 0x%02x, want 0x%02x", x, got, x)
		}
	}
}

func t64tMatMul(a, b [4][4]byte) [4][4]byte {
	var out [4][4]byte
	for i := 0; i < 4; i++ {
		for j := 0; j < 4; j++ {
			for k := 0; k < 4; k++ {
				out[i][j] ^= t64TensorGFMul(a[i][k], b[k][j])
			}
		}
	}
	return out
}

func t64tMatVec(a [4][4]byte, v [4]byte) [4]byte {
	var out [4]byte
	for i := 0; i < 4; i++ {
		for j := 0; j < 4; j++ {
			out[i] ^= t64TensorGFMul(a[i][j], v[j])
		}
	}
	return out
}

func TestT64TensorMatrixInverse(t *testing.T) {
	var identity [4][4]byte
	for i := 0; i < 4; i++ {
		identity[i][i] = 1
	}
	if got := t64tMatMul(t64TensorM, t64TensorMInv); got != identity {
		t.Fatalf("M * M^-1 = %x, want identity %x", got, identity)
	}
	if got := t64tMatMul(t64TensorMInv, t64TensorM); got != identity {
		t.Fatalf("M^-1 * M = %x, want identity %x", got, identity)
	}
	// Design §3.4 example: M*(DB,13,53,45)^T = (8E,4D,A1,BC)^T and back.
	in := [4]byte{0xdb, 0x13, 0x53, 0x45}
	want := [4]byte{0x8e, 0x4d, 0xa1, 0xbc}
	if got := t64tMatVec(t64TensorM, in); got != want {
		t.Fatalf("M * (db,13,53,45) = %x, want %x", got, want)
	}
	if got := t64tMatVec(t64TensorMInv, want); got != in {
		t.Fatalf("M^-1 * (8e,4d,a1,bc) = %x, want %x", got, in)
	}
}

func TestT64TensorLambdaRoundTrip(t *testing.T) {
	in := make([]byte, t64TensorBlockSize)
	work := make([]byte, t64TensorBlockSize)
	for i := range in {
		in[i] = byte(3*i + 7)
	}
	copy(work, in)
	t64TensorLambda(work)
	if bytes.Equal(work, in) {
		t.Fatalf("Λ left the test block unchanged")
	}
	t64TensorLambdaInv(work)
	if !bytes.Equal(work, in) {
		t.Fatalf("Λ^-1(Λ(X)) != X")
	}
	copy(work, in)
	t64TensorLambdaInv(work)
	t64TensorLambda(work)
	if !bytes.Equal(work, in) {
		t.Fatalf("Λ(Λ^-1(X)) != X")
	}
}

func TestT64TensorPiInverse(t *testing.T) {
	if got := t64TensorPi(0, 0); got != 17 {
		t.Fatalf("π_0(0) = %d, want 17", got)
	}
	for r := 0; r < t64TensorRounds; r++ {
		var seen [t64TensorBlockSize]bool
		for n := 0; n < t64TensorBlockSize; n++ {
			m := t64TensorPi(r, n)
			if m < 0 || m >= t64TensorBlockSize {
				t.Fatalf("π_%d(%d) = %d is out of range", r, n, m)
			}
			if seen[m] {
				t.Fatalf("π_%d is not a bijection: output %d repeats", r, m)
			}
			seen[m] = true
			if got := t64TensorPiInv(r, m); got != n {
				t.Fatalf("π_%d^-1(π_%d(%d)) = %d, want %d", r, r, n, got, n)
			}
			if got := t64TensorPi(r, t64TensorPiInv(r, n)); got != n {
				t.Fatalf("π_%d(π_%d^-1(%d)) = %d, want %d", r, r, n, got, n)
			}
		}
	}
}

func TestT64TensorKAT(t *testing.T) {
	var dek [32]byte
	for i := range dek {
		dek[i] = byte(i)
	}
	h := sha256.Sum256([]byte("ArgoSeal-T1 design KAT header"))
	if got := hex.EncodeToString(h[:]); got != t64tKATHeaderHash {
		t.Fatalf("KAT H = %s, want %s", got, t64tKATHeaderHash)
	}

	tk, err := t64TensorDeriveTK(dek, h)
	if err != nil {
		t.Fatalf("t64TensorDeriveTK: %v", err)
	}
	t.Logf("T64-1 KAT TK = %X", tk[:])
	if got := hex.EncodeToString(tk[:]); got != t64tKATTK {
		t.Fatalf("KAT TK = %s, want %s", got, t64tKATTK)
	}

	constants, err := t64TensorRoundConstants()
	if err != nil {
		t.Fatalf("t64TensorRoundConstants: %v", err)
	}
	t.Logf("T64-1 KAT C[0:16] = % X", constants[:16])
	if !bytes.Equal(constants[:16], t64tDecodeHex(t, t64tKATConstants)) {
		t.Fatalf("KAT C[0:16] = % X, want %s", constants[:16], t64tKATConstants)
	}

	c, err := newT64Cipher(dek, h)
	if err != nil {
		t.Fatalf("newT64Cipher: %v", err)
	}
	defer c.clear()

	// White-box check that newT64Cipher really laid out the expanded OKM as
	// K_pre, K_0..K_15, K_post and folded in C_r.
	okm, err := t64TensorExpandOKM(tk)
	if err != nil {
		t.Fatalf("t64TensorExpandOKM: %v", err)
	}
	if !bytes.Equal(c.pre[:], okm[0:64]) {
		t.Fatalf("cipher pre-whitening key is not OKM[0:64]")
	}
	for r := 0; r < t64TensorRounds; r++ {
		for i := 0; i < t64TensorBlockSize; i++ {
			want := okm[(r+1)*64+i] ^ constants[r*64+i]
			if c.roundKey[r][i] != want {
				t.Fatalf("round key r=%d byte %d = 0x%02x, want 0x%02x", r, i, c.roundKey[r][i], want)
			}
		}
	}
	if !bytes.Equal(c.post[:], okm[17*64:18*64]) {
		t.Fatalf("cipher post-whitening key is not OKM[17*64:18*64]")
	}

	in := make([]byte, 64)
	for i := range in {
		in[i] = byte(i)
	}
	inCopy := append([]byte(nil), in...)
	out := c.forwardFrame(in)
	if !bytes.Equal(in, inCopy) {
		t.Fatalf("forwardFrame modified its KAT input")
	}
	want := t64tDecodeHex(t, t64tKATOutput)
	if !bytes.Equal(out, want) {
		t.Fatalf("KAT output mismatch:\n got %X\nwant %X", out, want)
	}
	back := c.inverseFrame(want)
	if !bytes.Equal(back, in) {
		t.Fatalf("inverseFrame(KAT output) != KAT input:\n got %X\nwant %X", back, in)
	}
}

func TestT64TensorFrameRoundTrip(t *testing.T) {
	c := t64tTestCipher(t)
	patterns := []struct {
		name string
		seed int64
	}{
		{"zero", 0},
		{"ones", 1},
		{"ramp", 2},
		{"pseudorandom", 3},
	}
	for n := 0; n <= 200; n++ {
		for _, pat := range patterns {
			n, pat := n, pat
			t.Run(fmt.Sprintf("len=%d/%s", n, pat.name), func(t *testing.T) {
				in := make([]byte, n)
				switch pat.name {
				case "zero":
					// already all zero
				case "ones":
					for i := range in {
						in[i] = 0xff
					}
				case "ramp":
					for i := range in {
						in[i] = byte(i)
					}
				case "pseudorandom":
					rng := rand.New(rand.NewSource(int64(0x7640+n*131) + pat.seed))
					for i := range in {
						in[i] = byte(rng.Intn(256))
					}
				}
				orig := append([]byte(nil), in...)

				fwd := c.forwardFrame(in)
				if len(fwd) != n {
					t.Fatalf("forwardFrame length = %d, want %d", len(fwd), n)
				}
				if !bytes.Equal(in, orig) {
					t.Fatalf("forwardFrame modified its input")
				}
				if n > 0 && &fwd[0] == &in[0] {
					t.Fatalf("forwardFrame result aliases its input")
				}
				// Bytes after the last complete 64-byte block are copied as-is.
				for i := n - n%64; i < n; i++ {
					if fwd[i] != orig[i] {
						t.Fatalf("tail byte %d changed: got 0x%02x, want 0x%02x", i, fwd[i], orig[i])
					}
				}
				if n < 64 && !bytes.Equal(fwd, orig) {
					t.Fatalf("forwardFrame changed a frame shorter than one block")
				}

				fwdCopy := append([]byte(nil), fwd...)
				back := c.inverseFrame(fwd)
				if len(back) != n {
					t.Fatalf("inverseFrame length = %d, want %d", len(back), n)
				}
				if !bytes.Equal(fwd, fwdCopy) {
					t.Fatalf("inverseFrame modified its input")
				}
				if n > 0 && &back[0] == &fwd[0] {
					t.Fatalf("inverseFrame result aliases its input")
				}
				if !bytes.Equal(back, orig) {
					t.Fatalf("inverseFrame(forwardFrame(X)) != X for length %d (%s)", n, pat.name)
				}
				if n < 64 && !bytes.Equal(back, orig) {
					t.Fatalf("inverseFrame changed a frame shorter than one block")
				}

				// The inverse direction must round-trip as well.
				origBeforeInv := append([]byte(nil), orig...)
				inv := c.inverseFrame(orig)
				if len(inv) != n {
					t.Fatalf("inverseFrame(orig) length = %d, want %d", len(inv), n)
				}
				if !bytes.Equal(orig, origBeforeInv) {
					t.Fatalf("inverseFrame modified its input")
				}
				for i := n - n%64; i < n; i++ {
					if inv[i] != orig[i] {
						t.Fatalf("inverse tail byte %d changed: got 0x%02x, want 0x%02x", i, inv[i], orig[i])
					}
				}
				if again := c.forwardFrame(inv); !bytes.Equal(again, orig) {
					t.Fatalf("forwardFrame(inverseFrame(X)) != X for length %d (%s)", n, pat.name)
				}
			})
		}
	}
}

func TestT64TensorFrameBlocksAreIndependent(t *testing.T) {
	c := t64tTestCipher(t)
	in := make([]byte, 195)
	rng := rand.New(rand.NewSource(0x764b10c5))
	for i := range in {
		in[i] = byte(rng.Intn(256))
	}
	whole := c.forwardFrame(in)
	var joined []byte
	for off := 0; off+64 <= len(in); off += 64 {
		joined = append(joined, c.forwardFrame(in[off:off+64])...)
	}
	joined = append(joined, in[len(in)-len(in)%64:]...)
	if !bytes.Equal(whole, joined) {
		t.Fatalf("forwardFrame does not equal independent per-block transforms plus unchanged tail")
	}
}

func TestT64TensorDistinctKeyMaterial(t *testing.T) {
	var dek [32]byte
	for i := range dek {
		dek[i] = byte(0xa0 + i)
	}
	h := sha256.Sum256([]byte("ArgoSeal T64-1 key-separation test header"))
	base, err := newT64Cipher(dek, h)
	if err != nil {
		t.Fatalf("newT64Cipher(base): %v", err)
	}
	defer base.clear()

	dek2 := dek
	dek2[0] ^= 0x01
	otherDEK, err := newT64Cipher(dek2, h)
	if err != nil {
		t.Fatalf("newT64Cipher(other DEK): %v", err)
	}
	defer otherDEK.clear()

	h2 := h
	h2[0] ^= 0x01
	otherH, err := newT64Cipher(dek, h2)
	if err != nil {
		t.Fatalf("newT64Cipher(other H): %v", err)
	}
	defer otherH.clear()

	again, err := newT64Cipher(dek, h)
	if err != nil {
		t.Fatalf("newT64Cipher(same inputs): %v", err)
	}
	defer again.clear()

	in := make([]byte, 128)
	for i := range in {
		in[i] = byte(i * 7)
	}
	gotBase := base.forwardFrame(in)
	gotAgain := again.forwardFrame(in)
	if !bytes.Equal(gotBase, gotAgain) {
		t.Fatalf("same DEK and H did not produce the same keystream")
	}
	if bytes.Equal(gotBase, otherDEK.forwardFrame(in)) {
		t.Fatalf("changing the DEK did not change the T64-1 output")
	}
	if bytes.Equal(gotBase, otherH.forwardFrame(in)) {
		t.Fatalf("changing H did not change the T64-1 output")
	}
}

func TestT64TensorClear(t *testing.T) {
	c := t64tTestCipher(t)
	nonzero := false
	for _, b := range c.pre {
		nonzero = nonzero || b != 0
	}
	for _, b := range c.post {
		nonzero = nonzero || b != 0
	}
	for r := range c.roundKey {
		for _, b := range c.roundKey[r] {
			nonzero = nonzero || b != 0
		}
	}
	if !nonzero {
		t.Fatalf("fresh cipher has no key material to clear")
	}

	c.clear()
	for i, b := range c.pre {
		if b != 0 {
			t.Fatalf("pre[%d] = 0x%02x after clear, want 0", i, b)
		}
	}
	for i, b := range c.post {
		if b != 0 {
			t.Fatalf("post[%d] = 0x%02x after clear, want 0", i, b)
		}
	}
	for r := range c.roundKey {
		for i, b := range c.roundKey[r] {
			if b != 0 {
				t.Fatalf("roundKey[%d][%d] = 0x%02x after clear, want 0", r, i, b)
			}
		}
	}

	// clear must be idempotent, and a nil receiver must not panic.
	c.clear()
	var nilCipher *t64Cipher
	nilCipher.clear()
}
