package argoseal

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"math/bits"
	"math/rand"
	"os"
	"testing"
)

// ---------------------------------------------------------------------------
// Hard-coded rev.1 KAT and public-permutation vectors. All values below were
// produced by review/t64lab/t64v2_ref.py, a separate Python standard-library
// implementation written from SPEC-A2 §3/§5 and candidate revision rev.1, then
// checked against the Go implementation. They are not copied from the Go code
// under test. See docs/vectors-a2-t64.json.
//
// rev.0 (P_T = C20 ∘ Λ ∘ C20) had P_T(0)=0 because raw C20 has no constants.
// rev.1 wraps C20 with public masks RC0/RC1 and has a different KAT/output.
// Old rev.0 output values must not be used as rev.1 expectations.
// ---------------------------------------------------------------------------

const (
	t64v2KATAKHex       = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
	t64v2KATHeaderASCII = "ArgoSeal A2 T64-2 KAT header"
	t64v2KATHFullHex    = "ad8f47f077b2fe3dd61a3205018bb4981aec57810c55affec2f5ca18a2495d7b"
	t64v2KATInLabelHex  = "4152475345414c332f74656e736f7236342d76322f6b65792d696e2f763100"
	t64v2KATOutLabelHex = "4152475345414c332f74656e736f7236342d76322f6b65792d6f75742f763100"
	t64v2KATParamsHex   = "0005000200010001"

	t64v2KATRC0Hex = "9c48ee7bf84c0fdc102adeb835045152a0d26ebb6910ced948f77f320d04ca9ad4e4489ccde067ccef28789cec901d66268600a07438dcdbbd142723a67e9f4d"
	t64v2KATRC1Hex = "8d61a4dd7cb2355d1beb3a29b7f95a6464a9104e18663ba60265fb928fbac194869145fc2629b2a3daf6555cc1746c7adf4a47613cee4b8eaf9ba1255b93d32a"

	t64v2KATKInHex  = "96d3084729de90d539573aa13cb86c5abe1f1ff20b7f1cafdd9faa4d8df98ff493130f2483d804b8a630cddc6139d1c4ea4b1c6eb473fd998b510c6b90aae456"
	t64v2KATKOutHex = "be4062d3508e7fb5a81527c076c5c8334ceca4a98d1f84ab59ce009441d1e44e584c90dcd52ab90c4913c0c16ba5ccadb6e315804ba432cb2e572445e43d5c45"

	t64v2KATInputHex       = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f"
	t64v2KATAfterC20cHex   = "717d5cab7bda438d667ef5cf314864393573d897f5ca796282ca210bf29173ffb70600bbd21b462e170543a7d27852312be7c76426414d45f95112ac5cd41724"
	t64v2KATAfterLambdaHex = "493ec38d59db9a56e5c5fe366c20bedac3e01b03ed89e639876e1c72f2c1010bdf79a73bc4dd160606ad26b7a6ae7977d3be9e8bf1a05f68b0e58ae1bcc55682"
	t64v2KATAfterC20cTwice = "51d05962a5c3d638f3a9a8ace6daa8acba2b195c4c6575452ee0845b57a793715bddae133c410062be0ff630506a748da64d224fc3d142e53b8edf9624b68b17"
	t64v2KATOutputHex      = "6d057983023a2bd04a086942fedfff04ea4ae244da1a2758dc9ab4a7073cf0639f5767dbc52f3a6cdfcef3b2a62d6439d0477e0f65e0c351068b58acfd295a8d"

	// Raw C20 values (kept as public-subcomponent vectors and as history for
	// the rev.0 zero-fixed-point finding).
	t64v2KATZeroRawC20Hex  = "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
	t64v2KATAllFFRawC20Hex = "e8fb4c25e8fb4c25e8fb4c25e8fb4c258372a5448372a5448372a5448372a544aa039dd2aa039dd2aa039dd2aa039dd26f1f16176f1f16176f1f16176f1f1617"
	t64v2KATZeroC20cHex    = "2259ed3143a49339eeecb398fa144fbd2059d21d6576124062e7b9cea1c987a894ec01944494b5862bba66184ca84de9ef015afd879c2efe4faa782d19369739"
	t64v2KATZeroLambdaHex  = "30b33afb52e83c223a18a683c9e494a24ec446e8f506f17a1d55f2be997e3c4d4835ff4a74436364cbfd6ff2eabf039504e262795b91599e30db43a99a0d0b46"
	t64v2KATZeroPTHex      = "696e15b8b41d8ca93948d13fac9c0b3a927ca99c70c600fa71d8e48524200297140b59535dcb1996c65f5637b8ed7b94cac516894cc0735de0ca06df95afd45c"

	// Known column-rotation probe on ascending input 00..3f. λ cyclically shifts
	// the four 128-bit columns by two positions in every row (dr=0, dc=2).
	t64v2KnownLambdaXHex         = "08090a0b0c0d0e0f000102030405060718191a1b1c1d1e1f101112131415161728292a2b2c2d2e2f202122232425262738393a3b3c3d3e3f3031323334353637"
	t64v2KnownC20RawOfLambdaXHex = "35f82bb5f456a6015a202083fb39462815ac4501c9a8fd34928a157ca5bede5f3a419527f982af016f4dc43b434be8c6c9dc536df14f606cb9688ac19cb91075"
	t64v2KnownLambdaOfC20RawXHex = "35f82bb5f456a6015a202083fb39462815ac4501c9a8fd34928a157ca5bede5f3a419527f982af016f4dc43b434be8c6c9dc536df14f606cb9688ac19cb91075"
	t64v2KnownC20cOfLambdaXHex   = "a59fa0c6717cc10f1e50c6693cadb0ecd1d62cfdebc742878afd6fd54a7a8f80814cc1da07091f1dc374a5b080b8ffe9ad52d8f4fa6eedb57ccc7f5276c1e9a2"
	t64v2KnownLambdaOfC20cXHex   = "667ef5cf31486439717d5cab7bda438d82ca210bf29173ff3573d897f5ca7962170543a7d2785231b70600bbd21b462ef95112ac5cd417242be7c76426414d45"
	t64v2KnownPTOfLambdaXHex     = "9a2777916bd0a7a3643e19fa27e621efe0e6840825cfabc7d7260d1e4bfa9289c559254b913be5ebccbbd0fb038768b59175ee569c3765b6795d529469f04a19"
	t64v2KnownLambdaOfPTXHex     = "f3a9a8ace6daa8ac51d05962a5c3d6382ee0845b57a79371ba2b195c4c657545be0ff630506a748d5bddae133c4100623b8edf9624b68b17a64d224fc3d142e5"
)

func t64v2Unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("bad hard-coded hex %q: %v", s, err)
	}
	return b
}

func t64v2Block(t *testing.T, s string) [64]byte {
	t.Helper()
	b := t64v2Unhex(t, s)
	if len(b) != 64 {
		t.Fatalf("want 64 bytes, got %d", len(b))
	}
	var out [64]byte
	copy(out[:], b)
	return out
}

func t64v2Hex(b []byte) string        { return hex.EncodeToString(b) }
func t64v2HexBlock(b [64]byte) string { return hex.EncodeToString(b[:]) }

func t64v2TestCipher(t *testing.T) *t64v2Cipher {
	t.Helper()
	c, err := t64v2NewTestCipher()
	if err != nil {
		t.Fatalf("newT64V2Cipher: %v", err)
	}
	return c
}

func t64v2NewTestCipher() (*t64v2Cipher, error) {
	ak, err := hex.DecodeString(t64v2KATAKHex)
	if err != nil {
		return nil, err
	}
	var akArr [32]byte
	copy(akArr[:], ak)
	h := sha256.Sum256([]byte(t64v2KATHeaderASCII))
	return newT64V2Cipher(akArr, h)
}

// TestT64V2KAT checks the rev.1 fixed-SPEC-input KAT: AK=00..1f,
// H_full=SHA-256(ASCII "ArgoSeal A2 T64-2 KAT header"),
// P=0005000200010001, input=00..3f, through key derivation, RC, C20c, Lambda,
// EM and the frame methods. K_in/K_out are unchanged from rev.0.
func TestT64V2KAT(t *testing.T) {
	ak := t64v2Unhex(t, t64v2KATAKHex)
	if len(ak) != 32 {
		t.Fatalf("AK length = %d", len(ak))
	}
	var akArr [32]byte
	copy(akArr[:], ak)

	h := sha256.Sum256([]byte(t64v2KATHeaderASCII))
	if got := t64v2Hex(h[:]); got != t64v2KATHFullHex {
		t.Fatalf("H_full = %s, want %s", got, t64v2KATHFullHex)
	}
	if got := t64v2Hex(t64v2Params[:]); got != t64v2KATParamsHex {
		t.Fatalf("P = %s, want %s", got, t64v2KATParamsHex)
	}
	if got := t64v2Hex(t64v2RC0[:]); got != t64v2KATRC0Hex {
		t.Errorf("RC0 = %s, want %s", got, t64v2KATRC0Hex)
	}
	if got := t64v2Hex(t64v2RC1[:]); got != t64v2KATRC1Hex {
		t.Errorf("RC1 = %s, want %s", got, t64v2KATRC1Hex)
	}
	if t64v2PermConstDomain != "ARGSEAL3/tensor64-v2/perm-const/v1\x00" {
		t.Errorf("SHAKE256 domain string drifted: %q", t64v2PermConstDomain)
	}

	infoIn := append(append([]byte{}, t64v2LabelIn...), t64v2Params[:]...)
	infoOut := append(append([]byte{}, t64v2LabelOut...), t64v2Params[:]...)
	if got := t64v2Hex(infoIn[:len(t64v2LabelIn)]); got != t64v2KATInLabelHex {
		t.Errorf("K_in label bytes = %s, want %s", got, t64v2KATInLabelHex)
	}
	if got := t64v2Hex(infoOut[:len(t64v2LabelOut)]); got != t64v2KATOutLabelHex {
		t.Errorf("K_out label bytes = %s, want %s", got, t64v2KATOutLabelHex)
	}

	c, err := newT64V2Cipher(akArr, h)
	if err != nil {
		t.Fatalf("newT64V2Cipher: %v", err)
	}
	defer c.clear()
	if got := t64v2Hex(c.kIn[:]); got != t64v2KATKInHex {
		t.Errorf("K_in = %s, want %s", got, t64v2KATKInHex)
	}
	if got := t64v2Hex(c.kOut[:]); got != t64v2KATKOutHex {
		t.Errorf("K_out = %s, want %s", got, t64v2KATKOutHex)
	}
	if c.kIn == c.kOut {
		t.Errorf("K_in equals K_out for the KAT; domain separation failed")
	}

	x := t64v2Block(t, t64v2KATInputHex)
	if got := t64v2HexBlock(T64V2C20(x)); got != "5a202083fb39462835f82bb5f456a601928a157ca5bede5f15ac4501c9a8fd346f4dc43b434be8c63a419527f982af01b9688ac19cb91075c9dc536df14f606c" {
		t.Errorf("raw C20(input) = %s, want independent raw vector", got)
	}
	c2 := T64V2C20c(x)
	if got := t64v2HexBlock(c2); got != t64v2KATAfterC20cHex {
		t.Errorf("C20c(input) = %s, want %s", got, t64v2KATAfterC20cHex)
	}
	l := T64V2Lambda(c2)
	if got := t64v2HexBlock(l); got != t64v2KATAfterLambdaHex {
		t.Errorf("Lambda(C20c(input)) = %s, want %s", got, t64v2KATAfterLambdaHex)
	}
	p := T64V2C20c(l)
	if got := t64v2HexBlock(p); got != t64v2KATAfterC20cTwice {
		t.Errorf("C20c(Lambda(C20c(input))) = %s, want %s", got, t64v2KATAfterC20cTwice)
	}
	if got := t64v2HexBlock(T64V2PublicPermutation(x)); got != t64v2KATAfterC20cTwice {
		t.Errorf("P_T(input) = %s, want %s", got, t64v2KATAfterC20cTwice)
	}
	if got := T64V2PublicPermutationInverse(T64V2PublicPermutation(x)); got != x {
		t.Errorf("P_T^{-1}(P_T(input)) != input")
	}

	input := t64v2Unhex(t, t64v2KATInputHex)
	orig := append([]byte(nil), input...)
	out := c.forwardFrame(input)
	if got := t64v2Hex(out); got != t64v2KATOutputHex {
		t.Fatalf("T64-2 rev.1 KAT output = %s, want %s", got, t64v2KATOutputHex)
	}
	if !bytes.Equal(input, orig) {
		t.Errorf("forwardFrame modified its input")
	}
	if len(out) == len(input) && len(out) > 0 && &out[0] == &input[0] {
		t.Errorf("forwardFrame aliased its input")
	}
	back := c.inverseFrame(out)
	if !bytes.Equal(back, orig) {
		t.Errorf("inverseFrame(KAT output) = %x, want input", back)
	}
	if got := t64v2Hex(c.inverseFrame(out)); got != t64v2KATInputHex {
		t.Errorf("inverseFrame(KAT output) hex = %s", got)
	}

	// rev.1 zero-input checks: P_T must no longer fix zero (or the specific
	// zero output would at least have to be an accidental fixed point).
	zero := [64]byte{}
	if got := t64v2HexBlock(T64V2C20(zero)); got != t64v2KATZeroRawC20Hex {
		t.Errorf("raw C20(0) = %s, want all-zero (raw C20 fixes zero)", got)
	}
	if got := t64v2HexBlock(T64V2C20c(zero)); got != t64v2KATZeroC20cHex {
		t.Errorf("C20c(0) = %s, want %s", got, t64v2KATZeroC20cHex)
	}
	if got := t64v2HexBlock(T64V2Lambda(T64V2C20c(zero))); got != t64v2KATZeroLambdaHex {
		t.Errorf("Lambda(C20c(0)) = %s, want %s", got, t64v2KATZeroLambdaHex)
	}
	if got := t64v2HexBlock(T64V2PublicPermutation(zero)); got != t64v2KATZeroPTHex {
		t.Errorf("P_T(0) = %s, want independent %s", got, t64v2KATZeroPTHex)
	}
	if T64V2PublicPermutation(zero) == zero {
		t.Errorf("rev.1 P_T(0) = 0: the zero fixed point was not removed for this candidate")
	}
}

// t64v2PublicVector groups independent hex values for the public permutation
// chain on four simple inputs.
type t64v2PublicVector struct {
	name, inputHex, rawC20Hex, c20cHex, lambdaHex, ptHex string
}

var t64v2PublicVectors = []t64v2PublicVector{
	{
		name:      "zero",
		inputHex:  "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
		rawC20Hex: "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
		c20cHex:   "2259ed3143a49339eeecb398fa144fbd2059d21d6576124062e7b9cea1c987a894ec01944494b5862bba66184ca84de9ef015afd879c2efe4faa782d19369739",
		lambdaHex: "30b33afb52e83c223a18a683c9e494a24ec446e8f506f17a1d55f2be997e3c4d4835ff4a74436364cbfd6ff2eabf039504e262795b91599e30db43a99a0d0b46",
		ptHex:     "696e15b8b41d8ca93948d13fac9c0b3a927ca99c70c600fa71d8e48524200297140b59535dcb1996c65f5637b8ed7b94cac516894cc0735de0ca06df95afd45c",
	},
	{
		name:      "all_ff",
		inputHex:  "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
		rawC20Hex: "e8fb4c25e8fb4c25e8fb4c25e8fb4c258372a5448372a5448372a5448372a544aa039dd2aa039dd2aa039dd2aa039dd26f1f16176f1f16176f1f16176f1f1617",
		c20cHex:   "e96f4c889d86d25eb241780045d298f4e21ecef5dcb8237f355d54782818ae56eb9bcc759de51c808ff9e92d4692a735b6f71113629dc9b945a5d3ab5df1c283",
		lambdaHex: "1301a6797e67ff9bbbfcbf1e6814f0eef3f39f2e9ef93c28fc422501b05d5135a2735bd2e58f97e4564a425a22a358faed552b7a64617e0e000807200e1542df",
		ptHex:     "cac6a634fc238967a1a29582b4c6544902581c096872e7de9db1e4392a363d1acfe63490449ff3fa62f9c1ffc40d748f5c85d4a6a481f5d328acc306edede5be",
	},
	{
		name:      "ascending",
		inputHex:  t64v2KATInputHex,
		rawC20Hex: "5a202083fb39462835f82bb5f456a601928a157ca5bede5f15ac4501c9a8fd346f4dc43b434be8c63a419527f982af01b9688ac19cb91075c9dc536df14f606c",
		c20cHex:   t64v2KATAfterC20cHex,
		lambdaHex: t64v2KATAfterLambdaHex,
		ptHex:     t64v2KATAfterC20cTwice,
	},
	{
		name:      "a5",
		inputHex:  "a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5",
		rawC20Hex: "8498faf48498faf48498faf48498faf49ea6bd389ea6bd389ea6bd389ea6bd38b4c88d52b4c88d52b4c88d52b4c88d52d1a674cbd1a674cbd1a674cbd1a674cb",
		c20cHex:   "fbae53e8381ad27d45c43faf9857444cc59c33fbb53af79e51ef969ff27b85fc109c3a166838ec8f47d2f476eb0730935bbe13f766aa262295d386d3d8b69cc3",
		lambdaHex: "6a55948ca6a8f4dc955ab8f4a3d32563363520fcee7162508a7fd61b1e4cf6fb895daa58b28692c6ccaeb4427d5000b317482d4a15ad11d6d75031e8dea7a48c",
		ptHex:     "de5575234ac65d84a469f205816eab8a12f867eab7d92e0c0a8e2ee1f63628a7766cd8ae5d7886179247eb65bf7337249d1a13318ef1336bed44a11601bba6fb",
	},
}

// TestT64V2C20KnownVectors checks raw C20, C20c, Lambda and P_T against the
// independent public vectors, forward and inverse.
func TestT64V2C20KnownVectors(t *testing.T) {
	zero := [64]byte{}
	if got := t64v2HexBlock(T64V2C20(zero)); got != t64v2KATZeroRawC20Hex {
		t.Errorf("C20(0) = %s, want independent zero vector %s", got, t64v2KATZeroRawC20Hex)
	}
	// Raw ChaCha QuarterRound has no constants/key/feed-forward, so the all-zero
	// state is a fixed point of raw C20. This is a structural observation kept
	// for the rev.0 history; it is NOT P_T of rev.1 (C20c removes it).
	if T64V2C20(zero) != zero {
		t.Errorf("raw C20(0) != 0; expected all-zero fixed point for the raw permutation")
	}

	allFF := [64]byte{}
	for i := range allFF {
		allFF[i] = 0xff
	}
	if got := t64v2HexBlock(T64V2C20(allFF)); got != t64v2KATAllFFRawC20Hex {
		t.Errorf("C20(ff..ff) = %s, want %s", got, t64v2KATAllFFRawC20Hex)
	}

	for _, v := range t64v2PublicVectors {
		x := t64v2Block(t, v.inputHex)
		raw := T64V2C20(x)
		if got := t64v2HexBlock(raw); got != v.rawC20Hex {
			t.Errorf("%s: raw C20 = %s, want %s", v.name, got, v.rawC20Hex)
		}
		if got := T64V2C20Inverse(raw); got != x {
			t.Errorf("%s: C20^-1(C20(x)) != x", v.name)
		}
		if got := T64V2C20(T64V2C20Inverse(x)); got != x {
			t.Errorf("%s: C20(C20^-1(x)) != x", v.name)
		}

		c2 := T64V2C20c(x)
		if got := t64v2HexBlock(c2); got != v.c20cHex {
			t.Errorf("%s: C20c = %s, want %s", v.name, got, v.c20cHex)
		}
		if got := T64V2C20cInverse(c2); got != x {
			t.Errorf("%s: C20c^-1(C20c(x)) != x", v.name)
		}
		if got := T64V2C20c(T64V2C20cInverse(x)); got != x {
			t.Errorf("%s: C20c(C20c^-1(x)) != x", v.name)
		}

		l := T64V2Lambda(c2)
		if got := t64v2HexBlock(l); got != v.lambdaHex {
			t.Errorf("%s: Lambda(C20c(x)) = %s, want %s", v.name, got, v.lambdaHex)
		}
		if got := T64V2LambdaInverse(l); got != c2 {
			t.Errorf("%s: Lambda^-1(Lambda(y)) != y", v.name)
		}

		p := T64V2PublicPermutation(x)
		if got := t64v2HexBlock(p); got != v.ptHex {
			t.Errorf("%s: P_T(x) = %s, want %s", v.name, got, v.ptHex)
		}
		if got := T64V2PublicPermutationInverse(p); got != x {
			t.Errorf("%s: P_T^-1(P_T(x)) != x", v.name)
		}
	}
}

// TestT64V2VectorsFile checks that docs/vectors-a2-t64.json carries exactly the
// rev.1 KAT, zero-fixed-point, and symmetry-probe values embedded in this test.
func TestT64V2VectorsFile(t *testing.T) {
	data, err := os.ReadFile("docs/vectors-a2-t64.json")
	if err != nil {
		t.Fatalf("read vectors file: %v", err)
	}
	var doc struct {
		Schema    string `json:"schema"`
		Revision  string `json:"revision"`
		Algorithm struct {
			C20c struct {
				RC0Hex string `json:"rc0_hex"`
				RC1Hex string `json:"rc1_hex"`
			} `json:"c20c"`
		} `json:"algorithm"`
		Kat struct {
			AKHex          string `json:"ak_hex"`
			HFullHex       string `json:"h_full_hex"`
			PHex           string `json:"p_t64_hex"`
			InfoInHex      string `json:"info_in_hex"`
			InfoOutHex     string `json:"info_out_hex"`
			KInHex         string `json:"k_in_hex"`
			KOutHex        string `json:"k_out_hex"`
			InputHex       string `json:"input_hex"`
			AfterC20cHex   string `json:"after_c20c_hex"`
			AfterLambda    string `json:"after_lambda_hex"`
			AfterC20cTwice string `json:"after_c20c_twice_hex"`
			PTOutputHex    string `json:"p_t_output_hex"`
			OutputHex      string `json:"output_hex"`
			DecryptOutHex  string `json:"decrypt_output_hex"`
		} `json:"kat"`
		Public []struct {
			Name      string `json:"name"`
			InputHex  string `json:"input_hex"`
			RawC20Hex string `json:"c20_raw_output_hex"`
			C20cHex   string `json:"c20c_output_hex"`
			LambdaHex string `json:"lambda_of_c20c_output_hex"`
			PTHex     string `json:"p_t_output_hex"`
		} `json:"public_permutation_vectors"`
		Fixed struct {
			Rows []struct {
				Name        string `json:"name"`
				InputHex    string `json:"input_hex"`
				PTOutputHex string `json:"p_t_output_hex"`
				PTFixes     bool   `json:"p_t_fixes_input"`
			} `json:"rows"`
		} `json:"fixed_point_probes"`
		Symmetry struct {
			Family struct {
				C20Raw [][]int `json:"c20_raw_commuting_translations"`
				C20c   [][]int `json:"c20c_commuting_translations"`
				Lambda [][]int `json:"lambda_commuting_translations"`
				PT     [][]int `json:"p_t_commuting_translations"`
			} `json:"word_grid_translation_family"`
			Known struct {
				C20RawCommutes bool `json:"c20_raw_commutes"`
				C20cCommutes   bool `json:"c20c_commutes"`
				LambdaCommutes bool `json:"lambda_commutes"`
				PTCommutes     bool `json:"p_t_commutes"`
			} `json:"known_column_rotation"`
		} `json:"symmetry_probes"`
		GF struct {
			Mul57x83 string `json:"0x57_times_0x83_hex"`
			XTime80  string `json:"xtime_0x80_hex"`
			MInvOK   bool   `json:"m_times_m_inverse_is_identity"`
		} `json:"gf_basic_examples"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatalf("parse vectors file: %v", err)
	}
	if doc.Schema != "argoseal-a2-t64-vectors-v1" || doc.Revision != "rev.1" {
		t.Errorf("schema/revision = %q/%q, want argoseal-a2-t64-vectors-v1/rev.1", doc.Schema, doc.Revision)
	}
	checks := []struct{ name, got, want string }{
		{"rc0", doc.Algorithm.C20c.RC0Hex, t64v2KATRC0Hex},
		{"rc1", doc.Algorithm.C20c.RC1Hex, t64v2KATRC1Hex},
		{"ak", doc.Kat.AKHex, t64v2KATAKHex},
		{"h_full", doc.Kat.HFullHex, t64v2KATHFullHex},
		{"p", doc.Kat.PHex, t64v2KATParamsHex},
		{"info_in", doc.Kat.InfoInHex, t64v2KATInLabelHex + t64v2KATParamsHex},
		{"info_out", doc.Kat.InfoOutHex, t64v2KATOutLabelHex + t64v2KATParamsHex},
		{"k_in", doc.Kat.KInHex, t64v2KATKInHex},
		{"k_out", doc.Kat.KOutHex, t64v2KATKOutHex},
		{"input", doc.Kat.InputHex, t64v2KATInputHex},
		{"after_c20c", doc.Kat.AfterC20cHex, t64v2KATAfterC20cHex},
		{"after_lambda", doc.Kat.AfterLambda, t64v2KATAfterLambdaHex},
		{"after_c20c_twice", doc.Kat.AfterC20cTwice, t64v2KATAfterC20cTwice},
		{"p_t_output", doc.Kat.PTOutputHex, t64v2KATAfterC20cTwice},
		{"output", doc.Kat.OutputHex, t64v2KATOutputHex},
		{"decrypt_output", doc.Kat.DecryptOutHex, t64v2KATInputHex},
		{"p_t(0)", doc.Fixed.Rows[0].PTOutputHex, t64v2KATZeroPTHex},
	}
	for _, c := range checks {
		if c.got != c.want {
			t.Errorf("docs vectors: %s = %q, want %q", c.name, c.got, c.want)
		}
	}
	if doc.Fixed.Rows[0].Name != "zero" || doc.Fixed.Rows[0].PTFixes {
		t.Errorf("docs vectors: zero probe does not record P_T(0) != 0 in rev.1")
	}
	if len(doc.Public) != len(t64v2PublicVectors) {
		t.Fatalf("docs vectors: %d public vectors, want %d", len(doc.Public), len(t64v2PublicVectors))
	}
	for i, v := range t64v2PublicVectors {
		got := doc.Public[i]
		if got.Name != v.name || got.InputHex != v.inputHex || got.RawC20Hex != v.rawC20Hex ||
			got.C20cHex != v.c20cHex || got.LambdaHex != v.lambdaHex || got.PTHex != v.ptHex {
			t.Errorf("docs vectors: public vector %d differs from Go test (%s)", i, v.name)
		}
	}
	if !doc.Symmetry.Known.C20RawCommutes || doc.Symmetry.Known.C20cCommutes ||
		doc.Symmetry.Known.LambdaCommutes || doc.Symmetry.Known.PTCommutes {
		t.Errorf("docs vectors: known column-rotation booleans = %+v, want raw C20 true and C20c/Lambda/P_T false", doc.Symmetry.Known)
	}
	wantC20 := [][]int{{0, 1}, {0, 2}, {0, 3}}
	wantLambda := [][]int{{1, 0}, {2, 0}, {3, 0}}
	if !t64v2IntPairsEqual(doc.Symmetry.Family.C20Raw, wantC20) ||
		len(doc.Symmetry.Family.C20c) != 0 || !t64v2IntPairsEqual(doc.Symmetry.Family.Lambda, wantLambda) ||
		len(doc.Symmetry.Family.PT) != 0 {
		t.Errorf("docs vectors: translation symmetry family differs from observed values")
	}
	if doc.GF.Mul57x83 != "c1" || doc.GF.XTime80 != "1b" || !doc.GF.MInvOK {
		t.Errorf("docs vectors: bad GF sanity block: %+v", doc.GF)
	}
}

func t64v2IntPairsEqual(a, b [][]int) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if len(a[i]) != 2 || len(b[i]) != 2 || a[i][0] != b[i][0] || a[i][1] != b[i][1] {
			return false
		}
	}
	return true
}

// TestT64V2QuarterRoundRFC8439 checks the forward and inverse QuarterRound
// against RFC 8439 §2.1.1's worked example.
func TestT64V2QuarterRoundRFC8439(t *testing.T) {
	a, b, c, d := t64v2QR(0x11111111, 0x01020304, 0x9b8d6f43, 0x01234567)
	if a != 0xea2a92f4 || b != 0xcb1cf8ce || c != 0x4581472e || d != 0x5881c4bb {
		t.Fatalf("QR = %08x %08x %08x %08x, want RFC 8439 ea2a92f4 cb1cf8ce 4581472e 5881c4bb", a, b, c, d)
	}
	a, b, c, d = t64v2QRInv(a, b, c, d)
	if a != 0x11111111 || b != 0x01020304 || c != 0x9b8d6f43 || d != 0x01234567 {
		t.Fatalf("QR^-1(QR) = %08x %08x %08x %08x, want original", a, b, c, d)
	}
}

// TestT64V2C20IndependentReference checks raw C20, C20c, and their inverses
// against a second, differently structured in-test formulation on random states.
func TestT64V2C20IndependentReference(t *testing.T) {
	rng := rand.New(rand.NewSource(0x7432_2026))
	for trial := 0; trial < 100; trial++ {
		var x [64]byte
		if _, err := rng.Read(x[:]); err != nil {
			t.Fatal(err)
		}
		got := T64V2C20(x)
		want := t64v2C20Reference(x)
		if got != want {
			t.Fatalf("trial %d: raw C20 differs from in-test reference:\n got %x\nwant %x", trial, got, want)
		}
		if back := T64V2C20Inverse(got); back != x {
			t.Fatalf("trial %d: C20^-1(C20(x)) != x", trial)
		}
		if y := t64v2C20ReferenceInverse(got); y != x {
			t.Fatalf("trial %d: reference inverse differs", trial)
		}

		// C20c is defined only as public xor masks around the reference C20.
		inmasked := [64]byte{}
		for i := range x {
			inmasked[i] = x[i] ^ t64v2RC0[i]
		}
		wantC20c := t64v2C20Reference(inmasked)
		for i := range wantC20c {
			wantC20c[i] ^= t64v2RC1[i]
		}
		gotC20c := T64V2C20c(x)
		if gotC20c != wantC20c {
			t.Fatalf("trial %d: C20c differs from independent masked-C20 reference", trial)
		}
		if back := T64V2C20cInverse(gotC20c); back != x {
			t.Fatalf("trial %d: C20c^-1(C20c(x)) != x", trial)
		}
		fromMasked := gotC20c
		for i := range fromMasked {
			fromMasked[i] ^= t64v2RC1[i]
		}
		refInv := t64v2C20ReferenceInverse(fromMasked)
		for i := range refInv {
			refInv[i] ^= t64v2RC0[i]
		}
		if refInv != x {
			t.Fatalf("trial %d: reference C20c inverse differs", trial)
		}
	}
}

// t64v2C20Reference is a deliberately different formulation of raw C20: local
// variables and literal index tuples instead of the production tuple helpers.
func t64v2C20Reference(x [64]byte) [64]byte {
	qr := func(a, b, c, d uint32) (uint32, uint32, uint32, uint32) {
		a = a + b
		d = d ^ a
		d = (d << 16) | (d >> 16)
		c = c + d
		b = b ^ c
		b = (b << 12) | (b >> 20)
		a = a + b
		d = d ^ a
		d = (d << 8) | (d >> 24)
		c = c + d
		b = b ^ c
		b = (b << 7) | (b >> 25)
		return a, b, c, d
	}
	var w [16]uint32
	for i := 0; i < 16; i++ {
		w[i] = uint32(x[4*i]) | uint32(x[4*i+1])<<8 | uint32(x[4*i+2])<<16 | uint32(x[4*i+3])<<24
	}
	for i := 0; i < 10; i++ {
		w[0], w[4], w[8], w[12] = qr(w[0], w[4], w[8], w[12])
		w[1], w[5], w[9], w[13] = qr(w[1], w[5], w[9], w[13])
		w[2], w[6], w[10], w[14] = qr(w[2], w[6], w[10], w[14])
		w[3], w[7], w[11], w[15] = qr(w[3], w[7], w[11], w[15])
		w[0], w[5], w[10], w[15] = qr(w[0], w[5], w[10], w[15])
		w[1], w[6], w[11], w[12] = qr(w[1], w[6], w[11], w[12])
		w[2], w[7], w[8], w[13] = qr(w[2], w[7], w[8], w[13])
		w[3], w[4], w[9], w[14] = qr(w[3], w[4], w[9], w[14])
	}
	var out [64]byte
	for i := 0; i < 16; i++ {
		out[4*i] = byte(w[i])
		out[4*i+1] = byte(w[i] >> 8)
		out[4*i+2] = byte(w[i] >> 16)
		out[4*i+3] = byte(w[i] >> 24)
	}
	return out
}

func t64v2C20ReferenceInverse(x [64]byte) [64]byte {
	qri := func(a, b, c, d uint32) (uint32, uint32, uint32, uint32) {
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
	var w [16]uint32
	for i := 0; i < 16; i++ {
		w[i] = uint32(x[4*i]) | uint32(x[4*i+1])<<8 | uint32(x[4*i+2])<<16 | uint32(x[4*i+3])<<24
	}
	for i := 0; i < 10; i++ {
		w[0], w[5], w[10], w[15] = qri(w[0], w[5], w[10], w[15])
		w[1], w[6], w[11], w[12] = qri(w[1], w[6], w[11], w[12])
		w[2], w[7], w[8], w[13] = qri(w[2], w[7], w[8], w[13])
		w[3], w[4], w[9], w[14] = qri(w[3], w[4], w[9], w[14])
		w[0], w[4], w[8], w[12] = qri(w[0], w[4], w[8], w[12])
		w[1], w[5], w[9], w[13] = qri(w[1], w[5], w[9], w[13])
		w[2], w[6], w[10], w[14] = qri(w[2], w[6], w[10], w[14])
		w[3], w[7], w[11], w[15] = qri(w[3], w[7], w[11], w[15])
	}
	var out [64]byte
	for i := 0; i < 16; i++ {
		out[4*i] = byte(w[i])
		out[4*i+1] = byte(w[i] >> 8)
		out[4*i+2] = byte(w[i] >> 16)
		out[4*i+3] = byte(w[i] >> 24)
	}
	return out
}

// TestT64V2GFAndLambda checks the GF(2^8) basics, table consistency, both
// M*M^{-1} products, sigma bijectivity, linearity and Lambda inverses.
func TestT64V2GFAndLambda(t *testing.T) {
	if got := t64v2GFMulSlow(0x57, 0x83); got != 0xc1 {
		t.Errorf("0x57 * 0x83 = %02x, want c1 (AES field example)", got)
	}
	if got := t64v2GFMulSlow(0x80, 0x02); got != 0x1b {
		t.Errorf("xtime(0x80) = %02x, want 1b", got)
	}
	for k := 0; k < 4; k++ {
		for v := 0; v < 256; v++ {
			if got, want := t64v2MulM2[k][v], t64v2GFMulSlow(byte(v), t64v2M[0][k]); got != want {
				t.Fatalf("M table[%d][%02x] = %02x, want %02x", k, v, got, want)
			}
			if got, want := t64v2MulI[k][v], t64v2GFMulSlow(byte(v), t64v2MInv[0][k]); got != want {
				t.Fatalf("M^-1 table[%d][%02x] = %02x, want %02x", k, v, got, want)
			}
		}
	}
	for i := 0; i < 4; i++ {
		for j := 0; j < 4; j++ {
			var p, q byte
			for k := 0; k < 4; k++ {
				p ^= t64v2GFMulSlow(t64v2M[i][k], t64v2MInv[k][j])
				q ^= t64v2GFMulSlow(t64v2MInv[i][k], t64v2M[k][j])
			}
			want := byte(0)
			if i == j {
				want = 1
			}
			if p != want || q != want {
				t.Errorf("M*M^-1 [%d][%d] = %02x, M^-1*M = %02x, want %02x", i, j, p, q, want)
			}
		}
	}

	// sigma is a bijection on {0..63}, and its documented inverse formula
	// n = 13*(m-17) mod 64 recovers n from m = sigma(n).
	var seen [64]bool
	for n := 0; n < 64; n++ {
		m := (5*n + 17) & 63
		if seen[m] {
			t.Fatalf("sigma(%d)=%d collides", n, m)
		}
		seen[m] = true
		inv := (13 * ((m - 17 + 64) & 63)) & 63
		if inv != n {
			t.Errorf("sigma inverse formula: n=%d, m=%d, got %d", n, m, inv)
		}
	}
	for i, ok := range seen {
		if !ok {
			t.Errorf("sigma misses output %d", i)
		}
	}

	var asc [64]byte
	copy(asc[:], bytesFrom0to63())
	var sig [64]byte
	copy(sig[:], asc[:])
	t64v2Sigma(&sig)
	for n := 0; n < 64; n++ {
		if sig[(5*n+17)&63] != asc[n] {
			t.Errorf("sigma does not place input %d at output %d", n, (5*n+17)&63)
		}
	}
	t64v2SigmaInv(&sig)
	if sig != asc {
		t.Errorf("sigmaInv(sigma(x)) != x")
	}

	rng := rand.New(rand.NewSource(0x1a2b3c4d))
	for trial := 0; trial < 40; trial++ {
		var a, b [64]byte
		if _, err := rng.Read(a[:]); err != nil {
			t.Fatal(err)
		}
		if _, err := rng.Read(b[:]); err != nil {
			t.Fatal(err)
		}
		if got := T64V2LambdaInverse(T64V2Lambda(a)); got != a {
			t.Fatalf("trial %d: Lambda^-1(Lambda(a)) != a", trial)
		}
		if got := T64V2Lambda(T64V2LambdaInverse(a)); got != a {
			t.Fatalf("trial %d: Lambda(Lambda^-1(a)) != a", trial)
		}
		var ab [64]byte
		for i := range ab {
			ab[i] = a[i] ^ b[i]
		}
		la, lb, lab := T64V2Lambda(a), T64V2Lambda(b), T64V2Lambda(ab)
		for i := range lab {
			if lab[i] != la[i]^lb[i] {
				t.Fatalf("trial %d: Lambda is not GF(2)-linear at byte %d", trial, i)
			}
		}
		// Lambda must not be the identity; one simple sample suffices here.
		if trial == 0 && T64V2Lambda(a) == a {
			t.Errorf("Lambda fixed a random input (unlikely; check implementation)")
		}
	}
	if got := T64V2LambdaInverse(asc); T64V2Lambda(got) != asc {
		t.Errorf("ascending vector round trip failed")
	}
}

// bytesFrom0to63 is a tiny helper kept separate from test data so the sigma
// test does not depend on package globals.
func bytesFrom0to63() []byte {
	b := make([]byte, 64)
	for i := range b {
		b[i] = byte(i)
	}
	return b
}

// TestT64V2FrameRoundTripAndBoundaries covers lengths 0..200 and larger block
// boundaries, input immutability/non-aliasing, untouched tails, block
// independence, wrong keys/tamper, key separation and clear.
func TestT64V2FrameRoundTripAndBoundaries(t *testing.T) {
	c := t64v2TestCipher(t)
	defer c.clear()

	lengths := []int{0, 1, 63, 64, 65, 127, 128, 129, 191, 192, 193, 255, 256, 257,
		511, 512, 513, 1023, 1024, 1025, 4096, 4097, (1 << 20) + 63, (1 << 20) + 64}
	for i := 0; i <= 200; i++ {
		lengths = append(lengths, i)
	}
	rng := rand.New(rand.NewSource(0x6464_2026))
	for _, n := range lengths {
		in := make([]byte, n)
		if _, err := rng.Read(in); err != nil {
			t.Fatal(err)
		}
		orig := append([]byte(nil), in...)
		out := c.forwardFrame(in)
		if len(out) != n {
			t.Fatalf("length %d: forward returned %d bytes", n, len(out))
		}
		if !bytes.Equal(in, orig) {
			t.Fatalf("length %d: forwardFrame modified input", n)
		}
		if n > 0 && &out[0] == &in[0] {
			t.Fatalf("length %d: forwardFrame aliased input", n)
		}
		tail := n % 64
		if tail != 0 && !bytes.Equal(out[n-tail:], orig[n-tail:]) {
			t.Fatalf("length %d: tail of %d bytes was modified", n, tail)
		}
		if n < 64 && !bytes.Equal(out, orig) {
			t.Fatalf("length %d: sub-block frame must be copied verbatim", n)
		}
		if tail != 0 && n > 0 && &out[n-tail] == &in[n-tail] {
			t.Fatalf("length %d: tail aliases input", n)
		}
		// Each complete block is transformed independently by the same EM block.
		for off := 0; off+64 <= n; off += 64 {
			blockOut := c.forwardFrame(in[off : off+64])
			if !bytes.Equal(out[off:off+64], blockOut) {
				t.Fatalf("length %d: block at %d is not independently transformed", n, off)
			}
		}

		outCopy := append([]byte(nil), out...)
		back := c.inverseFrame(out)
		if !bytes.Equal(back, orig) {
			t.Fatalf("length %d: inverseFrame(forwardFrame(x)) != x", n)
		}
		if !bytes.Equal(out, outCopy) {
			t.Fatalf("length %d: inverseFrame modified its input", n)
		}
		if n > 0 && &back[0] == &out[0] {
			t.Fatalf("length %d: inverseFrame aliased input", n)
		}
		if tail != 0 && !bytes.Equal(back[n-tail:], orig[n-tail:]) {
			t.Fatalf("length %d: inverse did not preserve tail", n)
		}
		// Mutating the returned slice must not affect the caller's input.
		if n > 0 {
			out[0] ^= 0xff
			if !bytes.Equal(in, orig) {
				t.Fatalf("length %d: output slice shares storage with input", n)
			}
		}
	}

	// Wrong AK and wrong H_full must not decrypt the frame to the plaintext.
	ak := t64v2Unhex(t, t64v2KATAKHex)
	var akArr [32]byte
	copy(akArr[:], ak)
	h := sha256.Sum256([]byte(t64v2KATHeaderASCII))
	badAK := akArr
	badAK[0] ^= 1
	badH := h
	badH[0] ^= 1
	cBadAK, err := newT64V2Cipher(badAK, h)
	if err != nil {
		t.Fatal(err)
	}
	defer cBadAK.clear()
	cBadH, err := newT64V2Cipher(akArr, badH)
	if err != nil {
		t.Fatal(err)
	}
	defer cBadH.clear()

	msg := make([]byte, 192)
	if _, err := rng.Read(msg); err != nil {
		t.Fatal(err)
	}
	ct := c.forwardFrame(msg)
	if bytes.Equal(ct, msg) {
		t.Fatalf("ciphertext equals plaintext")
	}
	if bytes.Equal(c.forwardFrame(msg), cBadAK.forwardFrame(msg)) {
		t.Errorf("different AK produced the same ciphertext")
	}
	if bytes.Equal(c.forwardFrame(msg), cBadH.forwardFrame(msg)) {
		t.Errorf("different H_full produced the same ciphertext")
	}
	if bytes.Equal(cBadAK.inverseFrame(ct), msg) {
		t.Errorf("wrong AK decrypted to plaintext")
	}
	if bytes.Equal(cBadH.inverseFrame(ct), msg) {
		t.Errorf("wrong H_full decrypted to plaintext")
	}
	tampered := append([]byte(nil), ct...)
	tampered[0] ^= 0x01
	if bytes.Equal(c.inverseFrame(tampered), msg) {
		t.Errorf("one-bit tampered ciphertext decrypted to plaintext")
	}

	// Different AK or H_full gives different K_in and K_out, and K_in != K_out.
	if c.kIn == cBadAK.kIn || c.kOut == cBadAK.kOut {
		t.Errorf("changing AK did not change both whitening keys")
	}
	if c.kIn == cBadH.kIn || c.kOut == cBadH.kOut {
		t.Errorf("changing H_full did not change both whitening keys")
	}

	// Zero AK is not forbidden: HKDF accepts it and yields two non-zero,
	// distinct keys.
	var zero32 [32]byte
	cZero, err := newT64V2Cipher(zero32, zero32)
	if err != nil {
		t.Fatalf("all-zero AK/H_full rejected: %v", err)
	}
	var zero64 [64]byte
	if cZero.kIn == zero64 || cZero.kOut == zero64 || cZero.kIn == cZero.kOut {
		t.Errorf("all-zero AK/H_full produced degenerate whitening keys")
	}
	zmsg := append([]byte(nil), msg...)
	if !bytes.Equal(cZero.inverseFrame(cZero.forwardFrame(zmsg)), zmsg) {
		t.Errorf("all-zero AK/H_full round trip failed")
	}

	// clear erases both keys and is idempotent.
	var savedIn, savedOut [64]byte
	savedIn, savedOut = c.kIn, c.kOut
	c.clear()
	if c.kIn != zero64 || c.kOut != zero64 {
		t.Errorf("clear did not erase both whitening keys")
	}
	c.clear()
	if c.inverseFrame(c.forwardFrame(msg)) == nil {
		t.Errorf("cleared cipher returned nil frame")
	}
	c.kIn, c.kOut = savedIn, savedOut
}

// t64v2WordGridTranslation moves the 32-bit word at grid position (r,c) to
// (r+dr,c+dc) mod 4. Word index 4*r+c in the ChaCha state, little-endian.
func t64v2WordGridTranslation(x [64]byte, dr, dc int) [64]byte {
	var out [64]byte
	for r := 0; r < 4; r++ {
		for c := 0; c < 4; c++ {
			src := 4 * (4*r + c)
			dst := 4 * (4*((r+dr)&3) + ((c + dc) & 3))
			copy(out[dst:dst+4], x[src:src+4])
		}
	}
	return out
}

// t64v2KnownColumnRotation is λ: cyclically shift the four 128-bit columns by
// two positions in every row (output word (r,c) = input word (r,(c+2) mod 4)).
// This is the "column rotation by two positions" invariant discussed in the
// red-team notes for ChaCha; it is NOT a rotation of the words *inside* a
// 128-bit column, which does not commute with QuarterRound.
func t64v2KnownColumnRotation(x [64]byte) [64]byte {
	return t64v2WordGridTranslation(x, 0, 2)
}

// TestT64V2SymmetryProbes checks (a) the known ChaCha column rotation commutes
// with raw C20, (b) it does not commute with rev.1 C20c, Lambda, or P_T, and
// (c) a small family of 15 non-identity word-grid translations for all four
// functions. These are specific symmetry probes on finite samples. They do NOT
// prove the absence of other linear symmetries, invariant subspaces or
// low-rank commutants; that remains G3 work.
func TestT64V2SymmetryProbes(t *testing.T) {
	x := [64]byte{}
	for i := range x {
		x[i] = byte(i)
	}
	lx := t64v2KnownColumnRotation(x)
	if got := t64v2HexBlock(lx); got != t64v2KnownLambdaXHex {
		t.Fatalf("lambda(x) = %s, want %s", got, t64v2KnownLambdaXHex)
	}
	if lx == x {
		t.Fatalf("lambda is the identity on x; wrong column rotation")
	}
	if t64v2KnownColumnRotation(lx) != x {
		t.Fatalf("lambda^2 != identity")
	}

	raw := T64V2C20(x)
	if got := t64v2HexBlock(T64V2C20(lx)); got != t64v2KnownC20RawOfLambdaXHex {
		t.Errorf("raw C20(lambda(x)) = %s, want %s", got, t64v2KnownC20RawOfLambdaXHex)
	}
	if got := t64v2HexBlock(t64v2KnownColumnRotation(raw)); got != t64v2KnownLambdaOfC20RawXHex {
		t.Errorf("lambda(raw C20(x)) = %s, want %s", got, t64v2KnownLambdaOfC20RawXHex)
	}
	if T64V2C20(lx) != t64v2KnownColumnRotation(raw) {
		t.Errorf("raw C20 does not commute with the known column rotation")
	}

	c2 := T64V2C20c(x)
	if got := t64v2HexBlock(T64V2C20c(lx)); got != t64v2KnownC20cOfLambdaXHex {
		t.Errorf("C20c(lambda(x)) = %s, want %s", got, t64v2KnownC20cOfLambdaXHex)
	}
	if got := t64v2HexBlock(t64v2KnownColumnRotation(c2)); got != t64v2KnownLambdaOfC20cXHex {
		t.Errorf("lambda(C20c(x)) = %s, want %s", got, t64v2KnownLambdaOfC20cXHex)
	}
	if T64V2C20c(lx) == t64v2KnownColumnRotation(c2) {
		t.Errorf("rev.1 C20c unexpectedly still commutes with the known column rotation")
	}

	p := T64V2PublicPermutation(x)
	if got := t64v2HexBlock(T64V2PublicPermutation(lx)); got != t64v2KnownPTOfLambdaXHex {
		t.Errorf("P_T(lambda(x)) = %s, want %s", got, t64v2KnownPTOfLambdaXHex)
	}
	if got := t64v2HexBlock(t64v2KnownColumnRotation(p)); got != t64v2KnownLambdaOfPTXHex {
		t.Errorf("lambda(P_T(x)) = %s, want %s", got, t64v2KnownLambdaOfPTXHex)
	}
	if T64V2PublicPermutation(lx) == t64v2KnownColumnRotation(p) {
		t.Errorf("P_T rev.1 unexpectedly commutes with the known column rotation")
	}
	if T64V2C20(lx) != t64v2KnownColumnRotation(raw) {
		t.Errorf("raw C20 symmetry check failed")
	}
	// Lambda and P_T of this sample.
	if T64V2Lambda(lx) == t64v2KnownColumnRotation(T64V2Lambda(x)) {
		t.Errorf("Lambda unexpectedly commutes with the column rotation")
	}

	// Column shifts (0,1),(0,2),(0,3) commute with raw C20 on random samples;
	// the rev.1 wrapped/whole functions should not inherit that symmetry.
	rng := rand.New(rand.NewSource(0xc01a_b0a7))
	for trial := 0; trial < 16; trial++ {
		var y [64]byte
		if _, err := rng.Read(y[:]); err != nil {
			t.Fatal(err)
		}
		for dc := 1; dc <= 3; dc++ {
			ly := t64v2WordGridTranslation(y, 0, dc)
			if T64V2C20(ly) != t64v2WordGridTranslation(T64V2C20(y), 0, dc) {
				t.Fatalf("trial %d: raw C20 does not commute with column shift dc=%d", trial, dc)
			}
		}
		ly := t64v2KnownColumnRotation(y)
		if T64V2PublicPermutation(ly) == t64v2KnownColumnRotation(T64V2PublicPermutation(y)) {
			t.Fatalf("trial %d: P_T commutes with the known column rotation", trial)
		}
	}

	// Complete the small word-grid translation family on the ascending sample,
	// matching the independently generated lists in the JSON vectors.
	c20List := t64v2CommutingTranslations(T64V2C20, x)
	if !t64v2IntPairsEqual(c20List, [][]int{{0, 1}, {0, 2}, {0, 3}}) {
		t.Errorf("raw C20 commuting translations = %v, want [[0 1] [0 2] [0 3]]", c20List)
	}
	if got := t64v2CommutingTranslations(T64V2C20c, x); len(got) != 0 {
		t.Errorf("C20c commuting translations = %v, want none", got)
	}
	if got := t64v2CommutingTranslations(T64V2Lambda, x); !t64v2IntPairsEqual(got, [][]int{{1, 0}, {2, 0}, {3, 0}}) {
		t.Errorf("Lambda commuting translations = %v, want row shifts [[1 0] [2 0] [3 0]]", got)
	}
	if got := t64v2CommutingTranslations(T64V2PublicPermutation, x); len(got) != 0 {
		t.Errorf("P_T commuting translations = %v, want none", got)
	}
}

func t64v2CommutingTranslations(fn func([64]byte) [64]byte, x [64]byte) [][]int {
	var out [][]int
	fx := fn(x)
	for dr := 0; dr < 4; dr++ {
		for dc := 0; dc < 4; dc++ {
			if dr == 0 && dc == 0 {
				continue
			}
			tx := t64v2WordGridTranslation(x, dr, dc)
			if fn(tx) == t64v2WordGridTranslation(fx, dr, dc) {
				out = append(out, []int{dr, dc})
			}
		}
	}
	return out
}

// FuzzT64V2RoundTrip checks forward/inverse round trip, input immutability and
// tail preservation on arbitrary frames up to 64 KiB. Run with:
//
//	go test -run '^$' -fuzz '^FuzzT64V2RoundTrip$' -fuzztime 30s .
func FuzzT64V2RoundTrip(f *testing.F) {
	for _, n := range []int{0, 1, 63, 64, 65, 127, 128, 129, 255, 256, 257} {
		seed := make([]byte, n)
		for i := range seed {
			seed[i] = byte(i*17 + 3)
		}
		f.Add(seed)
	}
	c, err := t64v2NewTestCipher()
	if err != nil {
		f.Fatalf("newT64V2Cipher: %v", err)
	}
	f.Fuzz(func(t *testing.T, frame []byte) {
		if len(frame) > 1<<16 {
			t.Skip()
		}
		orig := append([]byte(nil), frame...)
		out := c.forwardFrame(frame)
		if !bytes.Equal(frame, orig) {
			t.Fatalf("forwardFrame modified input")
		}
		if len(out) != len(frame) {
			t.Fatalf("length changed: %d -> %d", len(frame), len(out))
		}
		if tail := len(frame) % 64; tail != 0 && !bytes.Equal(out[len(out)-tail:], orig[len(orig)-tail:]) {
			t.Fatalf("tail modified")
		}
		back := c.inverseFrame(out)
		if !bytes.Equal(back, orig) {
			t.Fatalf("round trip failed")
		}
	})
}

// BenchmarkT64V2Block measures the production block path including the frame
// allocation/copy at 64 bytes. The standalone lab (cmd/t64lab) reports full
// throughput numbers.
func BenchmarkT64V2Block(b *testing.B) {
	ak := t64v2UnhexB(b)
	var akArr [32]byte
	copy(akArr[:], ak)
	h := sha256.Sum256([]byte(t64v2KATHeaderASCII))
	c, err := newT64V2Cipher(akArr, h)
	if err != nil {
		b.Fatal(err)
	}
	defer c.clear()
	in := make([]byte, 64)
	b.SetBytes(64)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = c.forwardFrame(in)
	}
}

func t64v2UnhexB(b *testing.B) []byte {
	b.Helper()
	x, err := hex.DecodeString(t64v2KATAKHex)
	if err != nil {
		b.Fatal(err)
	}
	return x
}
