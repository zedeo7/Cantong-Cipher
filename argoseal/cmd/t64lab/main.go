// Command t64lab is the standalone G0-G2 validation harness for the
// EXPERIMENTAL T64-2 / TEM-512 candidate, revision rev.1.
//
// It checks KATs, random round trips, avalanche, output-bit bias, fixed-point
// probes, a few specific symmetry probes, and single-thread throughput. It does
// NOT perform cryptanalysis and must never be presented as a security gate or a
// proof that T64-2 is secure. G3 work is explicitly listed as not completed in
// the output.
//
// Usage (from the argoseal module root):
//
//	go run -mod=vendor ./cmd/t64lab -quick
//	go run -mod=vendor ./cmd/t64lab -quick -json
//	go run -mod=vendor ./cmd/t64lab
package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"math"
	"math/bits"
	"math/rand"
	"os"
	"runtime"
	"time"

	"golang.org/x/crypto/sha3"

	"argoseal"
)

const (
	candidateName = "T64-2 / TEM-512 rev.1 (EXPERIMENTAL, not validated for production)"

	katAKHex       = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
	katHeaderASCII = "ArgoSeal A2 T64-2 KAT header"
	katHFullHex    = "ad8f47f077b2fe3dd61a3205018bb4981aec57810c55affec2f5ca18a2495d7b"
	katParamsHex   = "0005000200010001"
	katInLabel     = "ARGSEAL3/tensor64-v2/key-in/v1\x00"
	katOutLabel    = "ARGSEAL3/tensor64-v2/key-out/v1\x00"
	permLabel      = "ARGSEAL3/tensor64-v2/perm-const/v1\x00"

	katKInHex  = "96d3084729de90d539573aa13cb86c5abe1f1ff20b7f1cafdd9faa4d8df98ff493130f2483d804b8a630cddc6139d1c4ea4b1c6eb473fd998b510c6b90aae456"
	katKOutHex = "be4062d3508e7fb5a81527c076c5c8334ceca4a98d1f84ab59ce009441d1e44e584c90dcd52ab90c4913c0c16ba5ccadb6e315804ba432cb2e572445e43d5c45"
	katRC0Hex  = "9c48ee7bf84c0fdc102adeb835045152a0d26ebb6910ced948f77f320d04ca9ad4e4489ccde067ccef28789cec901d66268600a07438dcdbbd142723a67e9f4d"
	katRC1Hex  = "8d61a4dd7cb2355d1beb3a29b7f95a6464a9104e18663ba60265fb928fbac194869145fc2629b2a3daf6555cc1746c7adf4a47613cee4b8eaf9ba1255b93d32a"

	katInputHex       = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f"
	katAfterC20cHex   = "717d5cab7bda438d667ef5cf314864393573d897f5ca796282ca210bf29173ffb70600bbd21b462e170543a7d27852312be7c76426414d45f95112ac5cd41724"
	katAfterLambda    = "493ec38d59db9a56e5c5fe366c20bedac3e01b03ed89e639876e1c72f2c1010bdf79a73bc4dd160606ad26b7a6ae7977d3be9e8bf1a05f68b0e58ae1bcc55682"
	katAfterC20cTwice = "51d05962a5c3d638f3a9a8ace6daa8acba2b195c4c6575452ee0845b57a793715bddae133c410062be0ff630506a748da64d224fc3d142e53b8edf9624b68b17"
	katOutputHex      = "6d057983023a2bd04a086942fedfff04ea4ae244da1a2758dc9ab4a7073cf0639f5767dbc52f3a6cdfcef3b2a62d6439d0477e0f65e0c351068b58acfd295a8d"

	katZeroC20RawHex = "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
	katZeroC20cHex   = "2259ed3143a49339eeecb398fa144fbd2059d21d6576124062e7b9cea1c987a894ec01944494b5862bba66184ca84de9ef015afd879c2efe4faa782d19369739"
	katZeroPTHex     = "696e15b8b41d8ca93948d13fac9c0b3a927ca99c70c600fa71d8e48524200297140b59535dcb1996c65f5637b8ed7b94cac516894cc0735de0ca06df95afd45c"
)

var sink []byte

type environment struct {
	GoVersion         string `json:"go_version"`
	GOOS              string `json:"goos"`
	GOARCH            string `json:"goarch"`
	NumCPU            int    `json:"num_cpu"`
	GOMAXPROCS        int    `json:"gomaxprocs_used"`
	ProcessorIdentEnv string `json:"processor_identifier_env"`
	Note              string `json:"note"`
}

type katResult struct {
	Pass                        bool     `json:"pass"`
	AKHex                       string   `json:"ak_hex"`
	HFullHex                    string   `json:"h_full_hex"`
	KInHex                      string   `json:"k_in_hex"`
	KOutHex                     string   `json:"k_out_hex"`
	RC0Hex                      string   `json:"rc0_hex"`
	RC1Hex                      string   `json:"rc1_hex"`
	InputHex                    string   `json:"input_hex"`
	AfterC20cHex                string   `json:"after_c20c_hex"`
	AfterLambdaHex              string   `json:"after_lambda_hex"`
	AfterC20cTwiceHex           string   `json:"after_c20c_twice_hex"`
	OutputHex                   string   `json:"output_hex"`
	ExpectedOutputHex           string   `json:"expected_output_hex"`
	IndependentKDFMatch         bool     `json:"independent_kdf_match"`
	IndependentRCAndC20cWrapper bool     `json:"independent_rc_and_c20c_wrapper_match"`
	InverseRoundTrip            bool     `json:"inverse_round_trip"`
	Failures                    []string `json:"failures,omitempty"`
}

type roundTripResult struct {
	Pass               bool     `json:"pass"`
	Cases              int      `json:"cases"`
	ForwardInversePass int      `json:"forward_inverse_pass"`
	InverseForwardPass int      `json:"inverse_forward_pass"`
	MaxFrameBytes      int      `json:"max_frame_bytes"`
	LengthsCovered     []int    `json:"fixed_boundary_lengths"`
	InputUnchanged     bool     `json:"input_unchanged_checked"`
	TailPreserved      bool     `json:"tail_preserved_checked"`
	NoInputAliasing    bool     `json:"no_input_aliasing_checked"`
	Failures           []string `json:"failures,omitempty"`
}

type avalancheResult struct {
	Samples        int     `json:"samples"`
	BitsPerBlock   int     `json:"bits_per_block"`
	Mean           float64 `json:"mean_bit_flips"`
	StdDev         float64 `json:"stddev"`
	StdDevKind     string  `json:"stddev_kind"`
	Min            int     `json:"min_bit_flips"`
	Max            int     `json:"max_bit_flips"`
	ExpectedMean   float64 `json:"expected_mean_if_independent_bits"`
	ExpectedStdDev float64 `json:"expected_stddev_if_independent_bits"`
	Histogram      []int   `json:"histogram_bit_flips_0_to_512"`
	Method         string  `json:"method"`
}

type bitBiasResult struct {
	Samples                int     `json:"samples"`
	BitsPerBlock           int     `json:"bits_per_block"`
	OverallOneProb         float64 `json:"overall_one_probability"`
	MinBitOneProb          float64 `json:"min_per_bit_one_probability"`
	MaxBitOneProb          float64 `json:"max_per_bit_one_probability"`
	MaxAbsDeviation        float64 `json:"max_abs_deviation_from_half"`
	MaxDeviationBit        int     `json:"max_deviation_bit_index"`
	ChiSquare              float64 `json:"chi_square"`
	ChiSquareDF            int     `json:"chi_square_df"`
	ChiSquareReferenceMean float64 `json:"chi_square_reference_mean_if_unbiased"`
	ChiSquareReferenceStd  float64 `json:"chi_square_reference_std_if_unbiased"`
	BitOneCounts           []int   `json:"bit_one_counts"`
	Method                 string  `json:"method"`
}

type fixedProbe struct {
	Name        string `json:"name"`
	IsFixedByPT bool   `json:"is_fixed_by_p_t"`
	PTOutputHex string `json:"p_t_output_hex"`
}

type fixedPointResult struct {
	Probes            []fixedProbe `json:"probes"`
	AnyProbeFixed     bool         `json:"any_probe_fixed"`
	ZeroFixedByRawC20 bool         `json:"zero_fixed_by_raw_c20"`
	ZeroFixedByC20c   bool         `json:"zero_fixed_by_c20c"`
	ZeroFixedByPT     bool         `json:"zero_fixed_by_p_t"`
	Rev0Observation   string       `json:"rev0_observation"`
	Note              string       `json:"note"`
}

type translation struct {
	DR int `json:"dr"`
	DC int `json:"dc"`
}

type symmetryResult struct {
	LambdaDefinition  string `json:"lambda_definition"`
	LambdaDR          int    `json:"lambda_dr"`
	LambdaDC          int    `json:"lambda_dc"`
	C20Commutes       bool   `json:"c20_raw_commutes_with_lambda"`
	C20cCommutes      bool   `json:"c20c_commutes_with_lambda"`
	LambdaCommutes    bool   `json:"lambda_commutes_with_lambda"`
	PTCommutes        bool   `json:"p_t_commutes_with_lambda"`
	PTOfLambdaXHex    string `json:"p_t_of_lambda_x_hex"`
	LambdaOfPTXHex    string `json:"lambda_of_p_t_x_hex"`
	TranslationFamily struct {
		SampleInputHex string        `json:"sample_input_hex"`
		C20Raw         []translation `json:"c20_raw_commuting_translations"`
		C20c           []translation `json:"c20c_commuting_translations"`
		Lambda         []translation `json:"lambda_commuting_translations"`
		PT             []translation `json:"p_t_commuting_translations"`
	} `json:"word_grid_translation_family"`
	Note string `json:"note"`
}

type perfResult struct {
	BufferBytes         int       `json:"buffer_bytes"`
	Runs                int       `json:"runs"`
	ForwardSeconds      []float64 `json:"forward_seconds"`
	InverseSeconds      []float64 `json:"inverse_seconds"`
	ForwardMBPerSec     float64   `json:"forward_mb_per_sec_median"`
	InverseMBPerSec     float64   `json:"inverse_mb_per_sec_median"`
	ForwardBlocksPerSec float64   `json:"forward_blocks_per_sec_median"`
	InverseBlocksPerSec float64   `json:"inverse_blocks_per_sec_median"`
	Aggregate           string    `json:"aggregate"`
	RoundTripOK         bool      `json:"round_trip_ok"`
	Method              string    `json:"method"`
	Machine             string    `json:"machine"`
}

type labReport struct {
	Tool           string           `json:"tool"`
	Candidate      string           `json:"candidate"`
	Status         string           `json:"status"`
	Mode           string           `json:"mode"`
	Seed           uint64           `json:"seed"`
	GeneratedAtUTC string           `json:"generated_at_utc"`
	Environment    environment      `json:"environment"`
	KAT            katResult        `json:"kat"`
	RoundTrip      roundTripResult  `json:"round_trip"`
	Avalanche      avalancheResult  `json:"avalanche"`
	BitBias        bitBiasResult    `json:"bit_bias"`
	FixedPoints    fixedPointResult `json:"fixed_points"`
	Symmetry       symmetryResult   `json:"symmetry"`
	Performance    perfResult       `json:"performance"`
	G3NotCompleted []string         `json:"g3_not_completed"`
	OverallPass    bool             `json:"overall_pass"`
	Disclaimer     string           `json:"disclaimer"`
}

var g3NotCompleted = []string{
	"Full-round and reduced-round differential/linear trail bounds with MILP/SAT/SMT (including ARX-aware models): NOT performed.",
	"Algebraic degree, division property, integral/zero-sum, impossible-differential and boomerang analysis: NOT performed.",
	"Complete invariant-subspace / affine-subspace / low-rank commutant search for P_T beyond the named column rotation and the 15 word-grid translations: NOT performed.",
	"Statistical differential/linear/rotational distinguishers with specified query/time advantage, key recovery, MITM, slide and related-key analysis: NOT performed.",
	"Exact query-model accounting or proof for two-key Even-Mansour with HKDF-derived K_in/K_out (shared 256-bit AK root); RKA and quantum/QROM security: NOT established.",
	"Independent human cryptanalysis, comparison with the Mennink-Neves EM-ChaCha distinguisher at full scale, and external implementation review: NOT performed.",
	"Full side-channel / fault-injection (DFA etc.) evaluation: NOT performed.",
	"G4/G5 public expert review, external audit and AEAD-composition proof: NOT performed.",
}

func main() {
	quick := flag.Bool("quick", false, "use small sample counts and short benchmark")
	jsonOut := flag.Bool("json", false, "emit a single JSON document")
	seed := flag.Uint64("seed", 0x74322026, "deterministic PRNG seed for inputs/keys (not cryptographic)")
	avalancheFlag := flag.Int("avalanche-samples", 0, "avalanche samples (0 = mode default)")
	biasFlag := flag.Int("bias-samples", 0, "output-bit bias samples (0 = mode default)")
	roundFlag := flag.Int("roundtrip-samples", 0, "round-trip cases (0 = mode default)")
	benchMiBFlag := flag.Int("bench-mib", 0, "performance buffer size in MiB (0 = mode default)")
	benchRunsFlag := flag.Int("bench-runs", 0, "performance runs per direction (0 = mode default)")
	flag.Parse()

	mode := "full"
	avalancheSamples, biasSamples, roundTripSamples, benchMiB, benchRuns := 4096, 8192, 2048, 16, 3
	if *quick {
		mode = "quick"
		avalancheSamples, biasSamples, roundTripSamples, benchMiB, benchRuns = 256, 512, 128, 2, 2
	}
	if *avalancheFlag > 0 {
		avalancheSamples = *avalancheFlag
	}
	if *biasFlag > 0 {
		biasSamples = *biasFlag
	}
	if *roundFlag > 0 {
		roundTripSamples = *roundFlag
	}
	if *benchMiBFlag > 0 {
		benchMiB = *benchMiBFlag
	}
	if *benchRunsFlag > 0 {
		benchRuns = *benchRunsFlag
	}

	// The lab reports single-thread throughput. All bootstrapping and sample
	// generation is single-goroutine as well.
	runtime.GOMAXPROCS(1)

	env := environment{
		GoVersion:         runtime.Version(),
		GOOS:              runtime.GOOS,
		GOARCH:            runtime.GOARCH,
		NumCPU:            runtime.NumCPU(),
		GOMAXPROCS:        runtime.GOMAXPROCS(0),
		ProcessorIdentEnv: os.Getenv("PROCESSOR_IDENTIFIER"),
		Note:              "throughput is single-threaded (GOMAXPROCS=1) and includes frame output allocation/copy",
	}

	rep := labReport{
		Tool:           "t64lab",
		Candidate:      candidateName,
		Status:         "local G0-G2 harness only; NOT a security validation, NOT a gate decision, G3 incomplete",
		Mode:           mode,
		Seed:           *seed,
		GeneratedAtUTC: time.Now().UTC().Format(time.RFC3339),
		Environment:    env,
		G3NotCompleted: g3NotCompleted,
		Disclaimer: "T64-2/TEM-512 is an unvalidated research candidate. " +
			"KAT, round trips, avalanche, bit bias, fixed-point and symmetry probes are consistency/statistical checks; " +
			"they cannot prove security. G3 cryptanalysis and G4/G5 external review remain outstanding.",
	}

	rep.KAT = runKAT()
	rng := rand.New(rand.NewSource(int64(*seed)))
	rep.RoundTrip = runRoundTrip(rng, roundTripSamples)
	rep.Avalanche = runAvalanche(rng, avalancheSamples)
	rep.BitBias = runBitBias(rng, biasSamples)
	rep.FixedPoints = runFixedPointProbes()
	rep.Symmetry = runSymmetry()
	rep.Performance = runPerformance(benchMiB, benchRuns)

	rep.OverallPass = rep.KAT.Pass && rep.RoundTrip.Pass && rep.Performance.RoundTripOK &&
		rep.Avalanche.Samples > 0 && rep.BitBias.Samples > 0 && !rep.FixedPoints.ZeroFixedByPT

	if *jsonOut {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(rep); err != nil {
			fmt.Fprintln(os.Stderr, "t64lab: JSON encode failed:", err)
			os.Exit(1)
		}
	} else {
		printText(rep)
	}
	if !rep.OverallPass {
		os.Exit(1)
	}
}

func mustHex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic("t64lab: bad embedded hex: " + err.Error())
	}
	return b
}

func hexOf(b []byte) string        { return hex.EncodeToString(b) }
func hexBlockOf(b [64]byte) string { return hex.EncodeToString(b[:]) }

func mustArray32(b []byte) [32]byte {
	if len(b) != 32 {
		panic("t64lab: want 32 bytes")
	}
	var out [32]byte
	copy(out[:], b)
	return out
}

func mustArray64(b []byte) [64]byte {
	if len(b) != 64 {
		panic("t64lab: want 64 bytes")
	}
	var out [64]byte
	copy(out[:], b)
	return out
}

func newLab(ak, h []byte) *argoseal.T64V2Lab {
	l, err := argoseal.NewT64V2Lab(mustArray32(ak), mustArray32(h))
	if err != nil {
		panic("t64lab: NewT64V2Lab: " + err.Error())
	}
	return l
}

func randBytes(rng *rand.Rand, n int) []byte {
	b := make([]byte, n)
	if _, err := rng.Read(b); err != nil {
		panic("t64lab: PRNG failed: " + err.Error())
	}
	return b
}

// hkdfSHA512 is an independent (lab-local) RFC 5869 HKDF-SHA-512 implementation
// using crypto/hmac and crypto/sha512. It is used to cross-check the production
// derivation exposed by T64V2Lab.Keys.
func hkdfSHA512(ikm, salt, info []byte, n int) []byte {
	extract := hmac.New(sha512.New, salt)
	extract.Write(ikm)
	prk := extract.Sum(nil)
	expand := hmac.New(sha512.New, prk)
	prev := []byte(nil)
	out := make([]byte, 0, n+64)
	for c := byte(1); len(out) < n; c++ {
		expand.Reset()
		expand.Write(prev)
		expand.Write(info)
		expand.Write([]byte{c})
		prev = expand.Sum(nil)
		out = append(out, prev...)
	}
	return out[:n]
}

func runKAT() katResult {
	r := katResult{
		AKHex:             katAKHex,
		HFullHex:          katHFullHex,
		KInHex:            katKInHex,
		KOutHex:           katKOutHex,
		RC0Hex:            katRC0Hex,
		RC1Hex:            katRC1Hex,
		InputHex:          katInputHex,
		AfterC20cHex:      katAfterC20cHex,
		AfterLambdaHex:    katAfterLambda,
		AfterC20cTwiceHex: katAfterC20cTwice,
		ExpectedOutputHex: katOutputHex,
	}
	fail := func(format string, args ...any) {
		r.Pass = false
		r.Failures = append(r.Failures, fmt.Sprintf(format, args...))
	}
	ak := mustHex(katAKHex)
	h := sha256.Sum256([]byte(katHeaderASCII))
	if got := hexOf(h[:]); got != katHFullHex {
		fail("H_full = %s, want %s", got, katHFullHex)
	}

	// Independent RC derivation with SHAKE256.
	shake := sha3.NewShake256()
	_, _ = shake.Write([]byte(permLabel))
	rc := make([]byte, 128)
	if _, err := io.ReadFull(shake, rc); err != nil {
		fail("independent SHAKE256 read failed: %v", err)
	}
	if got := hexOf(rc[:64]); got != katRC0Hex {
		fail("independent RC0 = %s, want %s", got, katRC0Hex)
	}
	if got := hexOf(rc[64:]); got != katRC1Hex {
		fail("independent RC1 = %s, want %s", got, katRC1Hex)
	}

	// Independent HKDF-SHA-512 derivation.
	params := mustHex(katParamsHex)
	wantIn := hkdfSHA512(ak, h[:], append([]byte(katInLabel), params...), 64)
	wantOut := hkdfSHA512(ak, h[:], append([]byte(katOutLabel), params...), 64)
	r.IndependentKDFMatch = hexOf(wantIn) == katKInHex && hexOf(wantOut) == katKOutHex
	if !r.IndependentKDFMatch {
		fail("independent HKDF does not match embedded K_in/K_out")
	}

	lab := newLab(ak, h[:])
	defer lab.Clear()
	gotIn, gotOut := lab.Keys()
	if !bytes.Equal(gotIn[:], wantIn) || !bytes.Equal(gotOut[:], wantOut) {
		fail("production K_in/K_out differ from independent HKDF")
	}

	x := mustArray64(mustHex(katInputHex))
	raw := argoseal.T64V2C20(x)
	if hexOf(raw[:]) != "5a202083fb39462835f82bb5f456a601928a157ca5bede5f15ac4501c9a8fd346f4dc43b434be8c63a419527f982af01b9688ac19cb91075c9dc536df14f606c" {
		fail("raw C20(input) differs from independent raw vector")
	}

	// C20c wrapper independent check: C20(x xor RC0) xor RC1.
	var masked [64]byte
	for i := range masked {
		masked[i] = x[i] ^ rc[i]
	}
	wrapped := argoseal.T64V2C20(masked)
	for i := range wrapped {
		wrapped[i] ^= rc[64+i]
	}
	c20c := argoseal.T64V2C20c(x)
	r.IndependentRCAndC20cWrapper = wrapped == c20c
	if !r.IndependentRCAndC20cWrapper {
		fail("C20c(x) is not C20(x xor RC0) xor RC1")
	}
	if got := hexOf(c20c[:]); got != katAfterC20cHex {
		fail("C20c(input) = %s, want %s", got, katAfterC20cHex)
	}
	l := argoseal.T64V2Lambda(c20c)
	if got := hexOf(l[:]); got != katAfterLambda {
		fail("Lambda(C20c(input)) = %s, want %s", got, katAfterLambda)
	}
	p := argoseal.T64V2C20c(l)
	if got := hexOf(p[:]); got != katAfterC20cTwice {
		fail("second C20c = %s, want %s", got, katAfterC20cTwice)
	}
	if got := hexBlockOf(argoseal.T64V2PublicPermutation(x)); got != katAfterC20cTwice {
		fail("P_T(input) = %s, want %s", got, katAfterC20cTwice)
	}

	out := lab.ForwardFrame(mustHex(katInputHex))
	r.OutputHex = hexOf(out)
	if r.OutputHex != katOutputHex {
		fail("T64-2 KAT output = %s, want %s", r.OutputHex, katOutputHex)
	}
	back := lab.InverseFrame(out)
	r.InverseRoundTrip = bytes.Equal(back, mustHex(katInputHex))
	if !r.InverseRoundTrip {
		fail("inverse of KAT output did not return the input")
	}

	// Zero-input history and rev.1 check.
	zero := [64]byte{}
	rawZero := argoseal.T64V2C20(zero)
	c20cZero := argoseal.T64V2C20c(zero)
	ptZero := argoseal.T64V2PublicPermutation(zero)
	if hexOf(rawZero[:]) != katZeroC20RawHex {
		fail("raw C20(0) = %s, want all-zero", hexOf(rawZero[:]))
	}
	if hexOf(c20cZero[:]) != katZeroC20cHex {
		fail("C20c(0) = %s, want %s", hexOf(c20cZero[:]), katZeroC20cHex)
	}
	if hexOf(ptZero[:]) != katZeroPTHex {
		fail("P_T(0) = %s, want %s", hexOf(ptZero[:]), katZeroPTHex)
	}
	if ptZero == zero {
		fail("rev.1 P_T still fixes zero")
	}
	r.Pass = len(r.Failures) == 0
	return r
}

func fixedBoundaryLengths() []int {
	return []int{0, 1, 63, 64, 65, 127, 128, 129, 255, 256, 257, 511, 512, 513,
		1023, 1024, 1025, 4096, 4096 + 63, (1 << 20) + 1}
}

func runRoundTrip(rng *rand.Rand, cases int) roundTripResult {
	r := roundTripResult{
		Pass:            true,
		Cases:           cases,
		LengthsCovered:  fixedBoundaryLengths(),
		InputUnchanged:  true,
		TailPreserved:   true,
		NoInputAliasing: true,
	}
	fail := func(format string, args ...any) {
		r.Pass = false
		if len(r.Failures) < 20 {
			r.Failures = append(r.Failures, fmt.Sprintf(format, args...))
		}
	}
	boundaries := fixedBoundaryLengths()
	for i := 0; i < cases; i++ {
		ak := randBytes(rng, 32)
		h := randBytes(rng, 32)
		lab := newLab(ak, h)
		n := 0
		if i < len(boundaries) {
			n = boundaries[i]
		} else {
			n = rng.Intn(4097)
		}
		if n > r.MaxFrameBytes {
			r.MaxFrameBytes = n
		}
		msg := randBytes(rng, n)
		orig := append([]byte(nil), msg...)
		out := lab.ForwardFrame(msg)
		if len(out) != n {
			fail("case %d (len %d): forward returned len %d", i, n, len(out))
		}
		if !bytes.Equal(msg, orig) {
			r.InputUnchanged = false
			fail("case %d (len %d): forwardFrame modified input", i, n)
		}
		if n > 0 && &out[0] == &msg[0] {
			r.NoInputAliasing = false
			fail("case %d (len %d): forwardFrame aliased input", i, n)
		}
		if tail := n % 64; tail != 0 && !bytes.Equal(out[n-tail:], orig[n-tail:]) {
			r.TailPreserved = false
			fail("case %d (len %d): tail modified by forward", i, n)
		}
		back := lab.InverseFrame(out)
		if !bytes.Equal(back, orig) {
			fail("case %d (len %d): inverse(forward(x)) != x", i, n)
		} else {
			r.ForwardInversePass++
		}
		if n > 0 && &back[0] == &out[0] {
			r.NoInputAliasing = false
			fail("case %d (len %d): inverseFrame aliased input", i, n)
		}

		// Independent reverse direction: decrypt an arbitrary frame, then encrypt.
		ct := randBytes(rng, n)
		ctOrig := append([]byte(nil), ct...)
		dec := lab.InverseFrame(ct)
		if tail := n % 64; tail != 0 && !bytes.Equal(dec[n-tail:], ctOrig[n-tail:]) {
			r.TailPreserved = false
			fail("case %d (len %d): tail modified by inverse", i, n)
		}
		if !bytes.Equal(ct, ctOrig) {
			r.InputUnchanged = false
			fail("case %d (len %d): inverseFrame modified input", i, n)
		}
		re := lab.ForwardFrame(dec)
		if !bytes.Equal(re, ctOrig) {
			fail("case %d (len %d): forward(inverse(y)) != y", i, n)
		} else {
			r.InverseForwardPass++
		}
		lab.Clear()
	}
	if r.ForwardInversePass != cases || r.InverseForwardPass != cases {
		r.Pass = false
	}
	return r
}

func runAvalanche(rng *rand.Rand, samples int) avalancheResult {
	r := avalancheResult{
		Samples:        samples,
		BitsPerBlock:   512,
		StdDevKind:     "population standard deviation (divide by N)",
		ExpectedMean:   256,
		ExpectedStdDev: math.Sqrt(512 * 0.25),
		Histogram:      make([]int, 513),
		Method:         "each sample: fresh random 32-byte AK, fresh random 32-byte H_full, fresh random 64-byte plaintext, flip one uniformly random input bit, encrypt both blocks, count differing output bits",
	}
	sum := 0
	sumSq := 0.0
	r.Min = 513
	for i := 0; i < samples; i++ {
		lab := newLab(randBytes(rng, 32), randBytes(rng, 32))
		var x [64]byte
		copy(x[:], randBytes(rng, 64))
		bit := rng.Intn(512)
		y := x
		y[bit/8] ^= 1 << uint(bit%8)
		a := lab.ForwardFrame(x[:])
		b := lab.ForwardFrame(y[:])
		count := 0
		for j := range a {
			count += bits.OnesCount8(a[j] ^ b[j])
		}
		lab.Clear()
		r.Histogram[count]++
		sum += count
		sumSq += float64(count * count)
		if count < r.Min {
			r.Min = count
		}
		if count > r.Max {
			r.Max = count
		}
	}
	if samples > 0 {
		r.Mean = float64(sum) / float64(samples)
		variance := sumSq/float64(samples) - r.Mean*r.Mean
		if variance < 0 {
			variance = 0
		}
		r.StdDev = math.Sqrt(variance)
	}
	return r
}

func runBitBias(rng *rand.Rand, samples int) bitBiasResult {
	r := bitBiasResult{
		Samples:                samples,
		BitsPerBlock:           512,
		ChiSquareDF:            511,
		ChiSquareReferenceMean: 511,
		ChiSquareReferenceStd:  math.Sqrt(2 * 511),
		BitOneCounts:           make([]int, 512),
		Method:                 "each sample: fresh random 32-byte AK, fresh random 32-byte H_full, fresh random 64-byte plaintext; count each ciphertext output bit over all samples",
	}
	totalOnes := 0
	for i := 0; i < samples; i++ {
		lab := newLab(randBytes(rng, 32), randBytes(rng, 32))
		out := lab.ForwardFrame(randBytes(rng, 64))
		lab.Clear()
		for j, v := range out {
			for k := 0; k < 8; k++ {
				if v&(1<<uint(k)) != 0 {
					r.BitOneCounts[8*j+k]++
					totalOnes++
				}
			}
		}
	}
	if samples == 0 {
		return r
	}
	n := float64(samples)
	chi := 0.0
	r.MinBitOneProb = 1
	r.MaxBitOneProb = 0
	for i, c := range r.BitOneCounts {
		p := float64(c) / n
		if p < r.MinBitOneProb {
			r.MinBitOneProb = p
		}
		if p > r.MaxBitOneProb {
			r.MaxBitOneProb = p
		}
		dev := math.Abs(p - 0.5)
		if dev > r.MaxAbsDeviation {
			r.MaxAbsDeviation = dev
			r.MaxDeviationBit = i
		}
		// Pearson statistic with the binomial variance n/4: under a fair
		// output bit this sum over 512 bit positions is approximately
		// chi-square with 511 degrees of freedom (mean 511, std sqrt(1022)).
		chi += (float64(c) - n/2) * (float64(c) - n/2) / (n / 4)
	}
	r.OverallOneProb = float64(totalOnes) / (n * 512)
	r.ChiSquare = chi
	return r
}

func runFixedPointProbes() fixedPointResult {
	inputs := []struct {
		name string
		data []byte
	}{
		{"zero", make([]byte, 64)},
		{"all_ff", bytes.Repeat([]byte{0xff}, 64)},
		{"ascending", mustHex(katInputHex)},
		{"a5", bytes.Repeat([]byte{0xa5}, 64)},
	}
	r := fixedPointResult{
		Rev0Observation: "rev.0 P_T = C20(Lambda(C20(X))) fixed 0 because raw C20(0)=0 (no constants), Lambda(0)=0. This was observed by both the Go and Python implementations and motivated rev.1.",
		Note:            "Only four structured inputs are probed. This is NOT an exhaustive fixed-point search and cannot show that no other fixed points exist.",
	}
	for _, in := range inputs {
		x := mustArray64(in.data)
		p := argoseal.T64V2PublicPermutation(x)
		fixed := p == x
		r.Probes = append(r.Probes, fixedProbe{Name: in.name, IsFixedByPT: fixed, PTOutputHex: hexOf(p[:])})
		if fixed {
			r.AnyProbeFixed = true
		}
	}
	zero := [64]byte{}
	raw := argoseal.T64V2C20(zero)
	c20c := argoseal.T64V2C20c(zero)
	pt := argoseal.T64V2PublicPermutation(zero)
	r.ZeroFixedByRawC20 = raw == zero
	r.ZeroFixedByC20c = c20c == zero
	r.ZeroFixedByPT = pt == zero
	return r
}

func translate(x [64]byte, dr, dc int) [64]byte {
	var out [64]byte
	for row := 0; row < 4; row++ {
		for col := 0; col < 4; col++ {
			src := 4 * (4*row + col)
			dst := 4 * (4*((row+dr)&3) + ((col + dc) & 3))
			copy(out[dst:dst+4], x[src:src+4])
		}
	}
	return out
}

func commutingTranslations(fn func([64]byte) [64]byte, x [64]byte) []translation {
	out := make([]translation, 0)
	fx := fn(x)
	for dr := 0; dr < 4; dr++ {
		for dc := 0; dc < 4; dc++ {
			if dr == 0 && dc == 0 {
				continue
			}
			tx := translate(x, dr, dc)
			if fn(tx) == translate(fx, dr, dc) {
				out = append(out, translation{DR: dr, DC: dc})
			}
		}
	}
	return out
}

func runSymmetry() symmetryResult {
	r := symmetryResult{
		LambdaDefinition: "lambda cyclically shifts the four 128-bit columns by two positions in every row: output word (r,c)=input word (r,(c+2) mod 4); dr=0, dc=2. This is the ChaCha column-rotation invariant family, not a rotation of words inside one column.",
		LambdaDR:         0,
		LambdaDC:         2,
		Note: "Only the named column rotation and the 15 non-identity translations of the 4x4 word grid are probed on finite sample(s). " +
			"Commutation failure for these specific maps does NOT prove absence of other linear symmetries, affine invariant subspaces, low-rank commutants or statistical biases.",
	}
	x := mustArray64(mustHex(katInputHex))
	lx := translate(x, 0, 2)
	r.C20Commutes = argoseal.T64V2C20(lx) == translate(argoseal.T64V2C20(x), 0, 2)
	r.C20cCommutes = argoseal.T64V2C20c(lx) == translate(argoseal.T64V2C20c(x), 0, 2)
	r.LambdaCommutes = argoseal.T64V2Lambda(lx) == translate(argoseal.T64V2Lambda(x), 0, 2)
	r.PTCommutes = argoseal.T64V2PublicPermutation(lx) == translate(argoseal.T64V2PublicPermutation(x), 0, 2)
	r.PTOfLambdaXHex = hexBlockOf(argoseal.T64V2PublicPermutation(lx))
	r.LambdaOfPTXHex = hexBlockOf(translate(argoseal.T64V2PublicPermutation(x), 0, 2))
	r.TranslationFamily.SampleInputHex = hexOf(x[:])
	r.TranslationFamily.C20Raw = commutingTranslations(argoseal.T64V2C20, x)
	r.TranslationFamily.C20c = commutingTranslations(argoseal.T64V2C20c, x)
	r.TranslationFamily.Lambda = commutingTranslations(argoseal.T64V2Lambda, x)
	r.TranslationFamily.PT = commutingTranslations(argoseal.T64V2PublicPermutation, x)
	return r
}

func medianDuration(samples []time.Duration) time.Duration {
	s := append([]time.Duration(nil), samples...)
	for i := 1; i < len(s); i++ {
		for j := i; j > 0 && s[j] < s[j-1]; j-- {
			s[j], s[j-1] = s[j-1], s[j]
		}
	}
	return s[len(s)/2]
}

func runPerformance(mib, runs int) perfResult {
	ak := mustHex(katAKHex)
	h := sha256.Sum256([]byte(katHeaderASCII))
	lab := newLab(ak, h[:])
	defer lab.Clear()

	size := mib * 1024 * 1024
	buf := make([]byte, size)
	for i := range buf {
		buf[i] = byte(i*131 + 17)
	}
	fixed := append([]byte(nil), buf...)

	r := perfResult{
		BufferBytes: size,
		Runs:        runs,
		Aggregate:   "median of per-run seconds",
		Method:      "one ForwardFrame or InverseFrame call per run on a pre-filled buffer; includes result allocation and copy; GOMAXPROCS=1; buffer size is a multiple of 64 bytes",
		Machine:     runtime.GOOS + "/" + runtime.GOARCH + " " + os.Getenv("PROCESSOR_IDENTIFIER"),
		RoundTripOK: true,
	}
	// Warm up caches and page mappings without recording the time.
	sink = lab.ForwardFrame(buf)
	runtime.GC()
	fwd := make([]time.Duration, 0, runs)
	inv := make([]time.Duration, 0, runs)
	for i := 0; i < runs; i++ {
		start := time.Now()
		out := lab.ForwardFrame(buf)
		elapsed := time.Since(start)
		sink = out
		if len(out) != len(buf) {
			r.RoundTripOK = false
		}
		fwd = append(fwd, elapsed)

		start = time.Now()
		back := lab.InverseFrame(out)
		elapsed = time.Since(start)
		sink = back
		if !bytes.Equal(back, fixed) {
			r.RoundTripOK = false
		}
		inv = append(inv, elapsed)
	}
	for _, d := range fwd {
		r.ForwardSeconds = append(r.ForwardSeconds, d.Seconds())
	}
	for _, d := range inv {
		r.InverseSeconds = append(r.InverseSeconds, d.Seconds())
	}

	// Use the median elapsed time of the recorded runs for the throughput
	// estimate; all individual run times remain in the report.
	fMedian := medianDuration(fwd)
	iMedian := medianDuration(inv)
	r.Aggregate = "reported MB/s and blocks/s use the median elapsed time of the recorded runs (not the fastest); all run times are listed"
	if fMedian > 0 {
		r.ForwardMBPerSec = float64(size) / (1024 * 1024) / fMedian.Seconds()
		r.ForwardBlocksPerSec = float64(size/64) / fMedian.Seconds()
	}
	if iMedian > 0 {
		r.InverseMBPerSec = float64(size) / (1024 * 1024) / iMedian.Seconds()
		r.InverseBlocksPerSec = float64(size/64) / iMedian.Seconds()
	}
	return r
}

func printText(r labReport) {
	fmt.Printf("=== t64lab: T64-2 / TEM-512 rev.1 (EXPERIMENTAL) ===\n")
	fmt.Printf("mode=%s seed=%d generated=%s\n", r.Mode, r.Seed, r.GeneratedAtUTC)
	fmt.Printf("go=%s os=%s arch=%s num_cpu=%d gomaxprocs=%d processor=%q\n",
		r.Environment.GoVersion, r.Environment.GOOS, r.Environment.GOARCH,
		r.Environment.NumCPU, r.Environment.GOMAXPROCS, r.Environment.ProcessorIdentEnv)
	fmt.Printf("overall_local_checks=%t\n", r.OverallPass)
	fmt.Println()
	fmt.Println("[G0] KAT / key derivation / public permutation")
	fmt.Printf("  pass=%t output=%s\n", r.KAT.Pass, r.KAT.OutputHex)
	fmt.Printf("  expected_output=%s\n", r.KAT.ExpectedOutputHex)
	fmt.Printf("  K_in=%s\n  K_out=%s\n", r.KAT.KInHex, r.KAT.KOutHex)
	fmt.Printf("  RC0=%s\n  RC1=%s\n", r.KAT.RC0Hex, r.KAT.RC1Hex)
	fmt.Printf("  independent_kdf_match=%t independent_rc_c20c_wrapper_match=%t inverse_roundtrip=%t\n",
		r.KAT.IndependentKDFMatch, r.KAT.IndependentRCAndC20cWrapper, r.KAT.InverseRoundTrip)
	for _, f := range r.KAT.Failures {
		fmt.Printf("  FAIL: %s\n", f)
	}
	fmt.Println()
	fmt.Println("[G1] Round trips / boundaries / input immutability")
	fmt.Printf("  pass=%t cases=%d forward_inverse_pass=%d inverse_forward_pass=%d max_frame_bytes=%d\n",
		r.RoundTrip.Pass, r.RoundTrip.Cases, r.RoundTrip.ForwardInversePass,
		r.RoundTrip.InverseForwardPass, r.RoundTrip.MaxFrameBytes)
	fmt.Printf("  input_unchanged_checked=%t tail_preserved_checked=%t no_input_aliasing_checked=%t\n",
		r.RoundTrip.InputUnchanged, r.RoundTrip.TailPreserved, r.RoundTrip.NoInputAliasing)
	fmt.Printf("  boundary lengths tested: %v\n", r.RoundTrip.LengthsCovered)
	for _, f := range r.RoundTrip.Failures {
		fmt.Printf("  FAIL: %s\n", f)
	}
	fmt.Println()
	fmt.Println("[G2] Statistical / structural probes (finite samples; not a proof)")
	fmt.Printf("  avalanche: samples=%d mean=%.4f stddev=%.4f min=%d max=%d expected_mean=%.1f expected_stddev=%.4f\n",
		r.Avalanche.Samples, r.Avalanche.Mean, r.Avalanche.StdDev, r.Avalanche.Min, r.Avalanche.Max,
		r.Avalanche.ExpectedMean, r.Avalanche.ExpectedStdDev)
	fmt.Printf("  output-bit bias: samples=%d overall_one_prob=%.8f per_bit_min=%.8f per_bit_max=%.8f max_abs_dev=%.8f at_bit=%d chi_square=%.3f (df=%d; unbiased reference mean=%.1f std=%.3f)\n",
		r.BitBias.Samples, r.BitBias.OverallOneProb, r.BitBias.MinBitOneProb, r.BitBias.MaxBitOneProb,
		r.BitBias.MaxAbsDeviation, r.BitBias.MaxDeviationBit, r.BitBias.ChiSquare, r.BitBias.ChiSquareDF,
		r.BitBias.ChiSquareReferenceMean, r.BitBias.ChiSquareReferenceStd)
	fmt.Printf("  fixed-point probes: zero_fixed_by_raw_c20=%t zero_fixed_by_c20c=%t zero_fixed_by_p_t=%t any_probe_fixed=%t P_T(0)=%s\n",
		r.FixedPoints.ZeroFixedByRawC20, r.FixedPoints.ZeroFixedByC20c, r.FixedPoints.ZeroFixedByPT,
		r.FixedPoints.AnyProbeFixed, r.FixedPoints.Probes[0].PTOutputHex)
	fmt.Printf("  symmetry on ascending input: lambda=(dr=%d,dc=%d); commutes: raw_C20=%t C20c=%t Lambda=%t P_T=%t\n",
		r.Symmetry.LambdaDR, r.Symmetry.LambdaDC, r.Symmetry.C20Commutes, r.Symmetry.C20cCommutes,
		r.Symmetry.LambdaCommutes, r.Symmetry.PTCommutes)
	fmt.Printf("  commuting word-grid translations: raw_C20=%v C20c=%v Lambda=%v P_T=%v\n",
		r.Symmetry.TranslationFamily.C20Raw, r.Symmetry.TranslationFamily.C20c,
		r.Symmetry.TranslationFamily.Lambda, r.Symmetry.TranslationFamily.PT)
	fmt.Println()
	fmt.Println("[G1/perf] Single-thread throughput")
	fmt.Printf("  buffer_bytes=%d runs=%d forward_mb_s=%.3f inverse_mb_s=%.3f forward_blocks_s=%.1f inverse_blocks_s=%.1f roundtrip_ok=%t\n",
		r.Performance.BufferBytes, r.Performance.Runs, r.Performance.ForwardMBPerSec, r.Performance.InverseMBPerSec,
		r.Performance.ForwardBlocksPerSec, r.Performance.InverseBlocksPerSec, r.Performance.RoundTripOK)
	fmt.Printf("  forward_seconds=%v\n  inverse_seconds=%v\n", r.Performance.ForwardSeconds, r.Performance.InverseSeconds)
	fmt.Printf("  machine=%s; %s\n", r.Performance.Machine, r.Performance.Method)
	fmt.Println()
	fmt.Println("[G3] NOT completed (must not be read as passed)")
	for _, item := range r.G3NotCompleted {
		fmt.Printf("  - %s\n", item)
	}
	fmt.Println()
	fmt.Printf("DISCLAIMER: %s\n", r.Disclaimer)
}
