# G3.9 P1-A — reduced-round ARX trail artifacts

Scope: this directory + `../G3.9_REDUCED_ROUND_TRAILS.md` only.

Status: **BLOCKED / OPEN**. No solver (z3 / OR-Tools / PySAT / HiGHS) was
available; `_g39_pydeps` never appeared; `pip install z3-solver` hung and PyPI
was unreachable (connection closed). No MILP/SAT run was performed, so there
is **no r=1..3 trail weight, witness, or bound**. What is delivered:

* `arx_ddt.py` — exact XOR-differential probability of 32-bit modular addition:
  `xdp+(a,b,g) = 2^{-wt}`, `wt = #{j=0..30 : not(a_j=b_j=g_j)}` for valid
  triples, validity by the 6-state DFA `VALID_DFA`; validated by 4-state
  carry-difference DP and brute force (w=4 exhaustive 4096 triples, w=5/6
  random, w=32 20000 random). Output `arx_ddt_validation.json`.
* `chacha_trail_model.py` — CP-SAT model builder for the exact XOR-differential
  trail problem of raw `C20^r` and boundary `C20^r ∘ Λ ∘ C20^r`; without a
  solver it writes `model_benchmark.json` (dry-run sizes + blockage).
* `qr_diff_sampling.py` — **INCOMPLETE / PARTIAL** empirical single-QR differential (hull) Monte Carlo
  calibration. Design: 128 (role,bit) combos at N=2^20 plus N=2^24 refinement of top 4. ACTUAL: only 56/128 combos (role 0 all 32 bits + role 1 bits 0..23 (24 bits)), refinement NOT run, final `qr_diff_sampling.json` NOT produced. Killed at the lead deadline after role 0 (all 32 bits) and role 1
  bits 0..23; the JSON-at-end was not written. `qr_diff_sampling_partial.json`
  is parsed from the UTF-16 log (`qr_diff_sampling.log`). Empirical only.
* `sha256sums.txt` — hashes.

Run (Python 3.12.14 + numpy 2.3.5 runtime used here):

```powershell
$py = 'C:\Users\Administrator\.dsh\dsh-runtimes\dsh-primary-runtime\dependencies\python\python.exe'
& $py argoseal\review\g39_trails\arx_ddt.py
& $py argoseal\review\g39_trails\chacha_trail_model.py
& $py -u argoseal\review\g39_trails\qr_diff_sampling.py
```

To solve once OR-Tools is available (set PYTHONPATH/_deps or install with
`pip install --target argoseal\review\g39_trails\_deps ortools`):

```powershell
& $py argoseal\review\g39_trails\chacha_trail_model.py --solve --rounds 1 --time-limit 600 --workers 8
& $py argoseal\review\g39_trails\chacha_trail_model.py --solve --rounds 0 --boundary-rounds 1 --time-limit 1800
```

The CP-SAT builder is syntax-checked and dry-run-counted only; it has never
been executed against a solver (untested code path).

