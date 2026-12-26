# G3.8 full-round trail attempt — scripts and data

Scope: only the files in this directory plus `../G3.8_FULLROUND_TRAILS.md`.
No production Go code, SPEC, KAT, reports, README/ROADMAP/fixtures were changed.

Environment actually used: Python 3.12.14 + numpy 2.3.5 (runtime
`C:\Users\Administrator\.dsh\dsh-runtimes\dsh-primary-runtime\dependencies\python\python.exe`).
z3 / PySAT / OR-Tools / HiGHS were **not installed** in this runtime and no Go
toolchain was on PATH, so no SAT/MILP/SMT run was made in G3.8. 24 logical
cores available; numpy ran single process.

## Reproduce (from the workspace root)

```powershell
$py = 'C:\Users\Administrator\.dsh\dsh-runtimes\dsh-primary-runtime\dependencies\python\python.exe'
& $py argoseal\review\g38_trails\t64v2_np.py                       # model self-test vs docs/vectors-a2-t64.json
& $py argoseal\review\g38_trails\exp_degree_bounds.py             # E1 sound degree bound (+ toy check)
& $py -u argoseal\review\g38_trails\exp_cube_zero_sum.py          # E2 cube zero-sum (~75 s)
& $py -u argoseal\review\g38_trails\exp_structural_spot_tests.py  # E3 spot tests (~16 s)
& $py argoseal\review\g38_trails\recheck_with_reference.py        # pure-Python reference recheck
```

Each script writes its JSON next to itself; logs are the captured stdout/stderr
of those exact runs. Seeds are fixed in the scripts (cube base rng 20261226,
shape rng 1000+100*d+s, structural rng 38038, reference recheck 777/424242,
model selftest 20261226). `sha256sums.txt` covers all files in this directory
except itself and `__pycache__`.

## Files

| file | content |
|---|---|
| `t64v2_np.py` | vectorised numpy P_T/C20c/Lambda rev.1 model; self-test against frozen vectors and pure-Python `review/t64lab/t64v2_ref.py` |
| `exp_degree_bounds.py`, `degree_bounds.json` | E1: sound bit-degree upper bound propagation through C20, toy exact-ANF validation |
| `exp_cube_zero_sum.py`, `cube_zero_sum.json` | E2: 26 cubes × 2 targets (P_T, C20c only), dims 8/12/16/20 |
| `exp_structural_spot_tests.py`, `structural_spot_tests.json` | E3: prob-1 differential filter, rotational-XOR, linear-mask, output-weight spots |
| `recheck_with_reference.py`, `recheck_report.json` | 64 random full-state inputs + 12 d=8 cubes + 2 filter rows recomputed with the reviewed pure-Python reference |
| `*.log` | captured run logs |

`t64v2_np.py` is validated on the four frozen `public_permutation_vectors`
(c20, c20c, p_t all equal) and on 64 random inputs against the independent
reference. It is a convenience/fast model, not a new reference implementation.
