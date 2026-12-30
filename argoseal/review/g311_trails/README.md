# G3.11 T6 — z3 solver retry for reduced-round raw C20 trails

Scope: this directory + `../G3.11_TRAILS_SOLVER.md` (+ `_g311_deps/` at the
workspace root, the installed z3-solver 5.5.0 wheel). No G3.9 report or
production file was modified.

## What succeeded

* **z3-solver 5.5.0 installed**: pip's install path failed with PermissionError
  writing temporary `.whl.metadata` in the sandbox temp dir (both default Temp
  and a workspace TMP). A direct `urllib` download of
  `z3_solver-5.5.0.0-py3-none-win_amd64.whl` (17,710,478 bytes; sha256
  `da263914d924fae7893d4c85a6fcecfe5fd114a6db44919d38ed7b7ff7efef5c`) from
  PyPI + `zipfile.extractall` to `<workspace>/_g311_deps` worked.
* Exact min trail weight for **raw C20 r=1** and **r=2** (r = one ChaCha
  column/diagonal round) with z3; witnesses confirmed by real round simulation.

## Results (after bug fixes)

| search | min weight | evidence |
|---|---:|---|
| r=1, nonzero input difference (arbitrary) | **0** | SAT W=0; p_hat=1.0 over 65536 random column-round simulations |
| r=1, single-bit input difference | **2** | W=0,1 UNSAT; W=2 SAT; p_hat=0.24988 over 2^22 samples |
| r=1, single-bit input AND single-bit output | >20 | W=0..20 all UNSAT |
| r=2, nonzero input difference (arbitrary) | **2** | W=0,1 UNSAT; W=2 SAT; p_hat=0.24996 over 2^22 samples |
| r=2, single-bit input | ≥20 OPEN | W=0..19 UNSAT, stopped at lead time budget; partial JSON parsed from log |
| r=3, nonzero input difference | ≥4 OPEN | W=0..3 UNSAT; W=4 unknown (90 s timeout) |

**No extrapolation to 20 rounds / full P_T.** Literature headline numbers
(2-round 2^-24; 1-round single-bit 2^-5..2^-7) were not reproduced under this
round/weight definition; see the report §5.

## Files

* `z3_c20_trails.py` — z3 exact XOR-differential trail model (per-addition
  weight w = #{j<=30: not(a_j=b_j=g_j)} with the validated validity rule),
  iterative pseudo-Boolean weight bound W=0,1,...; writes `g311_<tag>.json`.
* `g311_r1.json`, `g311_r1_singlebit.json`, `g311_r1_sb_sbo.json`,
  `g311_r2.json`, `g311_r2_singlebit_partial.json` (partial, parsed from log), `g311_r3.json` (partial)
  — search results (checks + witness + recomputed weights).
* `g311_verify_witnesses.py`, `g311_witness_verification.json` — numpy forward
  simulation of the actual ChaCha round difference for the witnesses.
* `z3_*.log` — run logs; `pip_*.log`, `wheels/` — install attempts and wheel.
* `invalid_pre_pop_fix/` — **deprecated** early results from before the
  push/pop, Xor-arity and input-aliasing fixes. Do not cite.

## Reproduce

```powershell
$py = 'C:\Users\Administrator\.dsh\dsh-runtimes\dsh-primary-runtime\dependencies\python\python.exe'
& $py argoseal\review\g311_trails\z3_c20_trails.py --rounds 1 --wmin 0 --wmax 5 --timeout-ms 60000 --tag r1
& $py argoseal\review\g311_trails\z3_c20_trails.py --rounds 1 --single-bit --wmin 0 --wmax 20 --timeout-ms 60000 --tag r1_singlebit
& $py argoseal\review\g311_trails\z3_c20_trails.py --rounds 1 --single-bit --single-bit-out --wmin 0 --wmax 20 --timeout-ms 60000 --tag r1_sb_sbo
& $py argoseal\review\g311_trails\z3_c20_trails.py --rounds 2 --wmin 0 --wmax 40 --timeout-ms 120000 --tag r2
& $py argoseal\review\g311_trails\g311_verify_witnesses.py
```

The script puts `<workspace>/_g311_deps` on `sys.path` automatically.
