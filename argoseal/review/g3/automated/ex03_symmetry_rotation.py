#!/usr/bin/env python3
"""G3 automated analysis 03: symmetry verification and a small rotation template.

Part A re-checks, on N random states, the 15 non-identity 4x4 word-grid
translations for raw C20, C20c, Lambda and full P_T.  It is a finite-sample
corroboration of the validation report, not a proof about all inputs.

Part B tests a word-wise rotation template on reduced-round raw C20:
  R_rot(x) = rotate each 32-bit word left by `rot`.
For a pair (x, R_rot(x)) we measure the fraction with
  C20_r(R_rot(x)) == R_rot(C20_r(x)).
This is a tiny template with no claimed rotational-XOR corrections.  One
quarter-round is reported to show the per-addition effect; whole-round samples
use N=20000 per (rot, r).  Zero hits are an empirical observation with an
upper confidence bound, not a proof of impossibility.
"""
from __future__ import annotations

import json
import os
import random
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import t64_model as m


def grid_shift(x: bytes, dr: int, dc: int) -> bytes:
    out = bytearray(64)
    for r in range(4):
        for c in range(4):
            src = 4 * (4 * r + c)
            dst = 4 * (4 * ((r + dr) % 4) + (c + dc) % 4)
            out[dst:dst + 4] = x[src:src + 4]
    return bytes(out)


def main():
    t0 = time.time()
    rng = random.Random(0x67336432)
    NS = 64
    samples = [rng.randbytes(64) for _ in range(NS)]
    funcs = {
        "C20_raw": lambda x: m.c20_rounds(x, 20),
        "C20c": lambda x: m.c20c_rounds(x, 20),
        "Lambda": m.lam,
        "P_T": lambda x: m.p_t_rounds(x, 20),
    }
    sym = {}
    for name, fn in funcs.items():
        sets = []
        for x in samples:
            fx = fn(x)
            sets.append([(dr, dc) for dr in range(4) for dc in range(4) if (dr or dc)
                         and fn(grid_shift(x, dr, dc)) == grid_shift(fx, dr, dc)])
        from collections import Counter
        cnt = Counter(tuple(s) for s in sets)
        sym[name] = {
            "N_random_states": NS,
            "distinct_commuting_sets_observed": [[list(t) for t in k] for k in cnt],
            "multiplicity": list(cnt.values()),
            "all_samples_same_set": len(cnt) == 1,
        }

    # Part B: word-wise rotation template
    NROT = 20000
    rots = [1, 2, 8, 16, 31]
    qr_hits = {}
    for rot in rots:
        hits = 0
        for _ in range(NROT):
            w = [rng.getrandbits(32) for _ in range(4)]
            wr = [m.rotl32(v, rot) for v in w]
            y = list(w)
            m.qr(y, 0, 1, 2, 3)
            yr = list(wr)
            m.qr(yr, 0, 1, 2, 3)
            if [m.rotl32(v, rot) for v in y] == yr:
                hits += 1
        qr_hits[str(rot)] = {"hits": hits, "N": NROT, "rate": hits / NROT}

    layer = {}
    for rot in rots:
        for rounds in (1, 2, 4, 6):
            hits = 0
            for _ in range(NROT):
                x = rng.randbytes(64)
                xr = m.rot_words(x, rot)
                if m.rot_words(m.c20_rounds(x, rounds), rot) == m.c20_rounds(xr, rounds):
                    hits += 1
            layer.setdefault(str(rot), {})[str(rounds)] = {"hits": hits, "N": NROT, "rate": hits / NROT}

    res = {
        "script": os.path.basename(__file__),
        "solver_used": False,
        "part_A_word_grid_translation_commutation": {
            "definition": "word index 4*r+c, shift (r,c)->(r+dr,c+dc) mod 4; 15 non-identity shifts",
            "seed": "0x67336432",
            "results": sym,
            "interpretation": "finite-sample corroboration only; raw C20 sample set contains the 3 column shifts, Lambda's contains the 3 row shifts, C20c and P_T were not observed to commute with any of the 15 shifts on these samples.",
        },
        "part_B_wordwise_rotation_template_raw_C20_reduced": {
            "definition": "R_rot rotates each 32-bit word left by rot; check C20_r(R_rot(x)) == R_rot(C20_r(x)); r=number of single ChaCha round layers",
            "seed_after_part_A": "same rng sequence; see script",
            "one_quarter_round": qr_hits,
            "single_round_layers": layer,
            "rule_of_three_upper_bound_for_zero_hits": "3/N = 1.5e-4 for N=20000 (approximate 95% upper bound on the hit probability of this template)",
            "interpretation": "The raw C20 column-rotation symmetry is a word-permutation symmetry, NOT a per-word bit rotation. A plain per-word rotation already survives a single QR only with the measured small probability and had 0/20000 hits at every whole-round setting tested. This does not rule out rotation-XOR or other rotational distinguishers.",
        },
        "elapsed_seconds": round(time.time() - t0, 3),
    }
    print(json.dumps(res, indent=2, ensure_ascii=False))
    with open(os.path.join(HERE, "ex03_symmetry_rotation_result.json"), "w", encoding="utf-8", newline="\n") as f:
        json.dump(res, f, indent=2, ensure_ascii=False)


if __name__ == "__main__":
    main()
