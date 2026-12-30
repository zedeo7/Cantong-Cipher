#!/usr/bin/env python3
"""G3.11: independent simulation check of the z3 trail witnesses (raw C20).

For each witness (input difference -> output difference, weight W) compute the
real forward difference distribution of the raw ChaCha round function on many
random inputs (numpy model of G3.8, t64v2_np.qr), and report how often the
witness output difference is observed.  The standard trail model predicts an
empirical frequency >= 2^{-W} (equality if the trail is the only contribution).

Writes g311_witness_verification.json.
"""
import json
import os
import sys

import numpy as np

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.abspath(os.path.join(HERE, "..", "g38_trails")))
from t64v2_np import qr  # noqa: E402


def words(h):
    return np.array([int(h[8 * w:8 * w + 8], 16) for w in range(16)], dtype=np.uint32)


def col_round(W):
    W = W.copy()
    for i in range(4):
        W[:, i], W[:, i + 4], W[:, i + 8], W[:, i + 12] = qr(
            W[:, i], W[:, i + 4], W[:, i + 8], W[:, i + 12])
    return W


def diag_round(W):
    W = W.copy()
    for i in range(4):
        a, b, c, d = i, 4 + ((i + 1) & 3), 8 + ((i + 2) & 3), 12 + ((i + 3) & 3)
        W[:, a], W[:, b], W[:, c], W[:, d] = qr(W[:, a], W[:, b], W[:, c], W[:, d])
    return W


def run(tag, N, seed):
    d = json.load(open(os.path.join(HERE, "g311_%s.json" % tag)))
    c = d["candidate"]
    Din = words(c["input_hex"])
    Dout = words(c["output_hex"])
    rng = np.random.default_rng(seed)
    hits = 0
    done = 0
    while done < N:
        m = min(1 << 20, N - done)
        X = rng.integers(0, 2 ** 32, size=(m, 16), dtype=np.uint64).astype(np.uint32)
        Y = X ^ Din
        for r in range(d["rounds"]):
            if r % 2 == 0:
                X = col_round(X); Y = col_round(Y)
            else:
                X = diag_round(X); Y = diag_round(Y)
        D = X ^ Y
        hits += int(np.sum(np.all(D == Dout, axis=1)))
        done += m
    return {"tag": tag, "rounds": d["rounds"], "single_bit": d["single_bit"],
            "W": d["min_weight_found"], "N": N, "hits": hits, "p_hat": hits / N,
            "trail_prob_2_minus_W": 2.0 ** (-d["min_weight_found"]),
            "ratio_p_over_trail": (hits / N) / (2.0 ** (-d["min_weight_found"])),
            "all_additions_valid": c["all_additions_valid_closed_form"],
            "weight_sum": c["weight_recomputed_closed_form"]}


if __name__ == "__main__":
    out = {"schema": "g311-witness-verification-v1", "rows": []}
    for tag, N, seed in (("r1", 1 << 16, 12345), ("r1_singlebit", 1 << 22, 12346),
                         ("r2", 1 << 22, 12347)):
        row = run(tag, N, seed)
        out["rows"].append(row)
        print(row, flush=True)
    out["note"] = ("Simulation of the actual ChaCha column(+diagonal) round difference on random inputs; "
                   "the witness output difference is observed with frequency >= 2^{-W}. "
                   "Equality would indicate a single dominant trail (not proven).")
    with open(os.path.join(HERE, "g311_witness_verification.json"), "w", encoding="utf-8") as f:
        json.dump(out, f, indent=1)
    print("written")
