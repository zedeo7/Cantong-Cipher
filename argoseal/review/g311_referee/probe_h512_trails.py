import json
import sys
from pathlib import Path
import numpy as np

sys.path.insert(0, r"argoseal\review\g38_trails")
from t64v2_np import qr

HERE = Path(__file__).resolve().parent


def col_round(w):
    w = w.copy()
    for i in range(4):
        w[:, i], w[:, i+4], w[:, i+8], w[:, i+12] = qr(w[:, i], w[:, i+4], w[:, i+8], w[:, i+12])
    return w


def diag_round(w):
    w = w.copy()
    for i in range(4):
        a = i; b = 4 + ((i+1) & 3); c = 8 + ((i+2) & 3); d = 12 + ((i+3) & 3)
        w[:, a], w[:, b], w[:, c], w[:, d] = qr(w[:, a], w[:, b], w[:, c], w[:, d])
    return w


def run(name, infile, r, N):
    d = json.load(open(infile, encoding="utf-8"))
    ih = d["candidate"]["input_hex"]
    oh = d["candidate"]["output_hex"]
    inp = [int(ih[8*i:8*i+8], 16) for i in range(16)]
    out = [int(oh[8*i:8*i+8], 16) for i in range(16)]
    rng = np.random.default_rng(311)
    X = rng.integers(0, 1 << 32, size=(N, 16), dtype=np.uint64).astype(np.uint32)
    Y = X ^ np.array(inp, dtype=np.uint32)
    A = X.copy(); B = Y.copy()
    for rr in range(r):
        if rr % 2 == 0:
            A = col_round(A)
            B = col_round(B)
        else:
            A = diag_round(A)
            B = diag_round(B)
    D = A ^ B
    ok = np.all(D == np.array(out, dtype=np.uint32), axis=1)
    print(name, "r", r, "N", N, "hits", int(ok.sum()), "p_hat", float(ok.mean()), "all passed", bool(ok.all()))


base = r"argoseal\review\g311_trails"
run("r1_any_W0", base + r"\g311_r1.json", 1, 200000)
run("r1_singlebit_W2", base + r"\g311_r1_singlebit.json", 1, 200000)
run("r2_any_W2", base + r"\g311_r2.json", 2, 200000)
