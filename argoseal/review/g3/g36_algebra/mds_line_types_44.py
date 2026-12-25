"""Exact full realized (wt_bit(u), wt_bit(Mu)) set for the (4,4) line type.

Enumerates all u in F_256^4 (2^32 vectors) by fixing u0 and spanning (u1,u2,u3) with
numpy chunks, and records (c,d) for vectors with all 4 input bytes and all 4 output
bytes nonzero.  Lower bound c>=4,d>=4 is then automatic; this covers type (4,4) fully.
"""
import json, sys, time
from pathlib import Path
import numpy as np

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from g36_algebra_core import M, MULT
from mds_line_types import triples, W8, MN

CHUNK = 1 << 22


def run():
    T = triples(3)
    nz = [T[:, j] != 0 for j in range(3)]
    allnz_t = nz[0] & nz[1] & nz[2]
    pairs = set()
    t0 = time.time()
    for u0 in range(1, 256):
        keyset = set()
        for st in range(0, T.shape[0], CHUNK):
            Tc = T[st:st + CHUNK]
            U = [np.full(Tc.shape[0], u0, dtype=np.uint8), Tc[:, 0], Tc[:, 1], Tc[:, 2]]
            m = allnz_t[st:st + CHUNK].copy()
            c = np.full(Tc.shape[0], u0.bit_count(), dtype=np.uint16)
            for j in range(3):
                c += W8[Tc[:, j]]
            for r in range(4):
                y = np.zeros(Tc.shape[0], dtype=np.uint8)
                for cc in range(4):
                    if M[r][cc]:
                        y ^= MN[M[r][cc]][U[cc]]
                m &= (y != 0)
                c += W8[y]
            if m.any():
                cin = np.full(int(m.sum()), 0, dtype=np.uint16)
                # recompute c_in cheaply: c_in is a function of u0,T
                cin = np.full(Tc.shape[0], u0.bit_count(), dtype=np.uint16)
                for j in range(3):
                    cin += W8[Tc[:, j]]
                key = (cin[m].astype(np.uint32) * 33 + (c[m] - cin[m])).astype(np.uint32)
                for z in np.unique(key).tolist():
                    keyset.add((int(z // 33), int(z % 33)))
        pairs |= keyset
        if u0 % 32 == 0:
            print("u0", u0, "elapsed", round(time.time() - t0, 1), "pairs", len(pairs), flush=True)
    return sorted(pairs)


if __name__ == "__main__":
    S = run()
    (HERE / "mds_line_types_44.json").write_text(json.dumps({"pairs": S, "method": "full 2^32 enumeration"}))
    print("total pairs", len(S), "min", min(a + b for a, b in S), "max", max(a + b for a, b in S))
    print(S)
