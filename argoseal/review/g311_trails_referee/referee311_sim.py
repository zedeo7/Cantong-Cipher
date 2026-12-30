#!/usr/bin/env python3
"""G3.11 T6 independent referee: raw-ChaCha forward simulation and
addition-xdp checks.  Does NOT import any branch module (not t64v2_np.qr,
not z3_c20_trails, not arx_ddt).  Re-implements the ChaCha QR from
RFC-8439/SPEC arithmetic.

Checks:
  * r=1 weight-0 witness (3 nonzero input words) is a true probability-1
    differential of the real column round.
  * r=1 single-bit witness / r=2 arbitrary witness hit rates ~ 2^-2.
  * per-addition weights traced from hitting inputs equal result JSON.
  * weight-0 addition triples are valid and have xdp+=1 (checked by an
    independently written carry-difference DP).
  * local validity rule V1/V2 equals dp_count>0 (exhaustive w=4 and random w=32).
"""
import json, random, sys, time
from pathlib import Path

HERE = Path(__file__).resolve().parent
G311 = HERE.parent / "g311_trails"
OUT = HERE / "referee311_sim_result.json"
MASK = 0xFFFFFFFF


def rotl(x, n):
    return ((x << n) | (x >> (32 - n))) & MASK


def qr(a, b, c, d):
    a = (a + b) & MASK
    d = rotl(d ^ a, 16)
    c = (c + d) & MASK
    b = rotl(b ^ c, 12)
    a = (a + b) & MASK
    d = rotl(d ^ a, 8)
    c = (c + d) & MASK
    b = rotl(b ^ c, 7)
    return a, b, c, d


def col_round(w):
    w = list(w)
    for i in range(4):
        w[i], w[i + 4], w[i + 8], w[i + 12] = qr(w[i], w[i + 4], w[i + 8], w[i + 12])
    return w


def diag_round(w):
    w = list(w)
    for i in range(4):
        a, b, c, d = i, 4 + ((i + 1) & 3), 8 + ((i + 2) & 3), 12 + ((i + 3) & 3)
        w[a], w[b], w[c], w[d] = qr(w[a], w[b], w[c], w[d])
    return w


def rounds_scalar(w, n):
    w = list(w)
    for r in range(n):
        w = col_round(w) if r % 2 == 0 else diag_round(w)
    return w


def words(h):
    return [int(h[8 * i:8 * i + 8], 16) for i in range(16)]


# ---------- vectorised (own numpy implementation, independent of t64v2_np) ----------
import numpy as np


def vrotl(x, n):
    return ((x << np.uint32(n)) | (x >> np.uint32(32 - n))).astype(np.uint32)


def vqr(a, b, c, d):
    a = (a + b).astype(np.uint32)
    d = vrotl(d ^ a, 16)
    c = (c + d).astype(np.uint32)
    b = vrotl(b ^ c, 12)
    a = (a + b).astype(np.uint32)
    d = vrotl(d ^ a, 8)
    c = (c + d).astype(np.uint32)
    b = vrotl(b ^ c, 7)
    return a, b, c, d


def vcol(w):
    w = w.copy()
    for i in range(4):
        w[:, i], w[:, i + 4], w[:, i + 8], w[:, i + 12] = vqr(
            w[:, i], w[:, i + 4], w[:, i + 8], w[:, i + 12])
    return w


def vdiag(w):
    w = w.copy()
    for i in range(4):
        a, b, c, d = i, 4 + ((i + 1) & 3), 8 + ((i + 2) & 3), 12 + ((i + 3) & 3)
        w[:, a], w[:, b], w[:, c], w[:, d] = vqr(w[:, a], w[:, b], w[:, c], w[:, d])
    return w


def vrounds(w, n):
    for r in range(n):
        w = vcol(w) if r % 2 == 0 else vdiag(w)
    return w


# ---------- independent carry-difference DP for xdp+ ----------
from collections import defaultdict


def dp_count(w, a, b, g):
    """#(x,y) in (Z_2^w)^2 with (x+y)^((x^a)+(y^b)) = g mod 2^w."""
    dp = {(0, 0): 1}
    for i in range(w):
        ai = (a >> i) & 1
        bi = (b >> i) & 1
        gi = (g >> i) & 1
        nd = defaultdict(int)
        for (c, c2), cnt in dp.items():
            for x in (0, 1):
                for y in (0, 1):
                    s = (x ^ y ^ c) & 1
                    s2 = ((x ^ ai) ^ (y ^ bi) ^ c2) & 1
                    if (s ^ s2) != gi:
                        continue
                    nc = (x & y) ^ (x & c) ^ (y & c)  # majority
                    nc2 = ((x ^ ai) & (y ^ bi)) ^ ((x ^ ai) & c2) ^ ((y ^ bi) & c2)
                    nd[(nc, nc2)] += cnt
        dp = nd
    return sum(dp.values())


def local_valid_weight(w, a, b, g):
    """Local V1/V2 validity + weight formula, written explicitly bit-by-bit."""
    d = [((a >> i) & 1) ^ ((b >> i) & 1) ^ ((g >> i) & 1) for i in range(w)]
    ok = d[0] == 0
    for i in range(1, w):
        ta = (a >> (i - 1)) & 1
        tb = (b >> (i - 1)) & 1
        tg = (g >> (i - 1)) & 1
        if ta == tb == tg == 0 and d[i] != 0:
            ok = False
        if ta == tb == tg == 1 and d[i] != 1:
            ok = False
    wt = sum(0 if ((a >> j) & 1) == ((b >> j) & 1) == ((g >> j) & 1) else 1 for j in range(w - 1))
    return ok, wt


def validate_local_rule():
    out = {}
    bad_valid = bad_weight = 0
    for a in range(16):
        for b in range(16):
            for g in range(16):
                cnt = dp_count(4, a, b, g)
                ok, wt = local_valid_weight(4, a, b, g)
                if ok != (cnt > 0):
                    bad_valid += 1
                if cnt > 0 and cnt != (1 << (8 - wt)):
                    bad_weight += 1
    out["w4_all_4096_triples"] = {"bad_validity": bad_valid, "bad_weight": bad_weight}
    rng = random.Random(311)
    bad_valid32 = bad_weight32 = 0
    for _ in range(2000):
        a = rng.getrandbits(32); b = rng.getrandbits(32); g = rng.getrandbits(32)
        cnt = dp_count(32, a, b, g)
        ok, wt = local_valid_weight(32, a, b, g)
        if ok != (cnt > 0):
            bad_valid32 += 1
        if cnt > 0 and cnt != (1 << (64 - wt)):
            bad_weight32 += 1
    out["w32_random_2000_triples"] = {"bad_validity": bad_valid32, "bad_weight": bad_weight32}
    out["weight0_examples"] = {}
    for (a, b, g) in [(1 << 31, 0, 1 << 31), (1 << 31, 1 << 31, 0)]:
        cnt = dp_count(32, a, b, g)
        out["weight0_examples"]["%08x,%08x,%08x" % (a, b, g)] = {
            "xdp_count": str(cnt), "equals_2^64": cnt == (1 << 64),
            "probability": cnt / float(1 << 64)}
    return out


# ---------- trace additions for a hitting input ----------
def trace_hit(tag, rounds, Din, Dout):
    rng = random.Random(100 + rounds)
    for trial in range(20000):
        x = [rng.getrandbits(32) for _ in range(16)]
        y = [a ^ b for a, b in zip(x, Din)]
        stx, sty = list(x), list(y)
        adds = []
        for r in range(rounds):
            qrs = ([(i, i + 4, i + 8, i + 12) for i in range(4)] if r % 2 == 0 else
                   [(i, 4 + ((i + 1) & 3), 8 + ((i + 2) & 3), 12 + ((i + 3) & 3)) for i in range(4)])
            for (a, b, c, d) in qrs:
                for step in range(4):
                    if step == 0:
                        i, j, x_i, x_j = a, b, a, b
                    elif step == 1:
                        i, j, x_i, x_j = c, d, c, d
                    elif step == 2:
                        i, j, x_i, x_j = a, b, a, b
                    else:
                        i, j, x_i, x_j = c, d, c, d
                    ad = stx[i] ^ sty[i]
                    bd = stx[j] ^ sty[j]
                    s1 = (stx[i] + stx[j]) & MASK
                    s2 = (sty[i] + sty[j]) & MASK
                    gd = s1 ^ s2
                    stx[i] = s1
                    sty[i] = s2
                    ok, wt = local_valid_weight(32, ad, bd, gd)
                    adds.append({"step": step, "a": hex(ad), "b": hex(bd), "g": hex(gd),
                                 "valid": ok, "weight": wt})
                    if step == 0:
                        stx[d] = rotl(stx[d] ^ stx[a], 16); sty[d] = rotl(sty[d] ^ sty[a], 16)
                    elif step == 1:
                        stx[b] = rotl(stx[b] ^ stx[c], 12); sty[b] = rotl(sty[b] ^ sty[c], 12)
                    elif step == 2:
                        stx[d] = rotl(stx[d] ^ stx[a], 8); sty[d] = rotl(sty[d] ^ sty[a], 8)
                    else:
                        stx[b] = rotl(stx[b] ^ stx[c], 7); sty[b] = rotl(sty[b] ^ sty[c], 7)
        if [a ^ b for a, b in zip(stx, sty)] == Dout:
            return {"found": True, "trial": trial, "x_input_words_hex": [hex(v) for v in x],
                    "additions": adds, "weight_sum": sum(t["weight"] for t in adds),
                    "all_valid": all(t["valid"] for t in adds)}
    return {"found": False}


def simulate(tag, N, chunk=1 << 18, seed=None):
    d = json.loads((G311 / ("g311_%s.json" % tag)).read_text(encoding="utf-8"))
    c = d["candidate"]
    Din = np.array(words(c["input_hex"]), dtype=np.uint32)
    Dout = np.array(words(c["output_hex"]), dtype=np.uint32)
    rng = np.random.default_rng(seed if seed is not None else 9000 + d["rounds"])
    hits = 0
    t0 = time.time()
    done = 0
    while done < N:
        m = min(chunk, N - done)
        X = rng.integers(0, 1 << 32, size=(m, 16), dtype=np.uint64).astype(np.uint32)
        Y = X ^ Din
        for r in range(d["rounds"]):
            if r % 2 == 0:
                X = vcol(X); Y = vcol(Y)
            else:
                X = vdiag(X); Y = vdiag(Y)
        D = X ^ Y
        hits += int(np.sum(np.all(D == Dout, axis=1)))
        done += m
    return {"tag": tag, "rounds": d["rounds"], "N": N, "hits": hits,
            "p_hat": hits / N, "expected_2_minus_W": 2.0 ** (-d["min_weight_found"]),
            "ratio": (hits / N) / (2.0 ** (-d["min_weight_found"])),
            "seconds": round(time.time() - t0, 3)}


def boundary_tests(tag):
    d = json.loads((G311 / ("g311_%s.json" % tag)).read_text(encoding="utf-8"))
    c = d["candidate"]
    Din = words(c["input_hex"]); Dout = words(c["output_hex"])
    base = [[0] * 16, [0xFFFFFFFF] * 16, [0x7FFFFFFF] * 16, [0x80000000] * 16,
            [0xAAAAAAAA] * 16, [0x55555555] * 16, list(range(16)),
            [0xFFFFFFFF - i for i in range(16)]]
    rng = random.Random(777)
    for _ in range(20):
        base.append([rng.choice([0, 1, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFF, rng.getrandbits(32)])
                     for _ in range(16)])
    bad = 0
    for x in base:
        y = [a ^ b for a, b in zip(x, Din)]
        z = [a ^ b for a, b in zip(rounds_scalar(x, d["rounds"]), rounds_scalar(y, d["rounds"]))]
        if z != Dout:
            bad += 1
    return {"tag": tag, "tests": len(base), "mismatches": bad}


def main():
    out = {"started_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
    out["local_rule_vs_dp"] = validate_local_rule()
    out["simulations"] = []
    out["boundary"] = []
    out["traces"] = {}
    for tag, N in [("r1", 1 << 20), ("r1_singlebit", 1 << 22), ("r2", 1 << 22)]:
        sim = simulate(tag, N)
        out["simulations"].append(sim)
        print("SIM", sim, flush=True)
        out["boundary"].append(boundary_tests(tag))
        d = json.loads((G311 / ("g311_%s.json" % tag)).read_text(encoding="utf-8"))
        c = d["candidate"]
        tr = trace_hit(tag, d["rounds"], words(c["input_hex"]), words(c["output_hex"]))
        tr["reported_per_addition_weights"] = c["per_addition_weights"]
        tr["reported_weight_sum"] = c["weight_recomputed_closed_form"]
        tr["weights_match_JSON"] = [a["weight"] for a in tr.get("additions", [])] == c["per_addition_weights"]
        out["traces"][tag] = tr
        print("TRACE", tag, "found", tr.get("found"), "weights_match", tr.get("weights_match_JSON"),
              "sum", tr.get("weight_sum"), "valid", tr.get("all_valid"), flush=True)
    # zero input is a hitting input for the probability-1 r1 witness
    d = json.loads((G311 / "g311_r1.json").read_text(encoding="utf-8"))
    c = d["candidate"]
    x = [0] * 16
    y = words(c["input_hex"])
    z = [a ^ b for a, b in zip(rounds_scalar(x, 1), rounds_scalar(y, 1))]
    out["r1_zero_input_hits_witness"] = z == words(c["output_hex"])
    out["finished_utc"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    OUT.write_text(json.dumps(out, indent=2), encoding="utf-8")
    print("local rule:", out["local_rule_vs_dp"], flush=True)
    print("zero input hits r1 witness:", out["r1_zero_input_hits_witness"], flush=True)


if __name__ == "__main__":
    main()
