#!/usr/bin/env python3
"""G3.10 toy checks for EM alternatives (pure Python, standard library).

TOY ONLY: block length n=16, "256-bit analog" key entropy = 8 bits, so the
support size is 2^8 = sqrt(2^16).  This reproduces the *scaling structure*
of the attacks in G3.10_EM_ALTERNATIVES.md; numbers are NOT claims about
T64-2's n=512 parameters.

Checked formulas:
  A. G3.8 one-round support attack on K_in (and symmetric K_out attack).
  B. Two-round EM with 2 independent 256-bit keys expanded to 512-bit
     masks, no final whitening:
         E(x) = P2( P1(x xor W1(K1)) xor W2(K2) ).
     Attack: guess K1, use P2^{-1}(y0) and test the second query.
  C. Two-round KAC with three 256-bit (expanded) whitening keys:
         E(x) = P2( P1(x xor W0(K0)) xor W1(K1) ) xor W2(K2).
     MITM with two known pairs: enumerate K0 and K2, match differences.
  D. Full-support (512-bit analog) difference image size / public-codebook
     threshold sanity check (n=16: |I_Delta(S)| <= N/2 for Delta != 0).

No production/SPEC/KAT files are touched.
"""
import json
import os
import random
import time


def rand_perm(rng, N):
    p = list(range(N))
    rng.shuffle(p)
    return p


def invert(p):
    inv = [0] * len(p)
    for i, v in enumerate(p):
        inv[v] = i
    return inv


def main():
    t0 = time.time()
    n = 16
    N = 1 << n
    s = 8                 # 256-bit analog key entropy in bits = n/2
    M = 1 << s            # support size = 2^8 = sqrt(N)
    trials = 40
    rng = random.Random(0x47333130)

    stats = {
        "one_round_Kin_support_attack_success": 0,
        "one_round_Kout_support_attack_success": 0,
        "two_round_two_key_guessK1_success": 0,
        "two_round_two_key_guessK2_success": 0,
        "two_round_three_key_MITM_true_found": 0,
        "two_round_three_key_MITM_true_verified": 0,
    }
    mitm_total_matches = 0
    mitm_false_candidates = 0

    for trial in range(trials):
        P = rand_perm(rng, N)
        P1 = rand_perm(rng, N)
        P2 = rand_perm(rng, N)
        Pi = invert(P)
        P1i = invert(P1)
        P2i = invert(P2)
        S = rng.sample(range(N), M)          # support of a low-entropy key
        Sset = set(S)
        xs = rng.sample(range(N), 3)
        x0, x1, x2 = xs
        delta = x0 ^ x1
        if delta == 0:
            continue

        # ---------- A1. one-round support attack on K_in ----------
        kin = rng.choice(S)
        kout = rng.randrange(N)
        e1 = lambda x: P[x ^ kin] ^ kout
        y0, y1 = e1(x0), e1(x1)
        # G3.8 image for queries at x0,x1: {P(x0^z) xor P(x1^z) : z in S}
        image = {P[x0 ^ z] ^ P[x1 ^ z] for z in S}
        if (y0 ^ y1) in image:
            stats["one_round_Kin_support_attack_success"] += 1

        # ---------- A2. symmetric one-round support attack on K_out ----------
        kin2 = rng.randrange(N)
        kout2 = rng.choice(S)
        e2 = lambda x: P[x ^ kin2] ^ kout2
        Y0, Y1 = e2(x0), e2(x1)
        ok = False
        for t in S:
            z = Pi[Y0 ^ t]
            if (P[z ^ delta] ^ t) == Y1:
                ok = True
                break
        if ok:
            stats["one_round_Kout_support_attack_success"] += 1

        # ---------- B. two-round EM, two keys, no final whitening ----------
        # toy expansion: 8-bit seed -> 16-bit mask; W1, W2 are injective maps.
        W1 = [rng.randrange(N) for _ in range(M)]
        W2 = [rng.randrange(N) for _ in range(M)]
        k1seed = rng.randrange(M)
        k2seed = rng.randrange(M)
        K0, K1 = W1[k1seed], W2[k2seed]

        def E2(x):
            return P2[P1[x ^ K0] ^ K1]

        Y0, Y1, Y2 = E2(x0), E2(x1), E2(x2)
        w = P2i[Y0]
        found = False
        for seed in range(M):
            a = W1[seed]
            dd = P1[x0 ^ a] ^ P1[x1 ^ a]
            if P2[w ^ dd] == Y1:
                # recover the second whitening mask from this candidate and
                # verify on a third query (full key-recovery test).
                kk1 = P1[x0 ^ a] ^ w
                if P2[P1[x2 ^ a] ^ kk1] == Y2:
                    found = True
                    break
        if found:
            stats["two_round_two_key_guessK1_success"] += 1

        # symmetric: guess K2, invert first permutation via P1^{-1}
        # y0 = P2(P1(x0^K0)^K1); given K1seed, u=P2^{-1}(y0)^K1=P1(x0^K0)
        # => K0=P1^{-1}(u). Test second pair.
        found2 = False
        for seed in range(M):
            b = W2[seed]
            u0 = P2i[Y0] ^ b
            a0 = P1i[u0]
            # x0 ^ a0 should be K0
            kk0 = x0 ^ a0
            if P2[P1[x1 ^ kk0] ^ b] == Y1:
                found2 = True
                break
        if found2:
            stats["two_round_two_key_guessK2_success"] += 1

        # ---------- C. two-round KAC, three whitening keys, MITM ----------
        K0m, K1m, K2m = rng.randrange(N), rng.randrange(N), rng.randrange(N)
        # For the MITM formula we enumerate the *supports* of the outer
        # masks: use S as a generic 256-value support for each outer mask.
        S0 = rng.sample(range(N), M)
        S2 = rng.sample(range(N), M)
        K0t, K2t = rng.choice(S0), rng.choice(S2)
        K1t = K1m

        def E3(x):
            return P2[P1[x ^ K0t] ^ K1t] ^ K2t

        Z0, Z1, Z2 = E3(x0), E3(x1), E3(x2)
        left = {}
        for a in S0:
            L = P1[x0 ^ a] ^ P1[x1 ^ a]
            left.setdefault(L, []).append(a)
        found_triples = []
        for b in S2:
            R = P2i[Z0 ^ b] ^ P2i[Z1 ^ b]
            for a in left.get(R, []):
                kk1 = P1[x0 ^ a] ^ P2i[Z0 ^ b]
                if P2[P1[x2 ^ a] ^ kk1] ^ b == Z2:
                    found_triples.append((a, kk1, b))
        mitm_total_matches += len(found_triples)
        if (K0t, K1t, K2t) in found_triples:
            stats["two_round_three_key_MITM_true_found"] += 1
            stats["two_round_three_key_MITM_true_verified"] += 1
        else:
            # Count whether any verified triple exists (true one should).
            mitm_false_candidates += len(found_triples)

    # ---------- D. full-support difference image threshold (single P) ----------
    Pf = rand_perm(rng, N)
    delta = 1
    img = {Pf[z] ^ Pf[z ^ delta] for z in range(N)}
    full_support = {
        "n": n,
        "N": N,
        "delta": delta,
        "image_size": len(img),
        "N_over_2": N // 2,
        "image_fraction": len(img) / N,
        "ideal_false_accept_bound": len(img) / (N - 1),
        "lower_bound_advantage": 1 - len(img) / (N - 1),
        "note": "full-support delta=1, public-codebook toy sanity check only",
    }

    out = {
        "toy": True,
        "n_bits": n,
        "N": N,
        "key_entropy_bits_analog": s,
        "support_size_M": M,
        "trials": trials,
        "success_counts": stats,
        "mitm_total_verified_matches": mitm_total_matches,
        "mitm_false_or_extra_candidates": mitm_false_candidates,
        "full_support_check": full_support,
        "note": (
            "TOY scaling check only (n=16, support=2^8). NOT a claim about "
            "T64-2 n=512; the real attacks in the report follow the same "
            "equations with n=512 and support 2^256."
        ),
        "elapsed_s": round(time.time() - t0, 2),
    }
    dst = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                       "g310_alt_toy_results.json")
    with open(dst, "w", encoding="utf-8") as f:
        json.dump(out, f, indent=1)
    print(json.dumps(out, indent=1))


if __name__ == "__main__":
    main()
