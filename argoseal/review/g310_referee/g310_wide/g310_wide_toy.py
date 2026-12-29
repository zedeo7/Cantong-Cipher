#!/usr/bin/env python3
"""G3.10 wide-block alternative toy (pure standard library).

TOY ONLY: block w=8 bits, key 8 bits, X = two blocks (16 bits), 512-bit-key
block-cipher analog.  Checks:
  * unknown-X candidate X count from public C (ideal keyed two-block cipher);
  * known-X generic key search cost (2^w, not 2^(w/2));
  * contrast with a two-pad XOR toy: known-X MITM is 2^(w/2) per side;
  * effect of leaking one of two 4-bit ss halves when K=H(ss1||ss2).

NOT a claim about Threefish, Skein, X-Wing or T64-2.  No production files.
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
    w = 8               # block/key analog bits
    N = 1 << w          # 2^w keys, 2^w block values
    trials = 200
    rng = random.Random(0x47333130)

    # For each 8-bit key: two independent block permutations, one for each
    # of the two blocks (models distinct tweaks / domain-separated blocks).
    P0, P1, I0, I1 = [], [], [], []
    for _ in range(N):
        p0 = rand_perm(rng, N)
        p1 = rand_perm(rng, N)
        P0.append(p0)
        P1.append(p1)
        I0.append(invert(p0))
        I1.append(invert(p1))

    sums = {
        "unknownX_distinct_candidates": 0,
        "knownX_key_matches": 0,
        "single_ss_leak_tested_keys": 0,
        "single_ss_leak_knownX_matches": 0,
        "two_pad_knownX_mitm_pairs": 0,
    }

    # H(ss1,ss2) toy key derivation (8-bit K from two 4-bit ss halves).
    def H(ss1, ss2):
        return (37 * ss1 + 101 * ss2 + 7) & 0xFF

    for _ in range(trials):
        kstar = rng.randrange(N)
        x0 = rng.randrange(N)
        x1 = rng.randrange(N)
        c0 = P0[kstar][x0]
        c1 = P1[kstar][x1]

        # unknown X: enumerate all 2^w keys, decrypt C -> candidate (x0,x1)
        cand = set()
        for k in range(N):
            cand.add((I0[k][c0], I1[k][c1]))
        sums["unknownX_distinct_candidates"] += len(cand)

        # known X: generic key search over all 2^w keys, verify on the two
        # known plaintext-ciphertext block pairs.
        matches = 0
        for k in range(N):
            if P0[k][x0] == c0 and P1[k][x1] == c1:
                matches += 1
        sums["knownX_key_matches"] += matches

        # Leaking one ss half: K=H(ss1||ss2); ss1 known, enumerate ss2 (2^4).
        s1 = rng.randrange(16)
        s2 = rng.randrange(16)
        kstar2 = H(s1, s2)
        # overwrite the true key pair for this sub-test with a fresh one
        # consistent with H: choose x,c under kstar2.
        x0b = rng.randrange(N)
        x1b = rng.randrange(N)
        c0b = P0[kstar2][x0b]
        c1b = P1[kstar2][x1b]
        matched2 = 0
        for s2c in range(16):
            kc = H(s1, s2c)
            if P0[kc][x0b] == c0b and P1[kc][x1b] == c1b:
                matched2 += 1
        sums["single_ss_leak_tested_keys"] += 16
        sums["single_ss_leak_knownX_matches"] += matched2

        # Contrast: two-pad XOR scheme with X 16 bits and two 4-bit pad keys.
        # Pads S1[k1], S2[k2] are random 16-bit values.
        S1 = [rng.randrange(1 << 16) for _ in range(16)]
        S2 = [rng.randrange(1 << 16) for _ in range(16)]
        k1 = rng.randrange(16)
        k2 = rng.randrange(16)
        X = rng.randrange(1 << 16)
        C = X ^ S1[k1] ^ S2[k2]
        left = {X ^ C ^ S1[a] for a in range(16)}
        pairs = 0
        for b in range(16):
            if S2[b] in left:
                pairs += 1
        sums["two_pad_knownX_mitm_pairs"] += pairs

    out = {
        "toy": True,
        "block_bits_w": w,
        "key_bits": w,
        "X_bits": 2 * w,
        "trials": trials,
        "averages": {
            "unknownX_distinct_candidates": sums["unknownX_distinct_candidates"] / trials,
            "knownX_key_matches": sums["knownX_key_matches"] / trials,
            "single_ss_leak_knownX_matches": sums["single_ss_leak_knownX_matches"] / trials,
            "two_pad_knownX_mitm_pairs": sums["two_pad_knownX_mitm_pairs"] / trials,
        },
        "note": (
            "n=8 toy only: 2^w=256 key trials vs 2^(w/2)=16 per pad side; "
            "NOT Threefish/Skein/X-Wing/T64-2 claims.  Models ideal "
            "512-bit-key two-block cipher by 8-bit key/two independent "
            "block permutations."
        ),
        "elapsed_s": round(time.time() - t0, 2),
    }
    dst = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                       "g310_wide_toy_results.json")
    with open(dst, "w", encoding="utf-8") as f:
        json.dump(out, f, indent=1)
    print(json.dumps(out, indent=1))


if __name__ == "__main__":
    main()
