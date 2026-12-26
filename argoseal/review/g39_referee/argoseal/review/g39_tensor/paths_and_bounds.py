#!/usr/bin/env python3
"""G3.9 P1-B: Lambda_tensor activity paths, per-layer/aggregate bounds, branch sets.

All models are the *byte-activity* model of Lambda only (3 MDS modes + sigma).
Everything labelled "witness" is an actual byte vector recomputed through an
independent GF(256) implementation (tensor_core.py) built from SPEC/Go source.
Empirical sampling is labelled as such; no probability or trail-weight claim.
"""
import json, os, random, sys, time
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import tensor_core as T

OUT = os.path.join(HERE, "paths_and_bounds.json")


def mds_check():
    import itertools
    def det_gf(mat):
        n = len(mat)
        a = [row[:] for row in mat]
        det = 1
        for c in range(n):
            piv = None
            for r in range(c, n):
                if a[r][c]:
                    piv = r
                    break
            if piv is None:
                return 0
            if piv != c:
                a[c], a[piv] = a[piv], a[c]
            det = T.gf_mul(det, a[c][c])
            inv = 1
            for _ in range(254):
                inv = T.gf_mul(inv, a[c][c])
            for r in range(c + 1, n):
                if a[r][c]:
                    f = T.gf_mul(a[r][c], inv)
                    for k in range(c, n):
                        a[r][k] ^= T.gf_mul(f, a[c][k])
        return det
    bad = []
    counts = {}
    for k in range(1, 5):
        cnt = 0
        for rows in itertools.combinations(range(4), k):
            for cols in itertools.combinations(range(4), k):
                sub = [[T.M[r][c] for c in cols] for r in rows]
                cnt += 1
                if det_gf(sub) == 0:
                    bad.append([list(rows), list(cols)])
        counts[str(k)] = cnt
    return {"singular_submatrices": bad, "submatrix_counts": counts, "mds": not bad}


def byte_from_hex(h):
    return list(bytes.fromhex(h))


def hex64(x):
    return bytes(x).hex()


def main():
    t0 = time.time()
    out = {}
    out["mds"] = mds_check()

    # --- external vector validation against the frozen Go-generated vectors ---
    vpath = os.path.join(HERE, "..", "..", "docs", "vectors-a2-t64.json")
    vpath = os.path.abspath(vpath)
    vec = json.load(open(vpath, encoding="utf-8"))
    ok_lam = ok_inv = 0
    for e in vec["public_permutation_vectors"]:
        src = byte_from_hex(e["c20c_output_hex"])
        tgt = byte_from_hex(e["lambda_of_c20c_output_hex"])
        if T.lam(src) == tgt:
            ok_lam += 1
        if T.lam_inv(tgt) == src:
            ok_inv += 1
    out["vector_validation"] = {"vectors": len(vec["public_permutation_vectors"]),
                                "lambda_matches": ok_lam, "lambda_inverse_matches": ok_inv,
                                "source": os.path.relpath(vpath, HERE)}
    # rank / invertibility of Lambda over GF(2)
    A = T.lambda_bit_matrix()
    out["gf2_rank"] = T.rank_gf2(A)
    out["bit_matrix_nnz"] = int(A.sum())

    # --- explicit real witnesses: (name, x) ---
    witnesses = {}
    xA = [0] * 64
    xA[0:4] = [0x0E, 0x09, 0x0D, 0x0B]          # 0e090d0b || 0^60
    witnesses["A_0e090d0b"] = xA
    xB = [0] * 64
    xB[48:64] = byte_from_hex("d532b6702db6a8b9a970b9996fd52da9")
    witnesses["B_d532b670"] = xB
    xe0 = [0] * 64
    xe0[0] = 1
    witnesses["e0_single_bit"] = xe0
    # C1: one mode0 line at positions 16*i with values M^{-1} e_0 = col0(M^{-1})
    xC1 = [0] * 64
    for i in range(4):
        xC1[16 * i] = T.M_INV[i][0]
    witnesses["C1_mode0_preimage_e0"] = xC1
    # C2: layer1 = one mode1 line (i=0,k=0, all j) equal M^{-1} e_0; x = mode0^{-1}(layer1)
    s1 = [0] * 64
    for j in range(4):
        s1[4 * j] = T.M_INV[j][0]
    xC2 = T.apply_mode(s1, 0, inverse=True)
    witnesses["C2_L1_mode1_line_preimage"] = xC2
    # C3: preimage of a single output byte, i.e. Lambda^{-1}(e0)
    xe0y = [0] * 64
    xe0y[0] = 1
    witnesses["C3_Lambda_inv_e0"] = T.lam_inv(xe0y)
    # C4: Lambda^{-1} of the A-witness output (should be A witness itself; sanity)
    witnesses["C4_Lambda_inv_Aout"] = T.lam_inv(T.lam(xA))
    # C5: input = all-ones byte pattern but with one active line MDS-preimage style
    # C6: all-64 nonzero input (1,1,...,1) / Lambda applied
    xall = [1] * 64
    witnesses["C6_all_ones"] = xall
    # C7: random dense
    rng = random.Random(39)
    witnesses["C7_random_dense"] = [rng.randrange(1, 256) for _ in range(64)]

    wres = {}
    for name, x in witnesses.items():
        p = T.profile(x)
        # independent re-application check: Lambda(x) = sigma(S3)
        assert T.lam(x) == [int(b) for b in bytes.fromhex(p["lambda_output_hex"])]
        p["activity_constraints_ok"] = T.check_activity_constraints(x)["ok"]
        assert p["activity_constraints_ok"], (name, T.check_activity_constraints(x))
        # active-line diagnostics (per transition; pre-sigma layers)
        L = T.layer_states(x)
        a = [T.activity(v) for v in L]
        diag = []
        for l in range(3):
            pairs = []
            for q in range(16):
                ii = T.ids(l, q)
                s = sum(a[l][i] for i in ii)
                t = sum(a[l + 1][i] for i in ii)
                if s or t:
                    pairs.append([s, t])
            diag.append({"active_lines": len(pairs),
                         "tight_lines_s_plus_t_eq_5": sum(1 for s, t in pairs if s + t == 5),
                         "sum_s_plus_t": sum(s + t for s, t in pairs)})
        p["line_diagnostics"] = diag
        wres[name] = {"x_hex": hex64(x), **p}
    out["witness_profiles"] = wres

    # --- sample linear combinations of witness pairs to look for more E=20 paths ---
    names = ["A_0e090d0b", "B_d532b670", "e0_single_bit", "C1_mode0_preimage_e0",
             "C2_L1_mode1_line_preimage", "C3_Lambda_inv_e0"]
    rng = random.Random(3939)
    found = {}
    tested = 0
    for ia in range(len(names)):
        for ib in range(ia + 1, len(names)):
            xa, xb = witnesses[names[ia]], witnesses[names[ib]]
            pairs = [(1, 1), (1, 2), (2, 1), (1, 3), (3, 1), (1, 4), (4, 1), (1, 5), (5, 1)]
            pairs += [(rng.randrange(1, 256), rng.randrange(1, 256)) for _ in range(12)]
            for a, b in pairs:
                tested += 1
                x = [T.gf_mul(a, xa[i]) ^ T.gf_mul(b, xb[i]) for i in range(64)]
                if not any(x):
                    continue
                p = T.profile(x)
                L = p["layers"]
                if L[0] + L[3] == 20:
                    key = tuple(L)
                    if key not in found:
                        found[key] = {"x_hex": hex64(x), "pair": [names[ia], names[ib]],
                                      "a": a, "b": b, "layers": L,
                                      "bit_layers": p["bit_layers"]}
    out["linear_combination_search"] = {"pairs_tested": tested, "optimal_E20_profiles_found": [
        {"profile": list(k), **v} for k, v in sorted(found.items())]}

    # --- actual difference-branch-set sampling for fixed input supports ---
    def sample_support(supp, N, seed):
        rng = random.Random(seed)
        profs = {}
        out_supports = set()
        for _ in range(N):
            x = [0] * 64
            for i in supp:
                x[i] = rng.randrange(1, 256)
            p = T.profile(x)
            key = tuple(p["layers"])
            profs[key] = profs.get(key, 0) + 1
            out_supports.add(p["activity_patterns"][3])
        return {"support": supp, "N": N, "profile_distribution": {" ".join(map(str, k)): v for k, v in sorted(profs.items())},
                "distinct_output_supports": len(out_supports)}

    out["difference_branch_set_sampling"] = {
        "support_0_1_2_3_mode2_line": sample_support([0, 1, 2, 3], 300, 101),
        "support_0_16_32_48_mode0_line": sample_support([0, 16, 32, 48], 300, 102),
        "support_0_only": sample_support([0], 300, 103),
        "support_0_1": sample_support([0, 1], 300, 104),
    }
    # exhaustive single-byte values at position 0 (255 values): profile set
    onebyte_profiles = {}
    for v in range(1, 256):
        x = [0] * 64
        x[0] = v
        key = tuple(T.profile(x)["layers"])
        onebyte_profiles[key] = onebyte_profiles.get(key, 0) + 1
    out["single_byte_value_exhaustion_pos0"] = {" ".join(map(str, k)): v for k, v in onebyte_profiles.items()}
    # all 64 positions with value 1
    pos_profiles = {}
    for p0 in range(64):
        x = [0] * 64
        x[p0] = 1
        key = tuple(T.profile(x)["layers"])
        pos_profiles[key] = pos_profiles.get(key, 0) + 1
    out["single_active_byte_all_positions_value1"] = {" ".join(map(str, k)): v for k, v in pos_profiles.items()}

    # --- combinatorial activity-relaxation trail counts ---
    # per line with s active inputs: number of allowed nonempty output subsets, and
    # coefficient generating function for exact t.
    def poly_pow(base, e):
        r = [1]
        for _ in range(e):
            nr = [0] * (len(r) + len(base) - 1)
            for i, a in enumerate(r):
                for j, b in enumerate(base):
                    nr[i + j] += a * b
            r = nr
        return r
    # fixed A0 = A-witness support (positions 0..3): A1=16 forced, A2=64 forced;
    # each of the 16 mode2 lines has s=4 -> any nonempty output subset.
    gen = poly_pow([0, 4, 6, 4, 1], 16)  # coefficient t: number of A3 patterns of weight t
    out["activity_relaxation_clustering"] = {
        "fixed_A0_A_witness_support_0_1_2_3": {
            "A1_forced": 16, "A2_forced": 64,
            "A3_weight_16_patterns": gen[16],
            "A3_weight_64_patterns": gen[64],
            "all_nonempty_A3_patterns": sum(gen),
            "note": "coefficient of x^t in (4x+6x^2+4x^3+x^4)^16; relaxation activity sequences, NOT realisable differences",
        },
        "fixed_A0_one_mode0_line_all4": {
            "allowed_A1_nonempty_subsets": 15,
            "A2_given_A1_size_t": "4t", "A3_given_A1_size_t": "16t",
            "profiles_by_t": {str(t): [4, t, 4 * t, 16 * t] for t in range(1, 5)},
        },
        "per_line_allowed_output_activity_counts": {"s=1": 1, "s=2": 5, "s=3": 11, "s=4": 15,
                                                    "note": "sum_{t=max(1,5-s)}^{4} C(4,t)"},
    }

    # --- derived summaries for the errata-checked claims ---
    e20_profiles = sorted({tuple(v["layers"]) for v in wres.values()
                           if v["layers"][0] + v["layers"][3] == 20})
    pairs = sorted({(p[1], p[2]) for p in e20_profiles})
    out["e20_witness_summary"] = {
        "profiles": [list(p) for p in e20_profiles],
        "b1_values": sorted({p[1] for p in e20_profiles}),
        "b2_values": sorted({p[2] for p in e20_profiles}),
        "pairs_b1_b2": [[a, b] for a, b in pairs],
        "min_pair_sum": min(a + b for a, b in pairs),
    }
    # Is the layer-profile reversal under Lambda^{-1} a general rule? (empirical check)
    rng2 = random.Random(20261226)
    Nrev = 200
    rev = 0
    for _ in range(Nrev):
        x = [rng2.randrange(256) for _ in range(64)]
        if not any(x):
            continue
        fwd = T.profile(x)["layers"]
        inv = T.profile(T.lam_inv(x))["layers"]
        if fwd == inv[::-1]:
            rev += 1
    out["inverse_profile_reversal_check"] = {
        "N": Nrev, "reversals": rev,
        "B_equals_LambdaInv_A": T.lam_inv(witnesses["A_0e090d0b"]) == witnesses["B_d532b670"],
        "C2_equals_LambdaInv_C1": T.lam_inv(witnesses["C1_mode0_preimage_e0"]) == witnesses["C2_L1_mode1_line_preimage"],
        "note": "profile reversal under Lambda^{-1} is NOT general; only C3=Lambda^{-1}(e0) is an inverse image among the witness pairs",
    }

    out["elapsed_s"] = time.time() - t0
    with open(OUT, "w", encoding="utf-8") as f:
        json.dump(out, f, indent=2, default=str)
    # concise console summary
    print("mds:", out["mds"]["mds"], "| vector lambda/inv:", ok_lam, ok_inv, "| gf2 rank:", out["gf2_rank"])
    for name, v in wres.items():
        print(name, v["layers"], v["bit_layers"])
    print("E=20 linear-combination profiles:", [list(k) for k in sorted(found)])
    print("single byte all values profiles:", out["single_byte_value_exhaustion_pos0"])
    print("single active byte all positions:", out["single_active_byte_all_positions_value1"])
    print("clustering:", json.dumps(out["activity_relaxation_clustering"], indent=1)[:1200])
    print("sampling:", json.dumps(out["difference_branch_set_sampling"], indent=1)[:1200])
    print("elapsed", out["elapsed_s"])


if __name__ == "__main__":
    main()
