#!/usr/bin/env python3
"""G3.9 P1-B tensor-trail referee: fully independent re-computation.

Written from docs/SPEC-A2.md 5.1 and the M/mode/sigma definitions in
t64_2.go.  Imports neither review/g39_tensor/* nor any other analyst module.
Checks the numeric claims of review/G3.9_TENSOR_TRAILS.md.
"""
import json, random, sys, time
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent  # .../argoseal
TENSOR = ROOT / "review" / "g39_tensor"
OUT = HERE / "referee39_verify_result.json"

M = [[2, 3, 1, 1], [1, 2, 3, 1], [1, 1, 2, 3], [3, 1, 1, 2]]
M_INV_EXPECTED = [[0x0E, 0x0B, 0x0D, 0x09], [0x09, 0x0E, 0x0B, 0x0D],
                  [0x0D, 0x09, 0x0E, 0x0B], [0x0B, 0x0D, 0x09, 0x0E]]


def gmul(a, b):
    r = 0
    for _ in range(8):
        if b & 1:
            r ^= a
        hi = a & 0x80
        a = (a << 1) & 0xFF
        if hi:
            a ^= 0x1B
        b >>= 1
    return r


MUL = [[gmul(a, b) for b in range(256)] for a in range(256)]
assert all(MUL[a][1] == a for a in range(256))


def ginv(a):
    assert a
    for b in range(1, 256):
        if MUL[a][b] == 1:
            return b
    raise AssertionError


def mat_inv(mat):
    n = len(mat)
    a = [list(row) + [1 if i == j else 0 for j in range(n)] for i, row in enumerate(mat)]
    for c in range(n):
        piv = next(r for r in range(c, n) if a[r][c])
        a[c], a[piv] = a[piv], a[c]
        iv = ginv(a[c][c])
        a[c] = [MUL[iv][x] for x in a[c]]
        for r in range(n):
            if r != c and a[r][c]:
                f = a[r][c]
                a[r] = [x ^ MUL[f][y] for x, y in zip(a[r], a[c])]
    return [row[n:] for row in a]


M_INV = mat_inv(M)


def ids(mode, line, n):
    if mode == 0:
        return 16 * n + 4 * (line >> 2) + (line & 3)
    if mode == 1:
        return 16 * (line >> 2) + 4 * n + (line & 3)
    return 16 * (line >> 2) + 4 * (line & 3) + n


def apply_mode(state, mode, inverse=False):
    mat = M_INV if inverse else M
    out = list(state)
    for line in range(16):
        ii = [ids(mode, line, n) for n in range(4)]
        v = [state[i] for i in ii]
        for r in range(4):
            acc = 0
            for c in range(4):
                acc ^= MUL[mat[r][c]][v[c]]
            out[ii[r]] = acc
    return out


def sigma(s):
    out = [0] * 64
    for n in range(64):
        out[(5 * n + 17) & 63] = s[n]
    return out


def sigma_inv(s):
    return [s[(5 * n + 17) & 63] for n in range(64)]


def lam(x):
    s = list(x)
    for mode in (0, 1, 2):
        s = apply_mode(s, mode)
    return sigma(s)


def lam_inv(y):
    s = sigma_inv(list(y))
    for mode in (2, 1, 0):
        s = apply_mode(s, mode, inverse=True)
    return s


def layers(x):
    s = list(x)
    out = [list(s)]
    for mode in (0, 1, 2):
        s = apply_mode(s, mode)
        out.append(list(s))
    return out


def wt_byte(v):
    return sum(1 for z in v if z)


def wt_bit(v):
    return sum(z.bit_count() for z in v)


def activity(v):
    return [1 if z else 0 for z in v]


def profile(x):
    L = layers(x)
    y = sigma(L[3])
    return {"layers": [wt_byte(v) for v in L],
            "bit_layers": [wt_bit(v) for v in L],
            "activity_patterns": ["".join(map(str, activity(v))) for v in L],
            "states_hex": [bytes(v).hex() for v in L],
            "lambda_output_hex": bytes(y).hex()}


def line_diag(x):
    a = [activity(v) for v in layers(x)]
    diag = []
    for l in range(3):
        pairs = []
        for q in range(16):
            ii = [ids(l, q, n) for n in range(4)]
            s = sum(a[l][i] for i in ii)
            t = sum(a[l + 1][i] for i in ii)
            if s or t:
                pairs.append([s, t])
        diag.append({"active_lines": len(pairs),
                     "tight_lines_s_plus_t_eq_5": sum(1 for s, t in pairs if s + t == 5),
                     "sum_s_plus_t": sum(s + t for s, t in pairs)})
    return diag


def check_48(x):
    a = [activity(v) for v in layers(x)]
    bad = 0
    for l in range(3):
        for q in range(16):
            ii = [ids(l, q, n) for n in range(4)]
            s = sum(a[l][i] for i in ii)
            t = sum(a[l + 1][i] for i in ii)
            if s == 0 and t != 0:
                bad += 1
            if s > 0 and s + t < 5:
                bad += 1
    return bad


def mds_checks():
    from itertools import combinations
    def det(mat):
        n = len(mat)
        a = [row[:] for row in mat]
        d = 1
        for c in range(n):
            piv = next((r for r in range(c, n) if a[r][c]), None)
            if piv is None:
                return 0
            if piv != c:
                a[c], a[piv] = a[piv], a[c]
            d = MUL[d][a[c][c]]
            iv = ginv(a[c][c])
            for r in range(c + 1, n):
                if a[r][c]:
                    f = MUL[a[r][c]][iv]
                    for k in range(c, n):
                        a[r][k] ^= MUL[f][a[c][k]]
        return d
    counts = {}
    bad = []
    for k in range(1, 5):
        cnt = 0
        for rows in combinations(range(4), k):
            for cols in combinations(range(4), k):
                cnt += 1
                if det([[M[r][c] for c in cols] for r in rows]) == 0:
                    bad.append([list(rows), list(cols)])
        counts[str(k)] = cnt
    return {"submatrix_counts": counts, "singular": bad, "mds": not bad}


def main():
    out = {"started_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
    ev = {}

    # structural checks
    ev["mds"] = mds_checks()
    prod = [[0] * 4 for _ in range(4)]
    for i in range(4):
        for j in range(4):
            acc = 0
            for k in range(4):
                acc ^= MUL[M[i][k]][M_INV[k][j]]
            prod[i][j] = acc
    ev["M_times_Minv_is_identity"] = prod == [[1 if i == j else 0 for j in range(4)] for i in range(4)]
    ev["computed_M_inv_equals_expected"] = M_INV == M_INV_EXPECTED
    part = True
    for mode in range(3):
        seen = []
        for line in range(16):
            cells = [ids(mode, line, n) for n in range(4)]
            part &= len(set(cells)) == 4
            part &= sorted((cells[n] >> (2 * (2 - mode))) & 3 for n in range(4)) == [0, 1, 2, 3]
            seen += cells
        part &= sorted(seen) == list(range(64))
    ev["mode_line_partitions_ok"] = part

    # frozen public vectors
    vec = json.loads((ROOT / "docs" / "vectors-a2-t64.json").read_text(encoding="utf-8"))
    ok = ok_inv = 0
    for e in vec["public_permutation_vectors"]:
        src = list(bytes.fromhex(e["c20c_output_hex"]))
        tgt = list(bytes.fromhex(e["lambda_of_c20c_output_hex"]))
        ok += lam(src) == tgt
        ok_inv += lam_inv(tgt) == src
    ev["frozen_vectors"] = {"n": len(vec["public_permutation_vectors"]), "lambda_matches": ok,
                            "lambda_inv_matches": ok_inv}

    # bit matrix rank/nnz
    rows = []
    for i in range(512):
        x = [0] * 64
        x[i // 8] = 1 << (i % 8)
        y = lam(x)
        m = 0
        for j in range(512):
            if (y[j // 8] >> (j % 8)) & 1:
                m |= 1 << j
        rows.append(m)
    piv = {}
    for r in rows:
        while r:
            b = r.bit_length() - 1
            if b in piv:
                r ^= piv[b]
            else:
                piv[b] = r
                break
    ev["gf2_rank"] = len(piv)
    ev["bit_matrix_nnz"] = sum(r.bit_count() for r in rows)

    # witness profiles from JSON, recomputed independently
    d = json.loads((TENSOR / "paths_and_bounds.json").read_text(encoding="utf-8"))
    wres = d["witness_profiles"]
    mismatches = []
    recomp = {}
    for name, v in wres.items():
        x = list(bytes.fromhex(v["x_hex"]))
        p = profile(x)
        ld = line_diag(x)
        for key in ["layers", "bit_layers", "activity_patterns", "states_hex", "lambda_output_hex"]:
            if p[key] != v[key]:
                mismatches.append({"witness": name, "field": key})
        if ld != v["line_diagnostics"]:
            mismatches.append({"witness": name, "field": "line_diagnostics"})
        if check_48(x) != 0:
            mismatches.append({"witness": name, "field": "48line", "bad": check_48(x)})
        recomp[name] = {"x_hex": v["x_hex"], **p, "line_diagnostics": ld,
                        "check_48_bad": check_48(x),
                        "b3_equals_lambda_output_byte_weight": p["layers"][3] == wt_byte(list(bytes.fromhex(p["lambda_output_hex"]))),
                        "lambda_output_bit_weight_equals_layer3_bit_weight": wt_bit(list(bytes.fromhex(p["lambda_output_hex"]))) == p["bit_layers"][3]}
    ev["witness_field_mismatches"] = mismatches
    ev["witness_profiles_independent"] = recomp

    # reconstruct the two new witnesses from their definitions, compare x_hex
    c1 = [0] * 64
    for i in range(4):
        c1[16 * i] = M_INV[i][0]
    s1 = [0] * 64
    for j in range(4):
        s1[4 * j] = M_INV[j][0]
    c2 = apply_mode(s1, 0, inverse=True)
    ev["C1_reconstructed_equals_json"] = bytes(c1).hex() == wres["C1_mode0_preimage_e0"]["x_hex"]
    ev["C2_reconstructed_equals_json"] = bytes(c2).hex() == wres["C2_L1_mode1_line_preimage"]["x_hex"]
    ev["C1_reconstruction_profile"] = profile(c1)["layers"]
    ev["C2_reconstruction_profile"] = profile(c2)["layers"]

    # profiles and bound attainments
    names = ["A_0e090d0b", "B_d532b670", "C1_mode0_preimage_e0", "C2_L1_mode1_line_preimage",
             "e0_single_bit", "C3_Lambda_inv_e0"]
    table = {}
    for n in names:
        L = recomp[n]["layers"]
        table[n] = {"b": L, "b0_plus_b3": L[0] + L[3], "total": sum(L),
                    "adjacent_sums": [L[0] + L[1], L[1] + L[2], L[2] + L[3]],
                    "bit_layers": recomp[n]["bit_layers"],
                    "line_diagnostics": recomp[n]["line_diagnostics"]}
    ev["witness_table"] = table
    endpoint_names = [n for n in names if table[n]["b0_plus_b3"] == 20]
    ev["endpoint20_witnesses"] = endpoint_names
    ev["endpoint20_profiles"] = {n: table[n]["b"] for n in endpoint_names}
    ev["total25_witnesses"] = [n for n in names if table[n]["total"] == 25]
    ev["adjacent_tight_witnesses"] = {
        "b0+b1=5": [n for n in names if table[n]["adjacent_sums"][0] == 5],
        "b1+b2=5": [n for n in names if table[n]["adjacent_sums"][1] == 5],
        "b2+b3=5": [n for n in names if table[n]["adjacent_sums"][2] == 5],
    }
    ev["per_layer_min_witnesses"] = {
        f"b{l}": {"min": min(table[n]["b"][l] for n in names),
                  "witnesses": [n for n in names if table[n]["b"][l] == 1]}
        for l in range(4)}
    # observed middle values at endpoint 20
    ev["endpoint20_observed_middle_values"] = {
        "b1": sorted({table[n]["b"][1] for n in endpoint_names}),
        "b2": sorted({table[n]["b"][2] for n in endpoint_names}),
        "pairs_b1_b2": sorted({(table[n]["b"][1], table[n]["b"][2]) for n in endpoint_names}),
        "min_b1_plus_b2": min(table[n]["b"][1] + table[n]["b"][2] for n in endpoint_names),
    }

    # sigma support claim for A
    LA = layers(list(bytes.fromhex(wres["A_0e090d0b"]["x_hex"])))
    pre = {i for i, z in enumerate(LA[3]) if z}
    post = {i for i, z in enumerate(lam(list(bytes.fromhex(wres["A_0e090d0b"]["x_hex"])))) if z}
    ev["A_S3_support_pre_sigma"] = {"size": len(pre), "all_n_mod_4_eq_0": all(i % 4 == 0 for i in pre),
                                    "sorted": sorted(pre)}
    ev["A_Lambda_support_post_sigma"] = {"size": len(post), "all_n_mod_4_eq_1": all(i % 4 == 1 for i in post),
                                         "sorted": sorted(post)}

    # clustering arithmetic / polynomial coefficients
    def poly_pow(base, e):
        r = [1]
        for _ in range(e):
            nr = [0] * (len(r) + len(base) - 1)
            for i, a in enumerate(r):
                for j, b in enumerate(base):
                    nr[i + j] += a * b
            r = nr
        return r
    gen = poly_pow([0, 4, 6, 4, 1], 16)
    ev["clustering"] = {"gen_coeff_16": gen[16], "four_to_16": 4 ** 16,
                        "gen_coeff_64": gen[64], "all_nonempty_A3": sum(gen), "fifteen_to_16": 15 ** 16,
                        "match": gen[16] == 4 ** 16 and gen[64] == 1 and sum(gen) == 15 ** 16,
                        "gen_total_equals_15_to_16": sum(gen) == 15 ** 16}
    ev["per_line_output_counts"] = {
        "s=1": 1, "s=2": sum([4, 1]), "s=3": sum([6, 4, 1]), "s=4": sum([4, 6, 4, 1])}

    # reproduce the 315-combination search exactly (same code structure/seeds) independently
    raw_w = {}
    for nam in ["A_0e090d0b", "B_d532b670", "e0_single_bit", "C1_mode0_preimage_e0",
                "C2_L1_mode1_line_preimage", "C3_Lambda_inv_e0"]:
        raw_w[nam] = list(bytes.fromhex(wres[nam]["x_hex"]))
    names2 = list(raw_w)
    rng = random.Random(3939)
    found = {}
    tested = 0
    for ia in range(len(names2)):
        for ib in range(ia + 1, len(names2)):
            xa, xb = raw_w[names2[ia]], raw_w[names2[ib]]
            pairs = [(1, 1), (1, 2), (2, 1), (1, 3), (3, 1), (1, 4), (4, 1), (1, 5), (5, 1)]
            pairs += [(rng.randrange(1, 256), rng.randrange(1, 256)) for _ in range(12)]
            for a, b in pairs:
                tested += 1
                x = [MUL[a][xa[i]] ^ MUL[b][xb[i]] for i in range(64)]
                if not any(x):
                    continue
                L = profile(x)["layers"]
                if L[0] + L[3] == 20:
                    found[tuple(L)] = found.get(tuple(L), 0) + 1
    ev["linear_combination_reproduction"] = {
        "pairs_tested": tested, "E20_profiles_found": {str(list(k)): v for k, v in found.items()},
        "JSON_list_len": len(d["linear_combination_search"]["optimal_E20_profiles_found"]),
        "JSON_pairs_tested": d["linear_combination_search"]["pairs_tested"]}
    ev["linear_combination_note"] = ("no E20 linear combination found at all in this replay; "
                                     "the report phrase 'all fall into the known four' is not what the JSON records")

    # reproduce the sampling (same seeds) with independent profiler
    def sample_support(supp, N, seed):
        rng = random.Random(seed)
        profs = {}
        outs = set()
        for _ in range(N):
            x = [0] * 64
            for i in supp:
                x[i] = rng.randrange(1, 256)
            p = profile(x)
            key = tuple(p["layers"])
            profs[key] = profs.get(key, 0) + 1
            outs.add(p["activity_patterns"][3])
        return {"support": supp, "N": N,
                "profile_distribution": {" ".join(map(str, k)): v for k, v in sorted(profs.items())},
                "distinct_output_supports": len(outs)}
    samp = {
        "support_0_1_2_3_mode2_line": sample_support([0, 1, 2, 3], 300, 101),
        "support_0_16_32_48_mode0_line": sample_support([0, 16, 32, 48], 300, 102),
        "support_0_only": sample_support([0], 300, 103),
        "support_0_1": sample_support([0, 1], 300, 104),
    }
    ev["sampling_reproduced"] = samp
    ev["sampling_matches_JSON"] = samp == d["difference_branch_set_sampling"]
    one = {}
    for v in range(1, 256):
        x = [0] * 64
        x[0] = v
        k = " ".join(map(str, profile(x)["layers"]))
        one[k] = one.get(k, 0) + 1
    posd = {}
    for p0 in range(64):
        x = [0] * 64
        x[p0] = 1
        k = " ".join(map(str, profile(x)["layers"]))
        posd[k] = posd.get(k, 0) + 1
    ev["single_byte_value_exhaustion_pos0"] = one
    ev["single_active_byte_all_positions_value1"] = posd
    ev["single_byte_exhaustion_matches_JSON"] = (
        one == d["single_byte_value_exhaustion_pos0"] and posd == d["single_active_byte_all_positions_value1"])

    # is exact reversal under Lambda^{-1} a general fact? (checks the explanatory sentence)
    rng = random.Random(20261226)
    total = 0
    rev_ok = 0
    examples = []
    for _ in range(200):
        x = [rng.randrange(256) for _ in range(64)]
        if not any(x):
            continue
        px = profile(x)["layers"]
        py = profile(lam_inv(x))["layers"]
        total += 1
        if py == px[::-1]:
            rev_ok += 1
        elif len(examples) < 5:
            examples.append({"x_profile": px, "inv_profile": py})
    ev["inverse_reversal_general_test"] = {"random_nonzero": total, "profile_reversed": rev_ok,
                                           "examples_not_reversed": examples}
    ev["B_equals_Lambda_inv_A"] = bytes(lam_inv(list(bytes.fromhex(wres["A_0e090d0b"]["x_hex"])))).hex() == wres["B_d532b670"]["x_hex"]
    ev["C2_equals_Lambda_inv_C1"] = bytes(lam_inv(list(bytes.fromhex(wres["C1_mode0_preimage_e0"]["x_hex"])))).hex() == wres["C2_L1_mode1_line_preimage"]["x_hex"]
    ev["C3_equals_Lambda_inv_e0"] = bytes(lam_inv(list(bytes.fromhex(wres["e0_single_bit"]["x_hex"])))).hex() == wres["C3_Lambda_inv_e0"]["x_hex"]

    # hash manifest verification
    import hashlib
    manifest = (TENSOR / "sha256sums.txt").read_text(encoding="utf-16").splitlines()
    hh = {}
    for line in manifest:
        if not line.strip():
            continue
        h, name = line.split()
        actual = hashlib.sha256((TENSOR / name).read_bytes()).hexdigest()
        hh[name] = {"manifest": h, "actual": actual, "match": h == actual}
    ev["sha256_manifest"] = hh

    out["checks"] = ev
    out["finished_utc"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    OUT.write_text(json.dumps(out, indent=2, default=str), encoding="utf-8")

    # concise summary
    print("mds", ev["mds"]["mds"], "vectors", ev["frozen_vectors"], "rank", ev["gf2_rank"], "nnz", ev["bit_matrix_nnz"])
    print("witness mismatches", ev["witness_field_mismatches"])
    print("endpoint weight checks all true",
          all(recomp[n]["b3_equals_lambda_output_byte_weight"] and
              recomp[n]["lambda_output_bit_weight_equals_layer3_bit_weight"] for n in recomp))
    for n in names:
        print(n, table[n]["b"], "total", table[n]["total"], "adj", table[n]["adjacent_sums"], "bit", table[n]["bit_layers"])
    print("endpoint20", endpoint_names)
    print("total25", ev["total25_witnesses"])
    print("per-layer", ev["per_layer_min_witnesses"])
    print("adjacent tight", ev["adjacent_tight_witnesses"])
    print("endpoint20 middle", ev["endpoint20_observed_middle_values"])
    print("clustering", ev["clustering"])
    print("linear combos", ev["linear_combination_reproduction"])
    print("sampling matches", ev["sampling_matches_JSON"], "single byte matches", ev["single_byte_exhaustion_matches_JSON"])
    print("inverse reversal general", ev["inverse_reversal_general_test"])
    print("B=invA", ev["B_equals_Lambda_inv_A"], "C2=invC1", ev["C2_equals_Lambda_inv_C1"], "C3=inv e0", ev["C3_equals_Lambda_inv_e0"])
    print("hash all match", all(v["match"] for v in hh.values()))
    print("hash file", hashlib.sha256(OUT.read_bytes()).hexdigest())


if __name__ == "__main__":
    main()
