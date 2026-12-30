import itertools
import json
import math
import random


def perms(n):
    return list(itertools.permutations(range(n)))


def compose_e(P, a, b):
    # E(x) = P(x xor a) xor b
    return tuple(P[x ^ a] ^ b for x in range(len(P)))


def is_perm(f):
    return len(set(f)) == len(f)


def main():
    out = {}

    # ---- P=id counterexample (formula, no simulation needed) ----
    n = 512
    N = 1 << n
    out["P_id_advantage_n512_float"] = 1.0 - 1.0 / (N - 1)
    out["ideal_accept_prob_1_over_N_minus_1"] = f"1/(2^512-1)"

    # ---- full-codebook TV lower bound at n=512 ----
    out["full_codebook_TV_lower_bound_n512_float"] = (N - 2) / (2 * (N - 1))
    out["full_codebook_TV_lower_bound_formula"] = "(N-2)/(2(N-1))"

    # ---- exact C2 coverage check for even M ----
    cov = {}
    for M in (2, 4, 8, 16, 64):
        A = set(range(M))
        covered = set()
        for z in range(0, M - 2 + 1, 2):
            covered.add(z)
            covered.add(z ^ 1)
        cov[M] = covered == A
    out["C2_A_size_M_covered_by_even_z_pairs"] = cov

    # ---- exact C1 for n=6, M=4: theoretical acceptance rates ----
    nn = 6
    Nn = 1 << nn
    M = 4
    B = set(range(M))
    out["C1_n6_M4"] = {
        "true_accept": 1.0,
        "ideal_accept_exact_M_over_N": M / Nn,
        "advantage_exact": 1 - M / Nn,
        "proposed_bound_q2_over_N_plus_qT_over_N_plus_T_over_M": 1 / Nn + 1 / Nn + 1 / M,
        "uniform_baseline_2qT_over_N": 2 / Nn,
        "bound_fails": (1 - M / Nn) > (1 / Nn + 1 / Nn + 1 / M),
    }

    # ---- exact C2 for n=6, M=8: theoretical lower bound & bound ----
    M2 = 8
    T = M2 // 2
    q = 2
    out["C2_n6_M8"] = {
        "true_accept": 1.0,
        "ideal_accept_upper_bound_M_over_N": M2 / Nn,
        "advantage_lower_bound": 1 - M2 / Nn,
        "proposed_bound": q * q / Nn + q * T / Nn + T / M2,
        "bound_fails": (1 - M2 / Nn) > (q * q / Nn + q * T / Nn + T / M2),
    }

    # ---- exact brute force C2 at n=2, M=2, over all (Pi, P) pairs ----
    n3, M3 = 2, 2
    N3 = 1 << n3
    ps = perms(N3)
    accept = 0
    total = 0
    for Pi in ps:
        E0, E1 = Pi[0], Pi[1]
        for P in ps:
            total += 1
            if P[0] == E0 or P[1] == E1:  # z=0 only: check P(0)=E(0) or P(0)=E(1) xor 1
                pass
            # correct check for z=0: P(0)=E(0) or P(0)=E(1) xor (0 xor 1)
            if P[0] == E0 or P[0] == (E1 ^ 1):
                accept += 1
    out["C2_exact_n2_M2_ideal_accept"] = accept / total
    out["C2_exact_n2_M2_true_accept"] = 1.0
    out["C2_exact_n2_M2_M_over_N"] = M3 / N3

    # ---- T=0 lemma check: for a few D, E is uniform permutation ----
    # enumerate all P for n=3; verify each E is a permutation, and for each fixed (a,b)
    # E ranges uniformly over all permutations (each once as P ranges over permutations).
    n3 = 3
    N3 = 1 << n3
    ps = perms(N3)
    ok = True
    uniform = {}
    for (a, b) in [(0, 0), (1, 1), (2, 5), (7 % N3, 3)]:
        seen = {}
        for P in ps:
            E = compose_e(P, a, b)
            if not is_perm(E):
                ok = False
            seen[E] = seen.get(E, 0) + 1
        uniform[f"a{a}_b{b}"] = (len(seen), min(seen.values()), max(seen.values()))
    out["T0_lemma_all_E_are_perms"] = ok
    out["T0_lemma_each_E_uniform_support_min_max"] = uniform

    # ---- random permutation DDT TV vs uniform nonzero, n=6 and n=8 ----
    rng = random.Random(0x313)
    tv = {}
    for nn2, reps in ((6, 50), (8, 20)):
        N2 = 1 << nn2
        vals = []
        supp_sizes = []
        for _ in range(reps):
            P = list(range(N2))
            rng.shuffle(P)
            delta = 1
            counts = {}
            for x in range(N2):
                d = P[x] ^ P[x ^ delta]
                counts[d] = counts.get(d, 0) + 1
            supp = len(counts)
            supp_sizes.append(supp)
            # TV against uniform over N-1 nonzero values
            tv_val = 0.5 * sum(abs(c / N2 - 1 / (N2 - 1)) for c in counts.values())
            tv_val += 0.5 * (N2 - 1 - supp) * (1 / (N2 - 1))
            vals.append(tv_val)
        lead = 1 - (N2 // 2) / (N2 - 1)
        tv[f"n{nn2}"] = {
            "mean_TV": sum(vals) / len(vals),
            "min_TV": min(vals),
            "max_TV": max(vals),
            "min_support": min(supp_sizes),
            "max_support": max(supp_sizes),
            "support_upper_bound_N_over_2": N2 // 2,
            "universal_lower_bound": lead,
            "all_TV_at_or_above_lower_bound": all(v >= lead - 1e-12 for v in vals),
        }
    out["random_P_DDT_TV"] = tv

    print(json.dumps(out, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
