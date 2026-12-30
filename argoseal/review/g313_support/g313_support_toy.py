#!/usr/bin/env python3
"""G3.13 T3 toy: EM support-only obstructions and H512 candidate images.

This is a finite toy only.  It checks:
  1. For a random P and no P oracle, E_{a,b} is uniform over permutations for
     arbitrary D (exact enumeration, n=3).
  2. Two correlated/support-limited D counterexamples to proposed
     q^2/N + qT/N + T/M bounds (n=6).
  3. Codex's random-function-image vs random-M-subset equivalence: marginal
     uniform on the image if only the image is revealed, but preimage-weighted
     if the full function is known (exact enumeration, K=4, U=8).
  4. H512-like candidate-image counts from K_raw -> K_pad -> Pad: K_pad image
     ~= 0.632N, X image ~= 0.632N, K_in/K_out projections ~= 0.468N.  These
     are candidate-set sizes, not the sampling law of the true X.

Run from argoseal/: python review/g313_support/g313_support_toy.py
"""

from __future__ import annotations

import itertools
import json
import math
import random
import statistics
from collections import Counter, defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
OUT = HERE / "g313_support_toy_results.json"


def rand_perm(n: int, rng: random.Random) -> list[int]:
    p = list(range(n))
    rng.shuffle(p)
    return p


def no_p_oracle_exact(n: int, keys) -> dict:
    """Exact enumeration over all P for q=2 inputs 0,1 and T=0."""
    N = 1 << n
    counts: Counter = Counter()
    total = 0
    for P in itertools.permutations(range(N)):
        for a, b in keys:
            e0 = P[a] ^ b          # E(0) = P(a) xor b
            e1 = P[1 ^ a] ^ b      # E(1) = P(1 xor a) xor b
            counts[(e0, e1)] += 1
            total += 1
    denom = N * (N - 1)
    expected = total // denom if total % denom == 0 else None
    all_pairs = [(y0, y1) for y0 in range(N) for y1 in range(N) if y0 != y1]
    uniform = expected is not None and all(counts[(y0, y1)] == expected for y0, y1 in all_pairs)
    return {
        "n": n, "N": N, "q_E": 2, "q_P": 0, "keys": [list(k) for k in keys],
        "num_permutations": math.factorial(N),
        "num_keys": len(keys),
        "total_ordered_output_pairs": total,
        "possible_ordered_distinct_output_pairs": denom,
        "expected_count_each": expected,
        "observed_min_count": min(counts.values()) if counts else 0,
        "observed_max_count": max(counts.values()) if counts else 0,
        "exact_uniform_on_ordered_distinct_pairs": bool(uniform),
        "note": "For every fixed (a,b), P -> P(. xor a) xor b is a bijection on Perm; a mixture over D is therefore uniform.",
    }


def counterexample_a0(n: int, m_b: int, trials: int, seed: int = 13001) -> dict:
    """D uniform on {(0,b): b in B}, |B|=M.  q=1 E query, T=1 P query.

    Attack: y=E(0), z=P(0); accept iff y xor z in B.
    Real: y=P(0) xor b, so accept=1.  Ideal: y and z independent uniform,
    so y xor z is uniform and acceptance=M/N.
    """
    rng = random.Random(seed)
    N = 1 << n
    B = set(range(m_b))
    ideal_accepts = 0
    for _ in range(trials):
        P = rand_perm(N, rng)
        Pi = rand_perm(N, rng)
        y = Pi[0]                 # ideal E(0)
        z = P[0]                  # public P(0)
        if (y ^ z) in B:
            ideal_accepts += 1
    ideal_acc = ideal_accepts / trials
    real_acc = 1.0
    adv = real_acc - ideal_acc
    q, T = 1, 1
    proposed_rhs = q * q / N + q * T / N + T / m_b
    independent_baseline = min(1.0, 2 * q * T / N)
    return {
        "n": n, "N": N, "M": m_b, "D": "uniform on {(0,b): b=0..M-1}",
        "q_E": q, "q_P": T, "trials": trials,
        "real_accept": real_acc,
        "ideal_accept_empirical": ideal_acc,
        "ideal_accept_exact": m_b / N,
        "advantage_empirical": adv,
        "advantage_exact": 1.0 - m_b / N,
        "proposed_q2_over_N_plus_qT_over_N_plus_T_over_M": proposed_rhs,
        "independent_uniform_baseline_2qT_over_N": independent_baseline,
        "bound_fails": adv > proposed_rhs,
        "note": "All M candidates share a=0; one P query at 0 plus E(0) gives b directly and tests membership in B.",
    }


def counterexample_related_a_equals_b(n: int, m_a: int, trials: int, seed: int = 13002) -> dict:
    """D uniform on {(a,a): a in A}, |A|=M even; q=2, T=M/2.

    A={0,...,M-1}, Delta=1, z=0,2,...,M-2.  Query E(0),E(1),P(z_j).
    For a=z_j: E(0)=P(z_j) xor z_j.
    For a=z_j xor 1: E(1)=P(z_j) xor (z_j xor 1).
    Hence real accept=1.  In the ideal world each P(z_j) has at most two
    forbidden/target values from Pi(0),Pi(1), so union bound <=2T/N.
    """
    rng = random.Random(seed)
    N = 1 << n
    if m_a % 2:
        raise ValueError("m_a must be even")
    Z = list(range(0, m_a, 2))
    T = len(Z)
    ideal_accepts = 0
    real_accepts = 0
    for _ in range(trials):
        P = rand_perm(N, rng)
        Pi = rand_perm(N, rng)
        a = rng.randrange(m_a)   # uniform key from A, E oracle real
        e0r = P[a] ^ a
        e1r = P[a ^ 1] ^ a
        if any(P[z] == (e0r ^ z) or P[z] == (e1r ^ (z ^ 1)) for z in Z):
            real_accepts += 1
        y0, y1 = Pi[0], Pi[1]    # ideal E(0),E(1)
        if any(P[z] == (y0 ^ z) or P[z] == (y1 ^ (z ^ 1)) for z in Z):
            ideal_accepts += 1
    real_acc = real_accepts / trials
    ideal_acc = ideal_accepts / trials
    adv = real_acc - ideal_acc
    proposed_rhs = 4 / N + 2 * T / N + T / m_a
    independent_baseline = min(1.0, 2 * 2 * T / N)
    return {
        "n": n, "N": N, "M": m_a, "A": "0..M-1", "D": "uniform on {(a,a): a in A}",
        "q_E": 2, "q_P": T, "Delta": 1, "P_query_inputs": Z, "trials": trials,
        "real_accept_empirical": real_acc,
        "real_accept_exact": 1.0,
        "ideal_accept_empirical": ideal_acc,
        "ideal_accept_union_bound_2T_over_N": 2 * T / N,
        "advantage_empirical": adv,
        "advantage_lower_bound": 1.0 - 2 * T / N,
        "proposed_q2_over_N_plus_qT_over_N_plus_T_over_M": proposed_rhs,
        "independent_uniform_baseline_2qT_over_N": independent_baseline,
        "bound_fails": adv > proposed_rhs,
        "note": "Both marginals are uniform on A, but a,b are perfectly correlated; q=2 lets one P query test both a=z and a=z xor 1.",
    }


def codex_image_equivalence_toy(K: int = 4, U: int = 8, target_M: int = 2) -> dict:
    """Enumerate all functions [K]->[U]; compare output law given image S.

    Revealing only S (not F) and sampling the function uniformly among those
    with image S yields a uniform output on S by symmetry.  Revealing F makes
    the output preimage-weighted.
    """
    agg = defaultdict(Counter)
    funcs_by_S = Counter()
    for f in itertools.product(range(U), repeat=K):
        S = frozenset(f)
        if len(S) != target_M:
            continue
        funcs_by_S[S] += 1
        for y in f:
            agg[S][y] += 1
    uniform_by_S = True
    counts_by_S = {}
    for S, c in agg.items():
        vals = list(c.values())
        counts_by_S[str(sorted(S))] = vals
        if len(c) != target_M or len(set(vals)) != 1:
            uniform_by_S = False
    equal_funcs_per_S = len(set(funcs_by_S.values())) == 1
    example = (0, 0, 0, 1)  # K=4, U>=2, image {0,1}, weights 3:1
    example_hist = Counter(example)
    example_image = sorted(example_hist)
    example_tv = 0.5 * sum(abs(example_hist[y] / K - 1 / target_M) for y in example_image)
    return {
        "domain_size_K": K, "codomain_size_U": U, "fixed_image_size_M": target_M,
        "functions_enumerated_total": U ** K,
        "functions_with_image_size_M": sum(funcs_by_S.values()),
        "num_images_S": len(funcs_by_S),
        "functions_per_image_set_all_equal": bool(equal_funcs_per_S),
        "functions_per_image_set": sorted(set(funcs_by_S.values())),
        "conditional_output_uniform_on_S_after_summing_over_all_F": bool(uniform_by_S),
        "fixed_F_example": list(example),
        "fixed_F_output_histogram": [example_hist.get(y, 0) for y in range(U)],
        "fixed_F_total_variation_from_uniform_on_image": example_tv,
        "note": "Equivalence holds if only the image S (not the full function table/preimages) is exposed; it is not a support-only EM theorem.",
    }


def h512_candidate_image_toy(n: int = 6, trials: int = 500, seed: int = 13003) -> dict:
    """Toy H512 candidate support from K_raw -> K_pad -> Pad (full X).

    N=2^n. K_raw domain N; K_pad=F0(K_raw) has N possible 512->512 outputs
    (image ~0.632N); Pad=G(K_pad) has output N^2 (1024 bits), so among the
    ~0.632N distinct K_pad values collisions in G are negligible.  Thus the
    candidate X image is ~0.632N, while each 512-bit projection is ~0.468N.
    """
    rng = random.Random(seed)
    N = 1 << n
    rngN = N * N
    rows = []
    for _ in range(trials):
        F0 = [rng.randrange(N) for _ in range(N)]
        G = [rng.randrange(rngN) for _ in range(N)]
        xs = [G[F0[k]] for k in range(N)]
        S0 = set(F0)
        SX = set(xs)
        Kin = {x & (N - 1) for x in SX}
        Kout = {x >> n for x in SX}
        hist = Counter(xs)
        M = len(SX)
        tv = 0.5 * sum(abs(c / N - 1.0 / M) for c in hist.values())
        direct = {rng.randrange(rngN) for _ in range(N)}
        rows.append({
            "Kpad_image": len(S0), "X_image": M,
            "Kin_projection": len(Kin), "Kout_projection": len(Kout),
            "product_of_projection_sizes": len(Kin) * len(Kout),
            "preimage_weighted_vs_uniform_TV": tv,
            "max_preimage": max(hist.values()),
            "direct_random_function_X_image": len(direct),
        })
    mean = {k: statistics.mean(r[k] for r in rows) for k in rows[0]}
    return {
        "n": n, "N": N, "trials": trials, "mean": mean,
        "fractions_over_N": {k: v / N for k, v in mean.items() if k not in (
            "preimage_weighted_vs_uniform_TV", "max_preimage", "product_of_projection_sizes")},
        "note": "Candidate images, not the sampling law of X. True X is uniform on N^2. If the full public function F0/G is known, weights are preimage counts; only if just the image is exposed is the output uniform on the image.",
    }


def main() -> None:
    result = {
        "purpose": "G3.13 T3 finite toy: EM support-only counterexamples and H512 candidate-image structure. Not a proof about real H512/HMAC.",
        "no_P_oracle_arbitrary_D_exact": {
            "D_two_related_keys": no_p_oracle_exact(3, [(0, 0), (1, 1)]),
            "D_three_keys": no_p_oracle_exact(3, [(0, 0), (2, 5), (7, 3)]),
        },
        "counterexample_shared_a": counterexample_a0(6, 4, 30000),
        "counterexample_related_a_equals_b": counterexample_related_a_equals_b(6, 8, 30000),
        "codex_image_vs_subset": codex_image_equivalence_toy(4, 8, 2),
        "h512_candidate_image": h512_candidate_image_toy(6, 500),
        "notes": [
            "Support-only means D is known and |supp(D)|<=M; weights/geometry may matter.",
            "The proposed bound q^2/N+qT/N+T/M is false already for q=1,T=1.",
            "Independent-uniform baseline (Codex follow-up, external input): Adv<=min{1,2qT/N} for random P with both keys uniform on all N values. It needs both keys uniform over the full space, not just support-limited.",
            "H512 uses independent uniform 1024-bit X (so K_in,K_out independent uniform) and, after the jPRF hybrid, C/T independent of X. Support image counts do not replace that condition.",
        ],
    }
    OUT.write_text(json.dumps(result, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(json.dumps(result, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
