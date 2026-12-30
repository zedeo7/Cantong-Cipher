#!/usr/bin/env python3
"""G3.13 T5: small-n Even-Mansour toy for key-support / related-key questions.

Stdlib only. All permutations and keys are synthetic small-domain objects.
Random public permutation P is independent of the key and of the ideal
permutation oracle used as the distinguishing baseline. No production or
fixed P_T claim is made.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import platform
import random
import statistics
from pathlib import Path
from typing import Any


SCHEMA = "cantong-x-g313-em-key-support-toy/1"
SEED = 0x31320261230
REPLICATES = {6: 40, 8: 24, 10: 10, 12: 4}
NS = (6, 8, 10, 12)
DELTA = 1
MODEL_NAMES = (
    "full_uniform",
    "left_half",
    "left_632",
    "left_sqrt",
    "product_half",
    "product_632",
    "pair_subset_half",
    "pair_subset_632",
    "random_function_image",
    "diagonal_single_key",
    "affine_single_key",
)


def m_size(n: int, kind: str) -> int:
    base = 1 << n
    if kind == "half":
        return base // 2
    if kind == "sqrt":
        return math.isqrt(base)
    return int(round(0.632 * base))


def describe_models(n: int, N: int) -> dict[str, str]:
    h, c = m_size(n, "half"), m_size(n, "632")
    return {
        "full_uniform": "a,b independent uniform in [N]; support=N^2 pairs (H512 ideal U_{2n} key-pair model)",
        "left_half": f"S_a random M-subset, M={h}; a uniform S_a, b independent uniform [N]",
        "left_632": f"S_a random M-subset, M={c}; a uniform S_a, b independent uniform [N]",
        "left_sqrt": f"S_a random M-subset, M=2^(n/2)={math.isqrt(N)} (G3.8-like sublinear left support); a uniform S_a, b independent uniform [N]",
        "product_half": f"one random S, M={h}; a,b independent uniform S; support=SxS",
        "product_632": f"one random S, M={c}; a,b independent uniform S; support=SxS",
        "pair_subset_half": f"S random M-subset of N^2 pairs, M={h}; (a,b) uniform S",
        "pair_subset_632": f"S random M-subset of N^2 pairs, M={c}; (a,b) uniform S",
        "random_function_image": f"F:[N]->[N]^2 random function; t uniform [N], key=F(t); ~0.632N distinct pairs (birthday image)",
        "diagonal_single_key": "a uniform [N], b=a; support N single-key pairs",
        "affine_single_key": "a uniform [N], b=a xor 1; support N correlated-key pairs",
    }


def make_model(kind: str, n: int, N: int, rng: random.Random) -> dict[str, Any]:
    S: list[int] = list(range(N))
    B: set[int] | None = None
    F: list[tuple[int, int]] | None = None
    pairs: list[tuple[int, int]] | None = None
    if kind.startswith("left_"):
        M = m_size(n, kind.split("_", 1)[1])
        S = sorted(rng.sample(range(N), M))
        a_list = S
    elif kind.startswith("product_"):
        M = m_size(n, kind.split("_", 1)[1])
        S = sorted(rng.sample(range(N), M))
        B = set(S)
        a_list = S
    elif kind.startswith("pair_subset_"):
        M = m_size(n, kind.split("_", 2)[2])
        picked: set[tuple[int, int]] = set()
        while len(picked) < M:
            picked.add((rng.randrange(N), rng.randrange(N)))
        pairs = sorted(picked)
        S = sorted({a for a, _ in pairs})
        a_list = [a for a, _ in pairs]
    elif kind == "random_function_image":
        F = [(rng.randrange(N), rng.randrange(N)) for _ in range(N)]
        pairs = sorted(set(F))
        S = sorted({a for a, _ in pairs})
        a_list = [a for a, _ in F]
    elif kind in ("diagonal_single_key", "affine_single_key"):
        pairs = [(a, a if kind == "diagonal_single_key" else a ^ DELTA) for a in range(N)]
        a_list = list(range(N))
    else:
        a_list = list(range(N))
    projection = len(S)
    support_pairs = N * N if kind == "full_uniform" else (len(S) * len(B) if B is not None else len(pairs or []))
    return {
        "kind": kind, "S": S, "Sset": set(S), "B": B, "pairs": pairs, "a_list": a_list,
        "domain_F": F,
        "projection": projection, "support_pairs": support_pairs,
    }


def q1_support_stats(model: dict[str, Any], P: list[int], N: int) -> tuple[float, int]:
    """Known-support one-query membership: real accepts always; ideal = |J|/N."""
    kind = model["kind"]
    if kind in ("full_uniform",) or kind.startswith("left_"):
        return 1.0, N
    S = model["S"]
    if kind.startswith("product_"):
        B = model["B"]
        J: set[int] = set()
        for a in S:
            pa = P[a]
            for b in B:
                J.add(pa ^ b)
        return len(J) / N, len(S)
    pairs = model["pairs"]
    assert pairs is not None
    if kind == "random_function_image":
        # The adversary conditions on the public distinct image, not preimage counts.
        pass
    J = {P[a] ^ b for a, b in pairs}
    return len(J) / N, len({a for a, _ in pairs})


def sample_true_keys(model: dict[str, Any], N: int, rng: random.Random, count: int) -> list[tuple[int, int]]:
    kind = model["kind"]
    S = model["S"]
    if kind == "full_uniform":
        return [(rng.randrange(N), rng.randrange(N)) for _ in range(count)]
    if kind.startswith("left_"):
        return [(S[rng.randrange(len(S))], rng.randrange(N)) for _ in range(count)]
    if kind.startswith("product_"):
        return [(S[rng.randrange(len(S))], S[rng.randrange(len(S))]) for _ in range(count)]
    if kind == "random_function_image":
        # Keep the uniform input t, hence preimage multiplicity, in the real-key distribution.
        # Reconstruct F only for sampling below through the stored helper model.
        F = model["domain_F"]
        return [F[rng.randrange(N)] for _ in range(count)]
    pairs = model["pairs"]
    assert pairs is not None
    return [pairs[rng.randrange(len(pairs))] for _ in range(count)]


def candidates_q1(model: dict[str, Any], P: list[int], N: int, y0: int) -> int:
    kind = model["kind"]
    if kind == "full_uniform":
        return N
    if kind.startswith("left_"):
        return len(model["S"])
    if kind.startswith("product_"):
        B, S = model["B"], model["S"]
        return sum(1 for a in S if (y0 ^ P[a]) in B)
    pairs = model["pairs"]
    assert pairs is not None
    return sum(1 for a, b in pairs if (P[a] ^ b) == y0)


def candidates_q2(model: dict[str, Any], P: list[int], N: int, y0: int, y1: int) -> int:
    kind = model["kind"]
    if kind == "full_uniform":
        return sum(1 for a in range(N) if (P[a ^ DELTA] ^ (y0 ^ P[a])) == y1)
    if kind.startswith("left_"):
        return sum(1 for a in model["S"] if (P[a ^ DELTA] ^ (y0 ^ P[a])) == y1)
    if kind.startswith("product_"):
        B, S = model["B"], model["S"]
        c = 0
        for a in S:
            b = y0 ^ P[a]
            if b in B and (P[a ^ DELTA] ^ b) == y1:
                c += 1
        return c
    pairs = model["pairs"]
    assert pairs is not None
    return sum(1 for a, b in pairs if (P[a] ^ b) == y0 and (P[a ^ DELTA] ^ b) == y1)


def mean_std(xs: list[float]) -> dict[str, Any]:
    return {"mean": statistics.mean(xs), "std": statistics.pstdev(xs), "min": min(xs), "max": max(xs), "n": len(xs)}


def run() -> dict[str, Any]:
    output: dict[str, Any] = {
        "schema": SCHEMA,
        "python": platform.python_version(),
        "seed": SEED,
        "scope": "Synthetic small-n random-P toy only; G4 remains OPEN; not a proof about H512, HMAC, or fixed P_T.",
        "definitions": {
            "E": "E_{a,b}(x)=P(x xor a) xor b; P is a uniform random public permutation on n-bit strings",
            "q1_support": "Known key-support K. Query y=E(0). Accept iff y in {P(a) xor b : (a,b) in K}. Real true key guarantees accept=1; ideal E=random permutation independent of P accepts w.p. |J|/N.",
            "q2_derivative": "G3.8 Proposition 1: query D=E(0) xor E(delta); accept iff D in {P(a) xor P(a xor delta): a in left projection S_a}. Real=1; ideal independent permutation D uniform nonzero, accept=|I|/(N-1).",
            "q2_derivative_T": "Only t=floor(T/2) random left keys A subset S_a are evaluated in P (at z,z xor delta); cost at most T forward P lookups. Real accept probability is exact over the stated true-key distribution and random P; ideal=|I_A|/(N-1).",
            "key_recovery": "Full public P table, q=1 or 2 queries at 0 and delta=1. Count all model-supported keys consistent with transcript; if true key is among c candidates, success=1/c (worst-case random tie-break), unique=(c==1).",
            "ideal_baseline": "E=uniform random permutation independent of P and keys; accept probabilities are analytical conditional on fixed P/support.",
        },
        "config": {"N_by_n": {str(n): 1 << n for n in NS}, "P_replicates": {str(n): REPLICATES[n] for n in NS}, "delta": DELTA},
        "results": {},
    }
    for n in NS:
        N = 1 << n
        rng = random.Random(SEED ^ (n * 0x9E3779B97F4A7C15))
        reps = REPLICATES[n]
        per_model: dict[str, dict[str, list[float]]] = {
            m: {
                "q1_adv": [], "q1_ideal": [], "q1_p_evals": [],
                "q2_adv": [], "q2_ideal": [], "q2_p_evals": [],
                "kr_q1_success": [], "kr_q1_unique": [], "kr_q2_success": [], "kr_q2_unique": [],
                **{f"dT_{lab}_adv": [] for lab in ("N/4", "N/2", "N", "2N")},
                **{f"dT_{lab}_real": [] for lab in ("N/4", "N/2", "N", "2N")},
                **{f"dT_{lab}_ideal": [] for lab in ("N/4", "N/2", "N", "2N")},
            }
            for m in MODEL_NAMES
        }
        q1_queries = {m: [] for m in MODEL_NAMES}
        dT_queries = {m: {lab: [] for lab in ("N/4", "N/2", "N", "2N")} for m in MODEL_NAMES}
        budgets = (
            ("N/4", max(2, N // 4)),
            ("N/2", max(2, N // 2)),
            ("N", N),
            ("2N", 2 * N),
        )
        for _rep in range(reps):
            P = list(range(N))
            rng.shuffle(P)
            deriv = [P[z] ^ P[z ^ DELTA] for z in range(N)]
            for name in MODEL_NAMES:
                model = make_model(name, n, N, rng)
                S = model["S"]
                # q1
                ideal1, np1 = q1_support_stats(model, P, N)
                per_model[name]["q1_adv"].append(1.0 - ideal1)
                per_model[name]["q1_ideal"].append(ideal1)
                per_model[name]["q1_p_evals"].append(np1)
                # q2 full support
                I = {deriv[a] for a in S}
                ideal2 = len(I) / (N - 1)
                per_model[name]["q2_adv"].append(1.0 - ideal2)
                per_model[name]["q2_ideal"].append(ideal2)
                per_model[name]["q2_p_evals"].append(len(set(S) | {a ^ DELTA for a in S}))
                # q2 with T-limited P table, real accept exact under model's a distribution
                alist = model["a_list"]
                for lab, budget in budgets:
                    t = min(len(S), budget // 2)
                    A = rng.sample(S, t) if t else []
                    Aset = set(A)
                    I_A = {deriv[a] for a in Aset}
                    real = sum(1 for a in alist if deriv[a] in I_A) / len(alist)
                    ideal = len(I_A) / (N - 1)
                    per_model[name][f"dT_{lab}_adv"].append(real - ideal)
                    per_model[name][f"dT_{lab}_real"].append(real)
                    per_model[name][f"dT_{lab}_ideal"].append(ideal)
                    dT_queries[name][lab].append(len(Aset | {a ^ DELTA for a in Aset}))
                # key recovery with full P table (sampled true keys; all candidate keys enumerated)
                R = 96 if n == 12 else 128
                true_keys = sample_true_keys(model, N, rng, R)
                kr1 = [candidates_q1(model, P, N, P[a] ^ b) for a, b in true_keys]
                kr2 = [candidates_q2(model, P, N, P[a] ^ b, P[a ^ DELTA] ^ b) for a, b in true_keys]
                per_model[name]["kr_q1_success"].append(statistics.mean(1.0 / c for c in kr1))
                per_model[name]["kr_q1_unique"].append(sum(c == 1 for c in kr1) / R)
                per_model[name]["kr_q2_success"].append(statistics.mean(1.0 / c for c in kr2))
                per_model[name]["kr_q2_unique"].append(sum(c == 1 for c in kr2) / R)
        models_out: dict[str, Any] = {}
        descriptions = describe_models(n, N)
        for name in MODEL_NAMES:
            metric = per_model[name]
            out = {
                "description": descriptions[name],
                "left_projection_size_mean": None,
                "support_pairs_expected": None,
                "q1_support_full": {
                    "real_accept": 1.0,
                    "ideal_accept": mean_std(metric["q1_ideal"]),
                    "advantage": mean_std(metric["q1_adv"]),
                    "p_evaluations_mean": statistics.mean(metric["q1_p_evals"]),
                },
                "q2_derivative_full": {
                    "real_accept": 1.0,
                    "ideal_accept": mean_std(metric["q2_ideal"]),
                    "advantage": mean_std(metric["q2_adv"]),
                    "distinct_p_inputs_mean": statistics.mean(metric["q2_p_evals"]),
                },
                "q2_derivative_limited": {
                    lab: {
                        "budget_T": budgets[i][1],
                        "real_accept": mean_std(metric[f"dT_{lab}_real"]),
                        "ideal_accept": mean_std(metric[f"dT_{lab}_ideal"]),
                        "advantage": mean_std(metric[f"dT_{lab}_adv"]),
                        "actual_p_inputs_mean": statistics.mean(dT_queries[name][lab]),
                    }
                    for i, (lab, _b) in enumerate(budgets)
                },
                "key_recovery_fullP_q1": {"success_random_tiebreak": mean_std(metric["kr_q1_success"]),
                                           "unique_rate": mean_std(metric["kr_q1_unique"])},
                "key_recovery_fullP_q2": {"success_random_tiebreak": mean_std(metric["kr_q2_success"]),
                                           "unique_rate": mean_std(metric["kr_q2_unique"])},
            }
            models_out[name] = out
        output["results"][str(n)] = {"N": N, "P_replicates": reps, "models": models_out}
        print("completed n=", n, flush=True)
    return output


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("-o", "--output", default=str(Path(__file__).resolve().parent / "g313_toy_results.json"))
    ns = ap.parse_args()
    result = run()
    raw = (json.dumps(result, ensure_ascii=True, indent=2) + "\n").encode("utf-8")
    Path(ns.output).write_bytes(raw)
    print("results_sha256=" + hashlib.sha256(raw).hexdigest())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
