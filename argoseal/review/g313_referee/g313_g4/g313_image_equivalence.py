#!/usr/bin/env python3
"""G3.13 finite check: random-function image vs random-subset pair law.

Small exact enumeration only.  It illustrates the conditional-on-image
equivalence discussed in CANTONG-X-G3.13-CODEX-NOTES.md: for a random function
F:K->U and uniform key K, the pair F(K) is uniform on U; conditioned only on
the image set S (not the full table/preimage multiplicities), it is uniform on
S by symmetry.  A uniform M-subset S and a uniform pair in S has the same
conditional law.  Conditioned on the full function table, the law is weighted
by preimage counts, so the equivalence must not be overextended.
"""

import json
import platform
from collections import Counter, defaultdict
from itertools import combinations, product
from pathlib import Path


HERE = Path(__file__).resolve().parent
KDOM = 3
UCODOM = 4


def main():
    functions = list(product(range(UCODOM), repeat=KDOM))  # F(k) tuple
    # 1) Unconditional F(K) for random function + uniform K is uniform on U.
    uncond = Counter()
    total_pairs = 0
    for f in functions:
        for k in range(KDOM):
            uncond[f[k]] += 1
            total_pairs += 1
    uncond_uniform = all(uncond[u] == total_pairs // UCODOM for u in range(UCODOM))

    # 2) Group random functions by image set; average over functions with that
    # image.  Conditioning only on S gives uniform F(K) over S by symmetry.
    by_image = defaultdict(list)
    for f in functions:
        by_image[frozenset(f)].append(f)
    conditional_uniform_on_image = True
    image_rows = []
    for image, fs in sorted(by_image.items(), key=lambda kv: (len(kv[0]), sorted(kv[0]))):
        counts = Counter()
        for f in fs:
            for k in range(KDOM):
                counts[f[k]] += 1
        total = len(fs) * KDOM
        m = len(image)
        if any(counts[y] * m != total for y in image):
            conditional_uniform_on_image = False
        image_rows.append(
            {
                "image": sorted(image),
                "image_size": m,
                "number_of_functions": len(fs),
                "empirical_FK_distribution": {str(y): counts[y] / total for y in sorted(image)},
            }
        )

    # 3) A full-table example where F(K) is NOT uniform over the image.
    # F=(0,0,1), domain uniform: P(F(K)=0)=2/3, P(F(K)=1)=1/3, image={0,1}.
    example_f = (0, 0, 1)
    example_full_table = Counter(example_f[k] for k in range(KDOM))
    full_table_weighted = example_full_table[0] != example_full_table[1]

    # 4) Uniform M-subset model with K uniform gives pair uniform on S.
    # This is exact for every fixed S of any size by definition.
    uniform_subset_pair_uniform = True
    for m in range(1, UCODOM + 1):
        for S in combinations(range(UCODOM), m):
            Sset = set(S)
            counts = Counter({y: 0 for y in Sset})
            for Sstart in [tuple(sorted(S))]:
                # pair chosen uniformly from the fixed set S (not from a drawn
                # S), so each included value has probability 1/m.
                for y in Sstart:
                    counts[y] += 1
                if any(counts[y] * m != m for y in Sset):
                    uniform_subset_pair_uniform = False

    summary = {
        "domain_size_K": KDOM,
        "codomain_size_U": UCODOM,
        "number_of_random_functions": len(functions),
        "unconditional_F_of_uniform_K_uniform_on_U": uncond_uniform,
        "unconditional_distribution": {str(u): uncond[u] / total_pairs for u in range(UCODOM)},
        "conditional_only_on_image_FK_uniform_on_image": conditional_uniform_on_image,
        "image_rows": image_rows,
        "full_table_example": {
            "F_table": list(example_f),
            "image": [0, 1],
            "P_FK_discrete": {str(k): v / KDOM for k, v in example_full_table.items()},
            "not_uniform_on_image_conditioned_on_full_table": full_table_weighted,
        },
        "uniform_M_subset_pair_uniform_on_fixed_S": uniform_subset_pair_uniform,
        "scope": "finite ideal random-function/image lemma only; no H512/HMAC/EM support-bound or qE=2 proof",
    }
    payload = {
        "schema": "g313-image-equivalence-v1",
        "python": platform.python_version(),
        "summary": summary,
    }
    out = HERE / "g313_image_equivalence_results.json"
    with out.open("w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2, sort_keys=True)
        f.write("\n")
    print(json.dumps(summary, indent=2, sort_keys=True))
    print("results written to", out)


if __name__ == "__main__":
    main()
