# Referee probe: compare the q=-1 affine-reverser predicate coded in
# g38_affine/affine_search.py with the necessary condition implied by the
# claimed relation A P_T A^{-1} = P_T^{-1}.
#
# Run from the workspace root with the dsh Python 3.12.
import json
import random
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
AFF = HERE / "argoseal" / "review" / "g38_affine"
sys.path.insert(0, str(AFF))
import affine_search as asr
import t64_affine_ref as ref


def describe(rel):
    return {"indices_count": rel.bit_count(), "max_index": rel.bit_length(),
            "index_list_tail": [i + 1 for i in range(rel.bit_length()) if (rel >> i) & 1][-8:]}


def lhs_iterate(a, g, rel):
    """XOR over i in R of (g^i(a) xor a), where bit i-1 of rel marks x_i."""
    y = ref.from_int(a)
    acc = 0
    for i in range(1, rel.bit_length() + 1):
        y = g(y)
        if (rel >> (i - 1)) & 1:
            acc ^= ref.to_int(y)
    if rel.bit_count() & 1:
        acc ^= a
    return acc


def main():
    Rfw = asr.relation_for(ref.pt, 3)
    Riv = asr.relation_for(ref.ptinv, 3)
    out = {"relation_forward_P_T": [describe(r) for r in Rfw],
           "relation_inverse_P_T": [describe(r) for r in Riv],
           "relations_equal": Rfw == Riv}
    print(json.dumps(out, indent=1))

    # The code's q=-1 branch (init_worker(-1)) computes
    #   XOR_{i in R_inv} (P_T^{-i}(a) xor a).
    # For an affine reverser A (A(0)=a) the relation among P_T^{-i}(0) gives
    #   XOR_{i in R_inv} (P_T^{+i}(a) xor a), because A P_T^{-i}(0)=P_T^{i}(a).
    rng = random.Random(987654321)
    sample = [0] + [rng.getrandbits(512) for _ in range(24)]
    rows = []
    for a in sample:
        code_qm1_values = [lhs_iterate(a, ref.ptinv, r) for r in Riv]
        correct_values = [lhs_iterate(a, ref.pt, r) for r in Riv]
        rows.append({"a_hex": hex(a), "code_qm1_residuals_zero": [v == 0 for v in code_qm1_values],
                     "correct_reverser_residuals_zero": [v == 0 for v in correct_values]})
    out["sample_rows"] = rows
    print("sample: a=0 code/correct all zero:",
          rows[0]["code_qm1_residuals_zero"], rows[0]["correct_reverser_residuals_zero"])
    print("sample: random a, number where any of 3 code residuals zero:",
          sum(any(r["code_qm1_residuals_zero"]) for r in rows[1:]))
    print("sample: random a, number where any of 3 correct residuals zero:",
          sum(any(r["correct_reverser_residuals_zero"]) for r in rows[1:]))
    # Verify the code's predicate is the centralizer predicate for P_T^{-1}
    # (q=1 on k=P_T^{-1}), not a reverser predicate:
    same_as_centralizer_of_inverse = True
    for a in sample:
        asr.init_worker(-1)
        code_pass = asr.pass_candidate(a)
        direct = all(v == 0 for v in (lhs_iterate(a, ref.ptinv, r) for r in Riv))
        same_as_centralizer_of_inverse = same_as_centralizer_of_inverse and (code_pass == direct)
    out["code_qm1_branch_equals_q1_centralizer_test_on_P_T_inverse"] = same_as_centralizer_of_inverse
    print("code q=-1 branch == centralizer condition on P_T^{-1}:", same_as_centralizer_of_inverse)

    # Plain independent GF(2) rank of saved h^2-orbit points and U basis.
    cert = json.loads((AFF / "orbit_hyperplane_results.json").read_text(encoding="utf-8"))
    ranks = {}
    for name in ("C20c", "P_T"):
        pts = [int.from_bytes(bytes.fromhex(s), "little") for s in cert["certificates"][name]["orbit_hex"]]
        piv = {}
        for v in pts:
            while v:
                b = v.bit_length() - 1
                if b in piv:
                    v ^= piv[b]
                else:
                    piv[b] = v
                    break
        ranks[name] = {"points": len(pts), "rank": len(piv), "first_is_zero": pts[0] == 0}
    out["independent_saved_orbit_rank"] = ranks
    sr = json.loads((AFF / "affine_search_results.json").read_text(encoding="utf-8"))
    piv = {}
    vecs = [int.from_bytes(bytes.fromhex(h), "little") for h in sr["meta"]["U_basis_hex"]]
    for v in vecs:
        while v:
            b = v.bit_length() - 1
            if b in piv:
                v ^= piv[b]
            else:
                piv[b] = v
                break
    out["independent_saved_U_basis"] = {"vectors": len(vecs), "rank": len(piv)}
    print(json.dumps(out["independent_saved_orbit_rank"], indent=1))
    print(json.dumps(out["independent_saved_U_basis"], indent=1))
    (HERE / "probe_affine_qm1_results.json").write_text(json.dumps(out, indent=1), encoding="utf-8")


if __name__ == "__main__":
    main()
