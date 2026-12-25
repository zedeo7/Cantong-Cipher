import json
d = json.load(open("review/g3/symmetry/symmetry_cert_results.json", encoding="utf-8"))
keys = ["lambda_linearity", "charpoly_GF256", "jordan_GF256", "jordan_GF2", "pure_tensor_M_tensor3",
        "cyclicity_of_special_vectors", "chain_subspace_invariance_summary", "C20c_affine_covariance",
        "translations_by_FixLambda", "FixLambda_images", "lambda_space_coset", "structure_crosscheck"]
for k in keys:
    print("###", k)
    o = d[k]
    if k in ("jordan_GF256", "jordan_GF2"):
        o = {kk: vv for kk, vv in o.items() if not kk.startswith("nullities_")}
    print(json.dumps(o, ensure_ascii=False)[:2400])
print("### natural witnesses")
for name, e in d["natural_subspaces"].items():
    print(name, e["dim_F2"], {k: (v.get("invariant"), v.get("witness_x_hex", "")[:24]) for k, v in e["tests"].items()})
print("### word constant equals V4", d["word_constant_equals_V4"])
