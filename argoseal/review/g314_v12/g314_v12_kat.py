#!/usr/bin/env python3
"""G3.14 T1 (T2-aligned): v1.1 -> canonical v1.2 KAT and delta.

Uses only Python stdlib HMAC/SHA.  This is a KAT/formula check, not a proof.
The T2-frozen v1.2 core change is
K_ak=HMAC-SHA512(K_raw,L_H512V2_AK||ctx)[:32] (AK label /v2).
The four shared KDF labels PADKEY/TAGKEY/PAD/TAG stay /v1, so all non-K_ak
core outputs equal v1.1.  Version=4, suite_id=7, transform_id=4.
T1's earlier all-core-labels-/v2/version5 profile is retained only as a
clearly-marked withdrawn diagnostic, never as canonical v1.2 KAT.
"""

import hashlib
import hmac
import json
import platform
from pathlib import Path


HERE = Path(__file__).resolve().parent
ARGOSEAL = HERE.parents[1]
KAT = ARGOSEAL / "review" / "g312_spec" / "h512_kat_core_v1_1.json"

L_V1 = {
    "padkey": b"ARGSEAL4/h512/pad-key/v1\x00",
    "tagkey": b"ARGSEAL4/h512/tag-key/v1\x00",
    "ak": b"ARGSEAL4/h512/ak-wrap-key/v1\x00",
    "pad": b"ARGSEAL4/h512/pad/v1\x00",
    "tag": b"ARGSEAL4/h512/xseed-tag/v1\x00",
}
L_V2 = {k: v.replace(b"/v1\x00", b"/v2\x00") for k, v in L_V1.items()}
# T2-frozen v1.2 core profile: 4 shared KDF labels stay v1, only AK is v2.
L_T2_V12 = dict(L_V1)
L_T2_V12["ak"] = L_V2["ak"]


def hm512(key, msg):
    return hmac.new(key, msg, hashlib.sha512).digest()


def derive(raw, ctx, nonce, x, labels, v2_ak=False):
    kp = hm512(raw, labels["padkey"] + ctx)
    kt = hm512(raw, labels["tagkey"] + ctx)
    if v2_ak:
        ka = hm512(raw, labels["ak"] + ctx)[:32]
    else:
        ka = hmac.new(raw, labels["ak"] + ctx, hashlib.sha256).digest()
    pad = hm512(kp, labels["pad"] + ctx + nonce + (0).to_bytes(4, "big"))
    pad += hm512(kp, labels["pad"] + ctx + nonce + (1).to_bytes(4, "big"))
    c = bytes(a ^ b for a, b in zip(x, pad))
    tag = hm512(kt, labels["tag"] + ctx + nonce + c)
    return {
        "K_raw": raw,
        "K_pad": kp,
        "K_tag": kt,
        "K_ak": ka,
        "Pad": pad,
        "C": c,
        "T": tag,
        "K_in": x[:64],
        "K_out": x[64:],
    }


def hx(b):
    return b.hex()


def main():
    with KAT.open(encoding="utf-8") as f:
        kat = json.load(f)
    inp = kat["inputs"]
    ss1 = bytes.fromhex(inp["ss1_hex"])
    ss2 = bytes.fromhex(inp["ss2_hex"])
    ctx = bytes.fromhex(inp["ctx_hex"])
    nonce = bytes.fromhex(inp["slot_nonce_hex"])
    x = bytes.fromhex(inp["X_hex"])
    raw = ss1 + ss2

    v11 = derive(raw, ctx, nonce, x, L_V1, v2_ak=False)
    exp = kat["expected_outputs"]
    v11_matches = {
        "K_pad": hx(v11["K_pad"]) == exp["K_pad_hex"],
        "K_tag": hx(v11["K_tag"]) == exp["K_tag_hex"],
        "K_ak": hx(v11["K_ak"]) == exp["K_ak_hex"],
        "Pad": hx(v11["Pad"]) == exp["Pad_hex"],
        "C": hx(v11["C"]) == exp["C_hex"],
        "T": hx(v11["T"]) == exp["T_hex"],
        "K_in": hx(v11["K_in"]) == exp["K_in_hex"],
        "K_out": hx(v11["K_out"]) == exp["K_out_hex"],
    }
    if not all(v11_matches.values()):
        raise AssertionError("v1.1 KAT reproduction failed: %r" % v11_matches)

    # T1 diagnostic only (NOT T2 canonical): same v1 AK label, SHA512[:32].
    delta_v1ak = derive(raw, ctx, nonce, x, L_V1, v2_ak=True)
    unchanged_fields = ["K_pad", "K_tag", "Pad", "C", "T", "K_in", "K_out"]
    unchanged = {k: (delta_v1ak[k] == v11[k]) for k in unchanged_fields}
    if not all(unchanged.values()):
        raise AssertionError("non-K_ak delta changed unexpectedly")

    # T2 canonical v1.2: version=4 (magic ARGSEAL4), suite_id=7,
    # transform_id=4; shared PADKEY/TAGKEY/PAD/TAG remain /v1, AK label /v2.
    v12_t2 = derive(raw, ctx, nonce, x, L_T2_V12, v2_ak=True)
    changed_vs_v11 = {
        k: v12_t2[k] != v11[k]
        for k in ["K_pad", "K_tag", "K_ak", "Pad", "C", "T"]
    }
    # Withdrawn T1 alternate: all core labels /v2.  Keep only as superseded.
    alt_all_v2 = derive(raw, ctx, nonce, x, L_V2, v2_ak=True)
    payload = {
        "schema": "g314-h512-v12-kat-check-v2-t2aligned",
        "python": platform.python_version(),
        "source_kat": str(KAT.relative_to(ARGOSEAL)).replace("\\", "/"),
        "authoritative_spec": "G3.14_H512_SPEC_V12.md (T2-frozen): ARGSEAL4 version=4, suite_id=7, transform_id=4",
        "notes": [
            "v1.1 reproduction is a consistency check, not security evidence.",
            "T2 canonical v1.2 keeps shared PADKEY/TAGKEY/PAD/TAG labels /v1 and changes only AK label /v2 plus K_ak=Trunc32(HMAC-SHA512).",
            "Thus K_pad/K_tag/Pad/C/T/K_in/K_out equal v1.1; K_ak changes to 7b67169a... .",
            "T1 earlier proposal to bump all core labels to /v2 and version to5 is WITHDRAWN; retained only as superseded diagnostic.",
        ],
        "v1_1_reproduction": v11_matches,
        "t2_canonical_v12": {
            "version": "ARGSEAL4 version=4, suite_id=7, transform_id=4",
            "labels_ascii_with_nul": {k: v.decode("ascii") for k, v in L_T2_V12.items()},
            "K_ak_v11_hex": hx(v11["K_ak"]),
            "K_ak_v12_hex": hx(v12_t2["K_ak"]),
            "K_ak_changed": v12_t2["K_ak"] != v11["K_ak"],
            "non_K_ak_fields_unchanged": unchanged,
            "changed_fields_vs_v11": changed_vs_v11,
            "outputs": {k: hx(v) for k, v in v12_t2.items()},
        },
        "withdrawn_t1_alt_all_core_labels_v2": {
            "status": "WITHDRAWN/superseded by T2; NOT v1.2 canonical; retained only for history",
            "labels_ascii_with_nul": {k: v.decode("ascii") for k, v in L_V2.items()},
            "K_ak_hex": hx(alt_all_v2["K_ak"]),
            "K_pad_hex": hx(alt_all_v2["K_pad"]),
        },
        "t1_diagnostic_v1_ak_label_sha512": {
            "status": "not T2 canonical: hypothetical same /v1 AK label with SHA512 trunc",
            "K_ak_hex": hx(delta_v1ak["K_ak"]),
        },
    }
    out = HERE / "g314_v12_kat_results.json"
    with out.open("w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2, sort_keys=True)
        f.write("\n")
    print("v1.1_reproduction_all_match:", all(v11_matches.values()))
    print("delta K_ak v11:", hx(v11["K_ak"]))
    print("T2 canonical v1.2 K_ak:", hx(v12_t2["K_ak"]))
    print("T2 canonical non-K_ak fields unchanged:", all(unchanged.values()))
    print("T2 canonical labels:")
    for k, v in L_T2_V12.items():
        print(" ", k, repr(v.decode("ascii")))
    print("T2 canonical K_pad:", hx(v12_t2["K_pad"]))
    print("T2 canonical K_tag:", hx(v12_t2["K_tag"]))
    print("T2 canonical C:", hx(v12_t2["C"]))
    print("T2 canonical T:", hx(v12_t2["T"]))
    print("T2 changed keyed fields vs v1.1:", changed_vs_v11)
    print("withdrawn T1 all-core-/v2 K_ak:", hx(alt_all_v2["K_ak"]))
    print("results written to", out)


if __name__ == "__main__":
    main()
