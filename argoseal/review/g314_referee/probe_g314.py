import hashlib
import hmac
import json
from pathlib import Path

REVIEW = Path(__file__).resolve().parent.parent
V = REVIEW / "g314_spec"
P = REVIEW / "g314_pyref"
G = REVIEW / "g314_goref" / "vectors"


def hm(k, m, h=hashlib.sha512):
    return hmac.new(k, m, h).digest()


def xor(a, b):
    return bytes(x ^ y for x, y in zip(a, b))


spec = json.loads((V / "h512_spec_v1_2.json").read_text(encoding="utf-8"))
kat = json.loads((V / "h512_kat_core_v1_2.json").read_text(encoding="utf-8"))
py = json.loads((P / "h512_kat_v12.json").read_text(encoding="utf-8"))
go = json.loads((G / "kat_v1_2.json").read_text(encoding="utf-8"))
v11 = json.loads((REVIEW / "g312_spec/h512_kat_core_v1_1.json").read_text(encoding="utf-8"))

out = {}
labels = {x["name"]: x for x in spec["labels"]}
raw_labels = [x["ascii_with_nul"].encode("ascii") for x in spec["labels"]]
out["label_count"] = len(raw_labels)
out["labels_unique"] = len(set(raw_labels)) == len(raw_labels)
out["each_single_trailing_nul"] = all(x.endswith(b"\x00") and b"\x00" not in x[:-1] for x in raw_labels)
out["no_label_is_prefix_of_another"] = all(
    not (a != b and b.startswith(a)) for a in raw_labels for b in raw_labels
)
v2 = [x["name"] for x in spec["labels"] if x["ascii_with_nul"].endswith("/v2\x00")]
v1 = [x["name"] for x in spec["labels"] if x["ascii_with_nul"].endswith("/v1\x00")]
out["v2_labels"] = v2
out["v1_labels"] = v1
out["counts"] = {"v2": len(v2), "v1": len(v1)}
# Verify literal values of the selected labels.
expected_v2 = {"L_H512V2_HBIND", "L_H512V2_AK", "L_H512V2_AK_AAD", "L_H512V2_HTAG", "L_H512V2_AEADKEY", "L_H512V2_CHUNK", "L_H512V2_FOOTER", "L_H512V2_EOF"}
expected_v1 = {"L_H512_PADKEY", "L_H512_TAGKEY", "L_H512_PAD", "L_H512_TAG"}
out["v2_set_matches_8_envelope_Ak"] = set(v2) == expected_v2
out["v1_set_matches_4_core_kdf"] = set(v1) == expected_v1
out["label_len_matches_ascii"] = all(len(x.encode("ascii")) == labels[n]["ascii_len"] for n, x in [(x["name"], x["ascii_with_nul"]) for x in spec["labels"]])
out["label_hex_matches"] = all(bytes.fromhex(x["hex"]) == x["ascii_with_nul"].encode("ascii") for x in spec["labels"])

# Version fields.
def get_prefix_field(name):
    for f in spec["header"]["prefix_fields"]:
        if f.get("name") == name:
            return f
    return None

for nm in ("version", "suite_id", "transform_id"):
    f = get_prefix_field(nm)
    out[f"prefix_{nm}"] = f.get("constraint") if f else None

# Independently derive core KAT.
ss1 = bytes(range(0x00, 0x20))
ss2 = bytes(range(0x20, 0x40))
ctx = bytes(range(0x00, 0x22))
nonce = bytes(range(0x40, 0x58))
X = bytes(range(0x00, 0x80))
L = {n: bytes.fromhex(labels[n]["hex"]) for n in labels}
kraw = ss1 + ss2
kpad = hm(kraw, L["L_H512_PADKEY"] + ctx)
ktag = hm(kraw, L["L_H512_TAGKEY"] + ctx)
kak = hm(kraw, L["L_H512V2_AK"] + ctx)[:32]
kak_full = hm(kraw, L["L_H512V2_AK"] + ctx)
pad = hm(kpad, L["L_H512_PAD"] + ctx + nonce + (0).to_bytes(4, "big")) + hm(kpad, L["L_H512_PAD"] + ctx + nonce + (1).to_bytes(4, "big"))
C = xor(X, pad)
T = hm(ktag, L["L_H512_TAG"] + ctx + nonce + C)
mine = {"K_raw": kraw, "K_pad": kpad, "K_tag": ktag, "K_ak": kak, "Pad": pad, "C": C, "T": T, "K_in": X[:64], "K_out": X[64:]}

ks = kat["inputs"]
ks = {k: bytes.fromhex(v) for k, v in ks.items()}
spec_out = {k: bytes.fromhex(v) for k, v in kat["expected_outputs"].items()}
py_inputs = {k: bytes.fromhex(py["inputs"][k]["hex"]) for k in ("ss1", "ss2", "ctx", "nonce")}
py_out = {k: bytes.fromhex(py[k]["hex"]) for k in ("K_raw", "K_pad", "K_tag", "K_ak", "Pad", "C", "T", "K_in", "K_out")}
go_inputs = {k: bytes.fromhex(v) for k, v in go["inputs"].items()}
go_out = {k: bytes.fromhex(v) for k, v in go["outputs"].items()}
# v1.1 KAT.
v11_out = {k: bytes.fromhex(v) for k, v in v11["expected_outputs"].items()}

out["spec_kat_inputs_match_mine"] = all(
    ks.get(k) == v for k, v in {"ss1_hex": ss1, "ss2_hex": ss2, "ctx_hex": ctx, "slot_nonce_hex": nonce, "X_hex": X}.items()
)
out["spec_kat_outputs_match_mine"] = all(spec_out.get(k + "_hex") == v for k, v in mine.items())
out["pyref_inputs_match_mine"] = py_inputs == {"ss1": ss1, "ss2": ss2, "ctx": ctx, "nonce": nonce}
out["pyref_outputs_match_mine"] = py_out == mine
out["goref_inputs_match_mine"] = go_inputs == {"ss1": ss1, "ss2": ss2, "ctx": ctx, "nonce": nonce, "x": X}
out["goref_outputs_match_mine"] = go_out == {k.lower(): v for k, v in mine.items()}
out["pyref_K_ak_is_leftmost32"] = py["K_ak"]["hex"] == kak.hex()
out["pyref_K_ak_full_sha512"] = py.get("K_ak_full_hmac_sha512", {}).get("hex", "") == kak_full.hex() if isinstance(py.get("K_ak_full_hmac_sha512"), dict) else None
out["kak_differs_from_v11"] = v11_out["K_ak_hex"] != kak
out["non_kak_outputs_equal_v11"] = all(v11_out[k + "_hex"] == v for k, v in mine.items() if k != "K_ak")
out["kak_is_32B"] = len(kak) == 32
out["kak_prefix_of_full"] = kak == kak_full[:32]
out["kak_right_half_not_used"] = kak != kak_full[32:]
out["core_digest"] = hashlib.sha256(b"".join(mine[k] for k in ("K_raw", "K_pad", "K_tag", "K_ak", "Pad", "C", "T", "K_in", "K_out"))).hexdigest()
# Confirm v1.2 AK label differs from v1.1 AK label and the 4 core labels are byte-identical to v1.1.
spec11 = json.loads((REVIEW / "g312_spec/h512_spec_v1_1.json").read_text(encoding="utf-8"))
l11 = {x["name"]: x["ascii_with_nul"] for x in spec11["labels"]}
out["v12_core_labels_equal_v11"] = all(labels[n]["ascii_with_nul"] == l11[n] for n in expected_v1)
out["v12_AK_label_differs_v11"] = labels["L_H512V2_AK"]["ascii_with_nul"] != l11["L_H512_AK"]
out["v11_suite_transform"] = (6, 3)
t = spec.get("version_isolation", {})
out["v12_suite_transform"] = (t.get("v1_2", {}).get("suite_id"), t.get("v1_2", {}).get("transform_id"))

print(json.dumps(out, indent=2, ensure_ascii=False))
assert out["labels_unique"] and out["each_single_trailing_nul"] and out["no_label_is_prefix_of_another"]
assert out["v2_set_matches_8_envelope_Ak"] and out["v1_set_matches_4_core_kdf"]
assert out["spec_kat_outputs_match_mine"] and out["pyref_outputs_match_mine"] and out["goref_outputs_match_mine"]
assert out["kak_differs_from_v11"] and out["non_kak_outputs_equal_v11"]
