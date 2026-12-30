import hashlib
import hmac
import json
from pathlib import Path

REVIEW = Path(__file__).resolve().parent.parent
# Read from the immutable source artifacts; only write new output under g312_referee.
D = REVIEW / "g312_referee"


def hm(key, msg, h=hashlib.sha512):
    return hmac.new(key, msg, h).digest()


def xor(a, b):
    return bytes(x ^ y for x, y in zip(a, b))


ss1 = bytes(range(0x00, 0x20))
ss2 = bytes(range(0x20, 0x40))
ctx = bytes(range(0x00, 0x22))
nonce = bytes(range(0x40, 0x58))
X = bytes(range(0x00, 0x80))
L = {
    "PADKEY": b"ARGSEAL4/h512/pad-key/v1\x00",
    "TAGKEY": b"ARGSEAL4/h512/tag-key/v1\x00",
    "AK": b"ARGSEAL4/h512/ak-wrap-key/v1\x00",
    "PAD": b"ARGSEAL4/h512/pad/v1\x00",
    "TAG": b"ARGSEAL4/h512/xseed-tag/v1\x00",
}
kraw = ss1 + ss2
kpad = hm(kraw, L["PADKEY"] + ctx)
ktag = hm(kraw, L["TAGKEY"] + ctx)
kak = hm(kraw, L["AK"] + ctx, hashlib.sha256)
pad = hm(kpad, L["PAD"] + ctx + nonce + (0).to_bytes(4, "big")) + hm(kpad, L["PAD"] + ctx + nonce + (1).to_bytes(4, "big"))
C = xor(X, pad)
T = hm(ktag, L["TAG"] + ctx + nonce + C)
mine = {"K_raw": kraw, "K_pad": kpad, "K_tag": ktag, "K_ak": kak, "Pad": pad, "C": C, "T": T, "K_in": X[:64], "K_out": X[64:]}

spec = json.load(open(REVIEW / "g312_spec/h512_kat_core_v1_1.json"))
py = json.load(open(REVIEW / "g312_pyref/h512_kat_v1.json"))
go = json.load(open(REVIEW / "g312_goref/vectors/kat_v1.json"))
checks = {}
checks["spec_inputs"] = all(bytes.fromhex(spec["inputs"][n + "_hex"]) == v for n, v in [("ss1", ss1), ("ss2", ss2), ("ctx", ctx), ("slot_nonce", nonce), ("X", X)])
checks["spec_outputs"] = all(bytes.fromhex(spec["expected_outputs"][n + "_hex"]) == v for n, v in mine.items())
checks["pyref_inputs"] = all(bytes.fromhex(py["inputs"][n]["hex"]) == v for n, v in [("ss1", ss1), ("ss2", ss2), ("ctx", ctx), ("nonce", nonce)])
# pyref has X top-level with hex
checks["pyref_X"] = bytes.fromhex(py["X"]["hex"]) == X
checks["pyref_outputs"] = all(bytes.fromhex(py[n]["hex"]) == v for n, v in mine.items())
checks["goref_inputs"] = all(bytes.fromhex(go["inputs"][n]) == v for n, v in [("ss1", ss1), ("ss2", ss2), ("ctx", ctx), ("nonce", nonce), ("x", X)])
checks["goref_outputs"] = all(bytes.fromhex(go["outputs"][n.lower()]) == v for n, v in mine.items())
checks["all_three_equal"] = checks["spec_outputs"] and checks["pyref_outputs"] and checks["goref_outputs"]
print(json.dumps(checks, indent=1))
for n, v in mine.items():
    print(n, len(v), hashlib.sha256(v).hexdigest())
print("core_sha256", hashlib.sha256(b"".join(mine[n] for n in ["K_raw", "K_pad", "K_tag", "K_ak", "Pad", "C", "T", "K_in", "K_out"])).hexdigest())
assert all(checks.values())
