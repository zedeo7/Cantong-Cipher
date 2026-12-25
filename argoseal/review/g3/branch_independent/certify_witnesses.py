"""Recompute and certify all claimed upper-bound witnesses with the plain reference."""
from __future__ import annotations

import json
import re
from pathlib import Path

import lambda_independent as L

HERE = Path(__file__).resolve().parent


def from_hex(h):
    b = bytes.fromhex(h)
    assert len(b) == 64
    return list(b)


def cert(name, xh):
    x = from_hex(xh)
    y = L.lam(x)  # independent reference: three explicit modes then sigma
    # second recomputation via the separately exported GF(256) matrix
    A = L.byte_matrix()
    y2 = L.matvec_gf256(A, x)
    assert y == y2
    return {
        "name": name,
        "x_hex": xh,
        "y_hex": bytes(y).hex(),
        "wt_byte_x": L.wt(x),
        "wt_byte_y": L.wt(y),
        "B_byte_sum": L.wt(x) + L.wt(y),
        "bitwt_x": L.bit_wt(x),
        "bitwt_y": L.bit_wt(y),
        "B_bit_sum": L.bit_wt(x) + L.bit_wt(y),
    }


items = []
# SAT model of cms_byte_k20_seqcounter (the non-symmetry-fixed run), weight 16+4.
# Read it from the solver log so the exact serialization is not retyped.
k20bytes = (HERE / "cms_byte_k20.log").read_bytes()
k20log = k20bytes.decode("utf-16") if k20bytes[:2] in (b"\xff\xfe", b"\xfe\xff") else k20bytes.decode("utf-8", errors="replace")
match = re.search(r"RESULT_JSON (\{.*\})", k20log)
assert match, "K20 SAT report not found in log"
k20 = json.loads(match.group(1))
assert k20["result"] == "SAT" and k20["wt_x"] == 16 and k20["wt_y"] == 4
items.append(cert("cms_byte_k20_model", k20["x_hex"]))
# Original report-form weight-4 input witness (strided placement 0,4,8,12)
items.append(cert("byte_weight4_witness_strided",
                  "0e000000090000000d0000000b000000" + "00" * 48))
# Same 4 bytes contiguous; also a valid weight-4 -> weight-16 witness
items.append(cert("byte_weight4_witness_contiguous",
                  "0e090d0b" + "00" * 60))
# Best bit-weight upper-bound witness found by scalar/random probe (34)
items.append(cert("bit_weight_upper34_witness", items[-2]["x_hex"]))
(HERE / "witness_certificates.json").write_text(json.dumps(items, indent=2), encoding="utf-8")
print(json.dumps(items, indent=2))
