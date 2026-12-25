# -*- coding: utf-8 -*-
"""Independent re-check of orbit_span_cert_results.json.

Checks, for each h in {C20c, P_T, C20c^{-1}, P_T^{-1}}:
  * orbit[0] = 0 and orbit[k+1] = h(orbit[k]) for every stored pair;
  * the stored orbit spans F2^512 (fresh elimination, no saved basis trusted);
  * hence the certificate of orbit_span_cert.py proves C_{F2}(h)={I}.
Does not modify anything; prints a verdict and exits nonzero on failure.
"""
import json, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import orbit_span_cert as cert  # has an if __name__ guard; no side effects


def rank(vs):
    piv = {}
    for v in vs:
        x = v
        while x:
            b = x.bit_length() - 1
            if b in piv:
                x ^= piv[b]
            else:
                piv[b] = x
                break
    return len(piv)


def main():
    data = json.loads((HERE / "orbit_span_cert_results.json").read_text(encoding="utf-8"))
    funcs = {"C20c": cert.c20c, "P_T": cert.p_t,
             "C20c_inverse": cert.c20cinv, "P_T_inverse": cert.p_t_inv}
    ok = True
    for name, f in funcs.items():
        rec = data["certificates"][name]
        pts = [int.from_bytes(bytes.fromhex(s), "little") for s in rec["orbit_hex"]]
        edge_ok = pts[0] == 0
        for i in range(len(pts) - 1):
            got = cert.to_int(f(cert.from_int(pts[i])))
            if got != pts[i + 1]:
                edge_ok = False
                print("EDGE FAIL", name, i)
                break
        r = rank(pts)
        print("%-16s points=%d edges_ok=%s rank=%d" % (name, len(pts), edge_ok, r))
        ok = ok and edge_ok and r == 512
    print("VERDICT:", "PASS" if ok else "FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
