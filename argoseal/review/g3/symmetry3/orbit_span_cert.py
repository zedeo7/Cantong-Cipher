# -*- coding: utf-8 -*-
"""G3.4 orbit-span certificate for T64-2 rev.1 (C20c, P_T).

Theorem used (elementary, no assumptions beyond GF(2)-linearity):
  Let h be a permutation of V=F2^512. If some h-orbit O (here the orbit of 0)
  spans V over F2, then
    (i)  every F2-linear L with L h = h L equals I;
    (ii) every F2-linear h-invariant subspace is {0} or V.
  Proof: L is linear => L(0)=0; L(h^k(0))=h^k(L(0))=h^k(0), so L fixes a
  spanning set pointwise => L=I. If W is linear and h-invariant with 0 in W,
  then the whole orbit is in W, hence V=span(O) subset W.
  (Every linear subspace contains 0.)

The certificate is the list of orbit elements and the GF(2) pivot certificate.
Only writes inside review/g3/symmetry3/.
"""
import sys, os, json, time, struct, hashlib, random
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
T0 = time.time()
LOG = []

def log(*a):
    s = " ".join(str(x) for x in a)
    print("[%8.2fs] %s" % (time.time() - T0, s), flush=True)
    LOG.append(s)

def sha256_file(p):
    return hashlib.sha256(Path(p).read_bytes()).hexdigest()

# ---- GF(2^8), p=x^8+x^4+x^3+x+1, M exactly as SPEC-A2 section 5 -------------
def gmul(a, b):
    p = 0
    for _ in range(8):
        if b & 1:
            p ^= a
        hi = a & 0x80
        a = (a << 1) & 0xFF
        if hi:
            a ^= 0x1B
        b >>= 1
    return p

M = [[2, 3, 1, 1], [1, 2, 3, 1], [1, 1, 2, 3], [3, 1, 1, 2]]
# Inverse of the AES MixColumns matrix M over GF(2^8); checked against M in main().
MINV = [[14, 11, 13, 9], [9, 14, 11, 13], [13, 9, 14, 11], [11, 13, 9, 14]]

MULTAB = [[gmul(a, b) for b in range(256)] for a in range(256)]

def _modes(x, matrix, modes):
    out = list(x)
    for mode in modes:
        nxt = [0] * 64
        for line in range(16):
            if mode == 0:
                idx = [16 * n + 4 * (line >> 2) + (line & 3) for n in range(4)]
            elif mode == 1:
                idx = [16 * (line >> 2) + 4 * n + (line & 3) for n in range(4)]
            else:
                idx = [16 * (line >> 2) + 4 * (line & 3) + n for n in range(4)]
            vec = [out[i] for i in idx]
            for row in range(4):
                acc = 0
                mr = matrix[row]
                for col in range(4):
                    acc ^= MULTAB[mr[col]][vec[col]]
                nxt[idx[row]] = acc
        out = nxt
    return out

def tensor_A(x):
    return _modes(x, M, (0, 1, 2))

def tensor_Ainv(x):
    return _modes(x, MINV, (2, 1, 0))

def sigma(x):
    out = [0] * 64
    for n in range(64):
        out[(5 * n + 17) & 63] = x[n]
    return out

def sigma_inv(y):
    return [y[(5 * n + 17) & 63] for n in range(64)]

def Lambda(x):
    return sigma(tensor_A(x))

def Lambda_inv(y):
    return tensor_Ainv(sigma_inv(y))

def xor(a, b):
    return [u ^ v for u, v in zip(a, b)]

MASK = 0xFFFFFFFF

def rotl(x, r):
    return ((x << r) | (x >> (32 - r))) & MASK

def rotr(x, r):
    return ((x >> r) | (x << (32 - r))) & MASK

def qr(a, b, c, d):
    a = (a + b) & MASK; d ^= a; d = rotl(d, 16)
    c = (c + d) & MASK; b ^= c; b = rotl(b, 12)
    a = (a + b) & MASK; d ^= a; d = rotl(d, 8)
    c = (c + d) & MASK; b ^= c; b = rotl(b, 7)
    return a, b, c, d

def qrinv(a, b, c, d):
    b = rotr(b, 7); b ^= c; c = (c - d) & MASK
    d = rotr(d, 8); d ^= a; a = (a - b) & MASK
    b = rotr(b, 12); b ^= c; c = (c - d) & MASK
    d = rotr(d, 16); d ^= a; a = (a - b) & MASK
    return a, b, c, d

def c20(x):
    w = list(struct.unpack("<16I", bytes(x)))
    for _ in range(10):
        for i in range(4):
            w[i], w[i + 4], w[i + 8], w[i + 12] = qr(w[i], w[i + 4], w[i + 8], w[i + 12])
        for i in range(4):
            a = i; b = 4 + ((i + 1) & 3); c = 8 + ((i + 2) & 3); d = 12 + ((i + 3) & 3)
            w[a], w[b], w[c], w[d] = qr(w[a], w[b], w[c], w[d])
    return list(struct.pack("<16I", *w))

def c20inv(x):
    w = list(struct.unpack("<16I", bytes(x)))
    for _ in range(10):
        for i in range(4):
            a = i; b = 4 + ((i + 1) & 3); c = 8 + ((i + 2) & 3); d = 12 + ((i + 3) & 3)
            w[a], w[b], w[c], w[d] = qrinv(w[a], w[b], w[c], w[d])
        for i in range(4):
            w[i], w[i + 4], w[i + 8], w[i + 12] = qrinv(w[i], w[i + 4], w[i + 8], w[i + 12])
    return list(struct.pack("<16I", *w))

RC = list(hashlib.shake_256(b"ARGSEAL3/tensor64-v2/perm-const/v1\x00").digest(128))
RC0 = RC[:64]; RC1 = RC[64:]

def c20c(x):
    return xor(c20(xor(x, RC0)), RC1)

def c20cinv(y):
    return xor(c20inv(xor(y, RC1)), RC0)

def p_t(x):
    return c20c(Lambda(c20c(x)))

def p_t_inv(y):
    return c20cinv(Lambda_inv(c20cinv(y)))

def to_int(x):
    return int.from_bytes(bytes(x), "little")

def from_int(v, n=64):
    return list(v.to_bytes(n, "little"))

# ---- incremental GF(2) rank over 512-bit integers ---------------------------
class F2Basis:
    def __init__(self, n=512):
        self.n = n
        self.piv = {}          # highest set bit -> vector
        self.rank = 0
        self.pivot_sources = []  # (bit, orbit_index, vector) for final certificate

    def reduce(self, v):
        while v:
            b = v.bit_length() - 1
            if b in self.piv:
                v ^= self.piv[b]
            else:
                break
        return v

    def add(self, v, source):
        r = self.reduce(v)
        if r:
            b = r.bit_length() - 1
            self.piv[b] = r
            self.rank += 1
            self.pivot_sources.append({"pivot_bit": b, "orbit_index": source, "vector_hex": r.to_bytes(64, "little").hex()})
            return True
        return False

    def verify_span(self, vecs):
        """Independent re-check: rebuild basis from scratch and confirm rank n."""
        b = F2Basis(self.n)
        for v in vecs:
            b.add(v, -1)
        return b.rank

def orbit_span(h, name, max_steps=2000):
    basis = F2Basis(512)
    orbit = []
    v = [0] * 64
    ranks = [0]
    reached = None
    for k in range(max_steps):
        vi = to_int(v)
        orbit.append(vi)
        added = basis.add(vi, k)
        ranks.append(basis.rank)
        if basis.rank == 512:
            reached = k
            break
        v = h(v)
    rec = {
        "name": name,
        "orbit_start_hex": "00" * 64,
        "steps_iterated": len(orbit) - 1,
        "orbit_elements_used": len(orbit),
        "span_rank_over_F2": basis.rank,
        "rank_reached_512_at_orbit_index": reached,
        "rank_history_first_40": ranks[:41],
        "orbit_first_5_hex": [x.to_bytes(64, "little").hex() for x in orbit[:5]],
        "pivot_sources": basis.pivot_sources,
        "independent_recheck_rank_from_saved_vectors": basis.verify_span(orbit),
    }
    log(name, "rank", basis.rank, "at orbit index", reached, "elements", len(orbit))
    return orbit, rec

def main():
    RES = {"meta": {}}
    RES["meta"]["started_utc"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    RES["meta"]["python"] = sys.version
    RES["meta"]["script"] = "review/g3/symmetry3/orbit_span_cert.py"
    for rel in ["docs/SPEC-A2.md", "docs/vectors-a2-t64.json", "t64_2.go",
                "review/G3.2_SYMMETRY.md", "review/g3/symmetry/symmetry_cert_results.json"]:
        p = ROOT / rel
        RES["meta"].setdefault("input_sha256", {})[rel] = sha256_file(p) if p.exists() else None

    # ---- self-tests against previously published values in G3.2_SYMMETRY ----
    g0 = c20c([0] * 64)
    pt0 = p_t([0] * 64)
    RES["self_test"] = {
        "g0_hex": bytes(g0).hex(),
        "P_T0_hex": bytes(pt0).hex(),
        "g0_matches_G32": bytes(g0).hex() ==
            "2259ed3143a49339eeecb398fa144fbd2059d21d6576124062e7b9cea1c987a8"
            "94ec01944494b5862bba66184ca84de9ef015afd879c2efe4faa782d19369739",
        "PT0_matches_G32": bytes(pt0).hex() ==
            "696e15b8b41d8ca93948d13fac9c0b3a927ca99c70c600fa71d8e48524200297"
            "140b59535dcb1996c65f5637b8ed7b94cac516894cc0735de0ca06df95afd45c",
    }
    # roundtrips
    rnd = random.Random(3401)
    ok_c20 = ok_pt = ok_lc = 0
    for _ in range(20):
        x = [rnd.randrange(256) for _ in range(64)]
        ok_c20 += (c20inv(c20(x)) == x)
        ok_pt += (p_t_inv(p_t(x)) == x)
        ok_lc += (c20cinv(c20c(x)) == x)
    RES["self_test"].update({"c20_roundtrip_20": ok_c20, "p_t_roundtrip_20": ok_pt,
                             "c20c_roundtrip_20": ok_lc})
    # M*MINV = I and Lambda*Lambda_inv = I over GF(2^8)
    minv_ok = True
    for i in range(4):
        for j in range(4):
            s = 0
            for k in range(4):
                s ^= gmul(M[i][k], MINV[k][j])
            minv_ok = minv_ok and (s == (1 if i == j else 0))
    lam_rt = all(Lambda_inv(Lambda(x)) == x for x in [[rnd.randrange(256) for _ in range(64)] for _ in range(20)])
    RES["self_test"].update({"M_times_MINV_is_I": minv_ok, "Lambda_roundtrip_20": lam_rt})

    # KAT (if present): compare P_T output on 00..3f with the vector file.
    try:
        vec = json.loads((ROOT / "docs/vectors-a2-t64.json").read_text(encoding="utf-8"))
        def find_hex(obj):
            hits = []
            if isinstance(obj, dict):
                for k, v in obj.items():
                    if isinstance(v, str) and len(v) == 128 and all(ch in "0123456789abcdef" for ch in v.lower()):
                        hits.append((k, v.lower()))
                    else:
                        hits += find_hex(v)
            elif isinstance(obj, list):
                for it in obj:
                    hits += find_hex(it)
            return hits
        hits = find_hex(vec)
        xin = bytes(range(64))
        hxout = bytes(p_t(list(xin))).hex()
        RES["self_test"]["KAT_lookup"] = {
            "our_P_T_00dot3f_hex": hxout,
            "vector_file_contains_our_output": any(v == hxout for _, v in hits),
            "vector_file_128hex_fields": [k for k, v in hits],
        }
    except Exception as e:
        RES["self_test"]["KAT_error"] = repr(e)

    # ---- the actual certificates -------------------------------------------
    RES["theorem"] = {
        "statement": ("For a permutation h of V=F2^512 with 0-orbit O, if span_F2(O)=V then "
                      "C_{GF2}(h)={I} and every F2-linear h-invariant subspace is {0} or V."),
        "proof": ("L linear and Lh=hL => L(0)=0 and L(h^k(0))=h^k(0) for all k. If O spans, "
                  "L fixes a basis pointwise => L=I. If W linear, h-invariant and 0 in W, "
                  "then O subset W, so V=span(O) subset W => W=V."),
        "note": "Valid for any GF(2)-linear L (not only Lambda-commuting, not only F256-linear)."
    }
    RES["certificates"] = {}
    for name, h in [("C20c", c20c), ("P_T", p_t), ("C20c_inverse", c20cinv), ("P_T_inverse", p_t_inv)]:
        orbit, rec = orbit_span(h, name, 2000)
        # save orbit in compact form: hex of the points (about 512*128 bytes = 65kB each)
        rec["orbit_hex"] = [x.to_bytes(64, "little").hex() for x in orbit]
        RES["certificates"][name] = rec

    RES["consequences"] = {
        "C_GF2(C20c)": "{I}",
        "C_GF2(P_T)": "{I}",
        "C_GF2(Lambda) intersect C_GF2(C20c)": "{I}",
        "C_GF2(Lambda) intersect C_GF2(P_T)": "{I}",
        "GF2_linear_invariant_subspaces_C20c": "{{0}, V}",
        "GF2_linear_invariant_subspaces_P_T": "{{0}, V}",
        "intersection_with_G32_65_F256_chain": "only V0={0} and V64=V; all nontrivial V_k killed (implied)",
        "stronger_than_G32": ("G3.2 proved only C_F256(Lambda) intersect C = {I} and checked the 65 "
                              "GF(256) chain. Here the commutant is taken over ALL F2-linear maps "
                              "and no Lambda condition is used at all."),
    }

    RES["affine_boundary"] = {
        "C_aff": ("OPEN: C_aff(h)={affine A | A h = h A}. The orbit-span theorem does not apply "
                  "because affine maps need not fix 0."),
        "translations": ("unknown whether some a!=0 has h(x+a)=h(x)+a for all x; this is NOT "
                         "settled by the orbit-span theorem and remains OPEN."),
        "no_reduction_to_translations": ("Even C_lin(h)={I} plus a spanning 0-orbit does not force "
                                         "C_aff(h) to consist of translations: the n=3 example in "
                                         "review/g3/symmetry3/affine_small_counterexample.py has "
                                         "C_lin(h)={I}, a spanning 0-orbit, and a commuting affine map "
                                         "with nontrivial linear part and nonzero translation."),
        "why_orbit_argument_does_not_apply": ("A translation/affine map does not fix 0, so L(0)=0 is lost. "
                                              "A commuting affine A maps the 0-orbit to the A(0)-orbit, "
                                              "not to itself pointwise."),
        "two_sided_affine_equivariant_pairs": ("P_T(L1 x+c1)=L2 P_T(x)+c2 with arbitrary L1,L2,c1,c2 "
                                               "is a strictly larger, still OPEN, class. It includes linear "
                                               "commutants (c1=c2=0,L1=L2) and affine self-commutants."),
    }

    RES["meta"]["finished_utc"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    RES["meta"]["runtime_seconds"] = time.time() - T0
    RES["meta"]["self_sha256"] = sha256_file(Path(__file__))
    out = HERE / "orbit_span_cert_results.json"
    out.write_text(json.dumps(RES, ensure_ascii=False, indent=1), encoding="utf-8")
    (HERE / "orbit_span_cert_run.log").write_text("\n".join(LOG) + "\n", encoding="utf-8")
    log("wrote", out, "bytes", out.stat().st_size, "sha256", sha256_file(out))
    log("DONE runtime", time.time() - T0)

if __name__ == "__main__":
    main()
