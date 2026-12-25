#!/usr/bin/env python3
"""B_byte(Lambda) via the *correct* sequential MDS activity MILP.

Lambda = sigma o M_2 o M_1 o M_0 on 64 bytes (base-4 digits: n = 16 i + 4 j + k).
Layer l is the state before/after transition l; transition l uses mode l ONLY.

Variables per layer: a[l,i] in {0,1} (byte nonzero indicator).
Per transition l, per line (16 lines of mode l): z in {0,1} = OR of the 4 input bits.
Constraints on line (s = input sum, t = output sum):
    a_in[j]  <= z              (z=0 => all inputs 0)
    z        <= s              (z=1 => some input 1)
    a_out[j] <= z              (z=0 => all outputs 0)
    s + t    >= 5 z            (z=1 => MDS s+t>=5)
Objective: sum a[0,*] + sum a[3,*]  (= wt(x)+wt(Lambda x) for real x).
WLOG: a[0,0] = 1.  The three Z4 axis shifts are symmetries of P=M2 M1 M0
(M is circulant), preserve byte weight and act transitively on the 64 cells,
so this is a sound symmetry reduction (relaxation is invariant too).

Every real x != 0 induces a feasible pattern (a[l,i]=[byte i of layer l != 0],
z=[line nonzero]) because M is MDS (s+t>=5 on every nonzero line). Hence the
MILP optimum is a lower bound for B_byte(Lambda).  If the optimum is 20 and
an explicit x with wt=20 is recomputed independently, B_byte=20.

Independent GF(256) recomputation of the witness is implemented below from
the SPEC (AES MDS matrix over GF(2^8)/0x11B, then sigma(n)=(5n+17)%64).
"""
import argparse, json, os, sys, time, hashlib

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
sys.path.insert(0, os.path.join(ROOT, "review", "g3", "_pydeps"))
import numpy as np
import highspy


def ids(mode, line):
    """The 4 cell indices of `line` under mode `mode` (mode 0 varies i, 1 varies j, 2 varies k)."""
    if mode == 0:
        return [16 * n + 4 * (line >> 2) + (line & 3) for n in range(4)]
    if mode == 1:
        return [16 * (line >> 2) + 4 * n + (line & 3) for n in range(4)]
    if mode == 2:
        return [16 * (line >> 2) + 4 * (line & 3) + n for n in range(4)]
    raise ValueError(mode)


def build(K=None, fix0=True, out_nonzero=False, in_nonzero=False, threads=None, time_limit=900.0,
          rel_gap=0.0, log=True, model_path=None):
    """Build and solve the activity MILP. If K is not None add sum(a0)+sum(a3)<=K."""
    # variable layout: a[l,i] = l*64+i (0..255); z[l,line] = 256 + l*16+line (256..303)
    NV = 256 + 48
    zeros = np.zeros(NV); ones = np.ones(NV)
    h = highspy.Highs()
    h.setOptionValue("output_flag", bool(log))
    if threads is not None:
        h.setOptionValue("threads", int(threads))
    h.setOptionValue("time_limit", float(time_limit))
    h.setOptionValue("mip_rel_gap", float(rel_gap))
    h.setOptionValue("mip_abs_gap", 0.0)
    h.setOptionValue("random_seed", 0)
    h.addVars(NV, zeros, ones)
    for j in range(NV):
        h.changeColIntegrality(j, highspy.HighsVarType.kInteger)
    # objective
    for i in range(64):
        h.changeColCost(i, 1.0)          # a0
        h.changeColCost(192 + i, 1.0)    # a3
    rows = []  # (indices, values, lower, upper, name)

    def addrow(idx, val, lb, ub, name=""):
        rows.append((idx, val, lb, ub, name))

    if fix0:
        addrow([0], [1.0], 1.0, 1.0, "WLOG_a0_0_eq_1")
    if in_nonzero:
        addrow(list(range(0, 64)), [1.0] * 64, 1.0, highspy.kHighsInf, "a0_nonzero")
    if out_nonzero:
        addrow(list(range(192, 256)), [1.0] * 64, 1.0, highspy.kHighsInf, "a3_nonzero")
    if K is not None:
        addrow(list(range(0, 64)) + list(range(192, 256)),
               [1.0] * 128, -highspy.kHighsInf, float(K), "endpoint_weight_le_K")
    for l in range(3):
        for line in range(16):
            ii = ids(l, line)
            inv = [l * 64 + i for i in ii]
            outv = [(l + 1) * 64 + i for i in ii]
            z = 256 + l * 16 + line
            # input_j <= z
            for jj, v in enumerate(inv):
                addrow([v, z], [1.0, -1.0], -highspy.kHighsInf, 0.0, f"in_le_z_L{l}_m{l}_q{line}_{jj}")
            # z <= sum(inputs)
            addrow([z] + inv, [-1.0] + [1.0] * 4, 0.0, highspy.kHighsInf, f"z_le_sum_in_L{l}_q{line}")
            # output_j <= z
            for jj, v in enumerate(outv):
                addrow([v, z], [1.0, -1.0], -highspy.kHighsInf, 0.0, f"out_le_z_L{l}_m{l}_q{line}_{jj}")
            # s + t - 5 z >= 0
            addrow(inv + outv + [z], [1.0] * 8 + [-5.0], 0.0, highspy.kHighsInf, f"mds_s+t_ge_5z_L{l}_q{line}")

    # assemble sparse rows
    ar_start = np.zeros(len(rows) + 1, dtype=np.int32)
    ar_index = []
    ar_value = []
    ar_lower = []
    ar_upper = []
    for r, (idx, val, lb, ub, name) in enumerate(rows):
        ar_start[r] = len(ar_index)
        ar_index.extend(idx)
        ar_value.extend(val)
        ar_lower.append(lb)
        ar_upper.append(ub)
    ar_start[len(rows)] = len(ar_index)
    h.addRows(len(rows), np.array(ar_lower, dtype=np.float64), np.array(ar_upper, dtype=np.float64),
              len(ar_index), np.array(ar_start, dtype=np.int32), np.array(ar_index, dtype=np.int32),
              np.array(ar_value, dtype=np.float64))
    if model_path:
        h.writeModel(model_path)
    return h, rows


def solve_and_report(K=None, tag="b_byte", time_limit=900.0, fix0=True, in_nonzero=False, threads=None,
                     rel_gap=0.0, model_path=None, log=True):
    t0 = time.time()
    h, rows = build(K=K, fix0=fix0, in_nonzero=in_nonzero, threads=threads, time_limit=time_limit,
                    rel_gap=rel_gap, model_path=model_path, log=log)
    tbuild = time.time() - t0
    h.run()
    dt = time.time() - t0
    status = h.modelStatusToString(h.getModelStatus())
    info = h.getInfo()
    sol = h.getSolution()
    vals = list(sol.col_value)
    out = {
        "tag": tag, "K": K, "fix_a0_0": fix0, "time_limit_s": time_limit,
        "solver": "HiGHS " + h.version(), "highspy_file": highspy.__file__,
        "status": status, "model_status_enum": str(h.getModelStatus()),
        "objective": info.objective_function_value,
        "mip_dual_bound": info.mip_dual_bound,
        "mip_gap": info.mip_gap,
        "mip_node_count": info.mip_node_count,
        "simplex_iteration_count": info.simplex_iteration_count,
        "solve_time_s": dt, "build_time_s": tbuild,
        "num_vars": h.getNumCol(), "num_rows": h.getNumRow(), "num_nz": h.getNumNz(),
        "model_path": model_path,
        "has_solution": status == "Optimal",
    }
    if out["has_solution"]:
        a = [[1 if vals[l * 64 + i] > 0.5 else 0 for i in range(64)] for l in range(4)]
        z = [[1 if vals[256 + l * 16 + q] > 0.5 else 0 for q in range(16)] for l in range(3)]
        out["pattern_bits"] = ["".join(map(str, a[l])) for l in range(4)]
        out["layer_weights"] = [sum(a[l]) for l in range(4)]
        out["z_bits"] = ["".join(map(str, z[l])) for l in range(3)]
        out["solver_objective_from_pattern"] = sum(a[0]) + sum(a[3])
        # independent check of the returned pattern against the *specification-level* constraints
        v = verify_pattern(a, z)
        out["pattern_verified"] = v
    if model_path and os.path.exists(model_path):
        out["model_sha256"] = hashlib.sha256(open(model_path, "rb").read()).hexdigest()
    return out


def verify_pattern(a, z):
    """Pure-python independent check of the line constraints (no solver objects)."""
    ok = True
    problems = []
    if sum(a[0]) < 1:
        ok = False; problems.append("a0 zero")
    for l in range(3):
        for line in range(16):
            ii = ids(l, line)
            s = sum(a[l][i] for i in ii)
            t = sum(a[l + 1][i] for i in ii)
            zz = z[l][line]
            good = (zz == (1 if s > 0 else 0)) and (t == 0 if zz == 0 else (s + t >= 5)) and (t == 0 or zz == 1)
            if not good:
                ok = False
                if len(problems) < 20:
                    problems.append({"l": l, "line": line, "s": s, "t": t, "z": zz})
    return {"ok": ok, "problems": problems}


# ---------------------------------------------------------------------------
# Independent GF(256) / SPEC recomputation of a candidate input (byte witness)
# ---------------------------------------------------------------------------
def gf_mul(a, b):
    r = 0
    for _ in range(8):
        if b & 1:
            r ^= a
        hi = a & 0x80
        a = (a << 1) & 0xFF
        if hi:
            a ^= 0x1B
        b >>= 1
    return r


def gf_pow(a, e):
    r = 1
    for _ in range(e):
        r = gf_mul(r, a)
    return r


INV = {}
for _a in range(1, 256):
    INV[_a] = gf_pow(_a, 254)
    assert gf_mul(_a, INV[_a]) == 1

M = [[2, 3, 1, 1], [1, 2, 3, 1], [1, 1, 2, 3], [3, 1, 1, 2]]
MINV = [[0] * 4 for _ in range(4)]
for _i in range(4):
    for _j in range(4):
        MINV[_i][_j] = INV[M[_j][_i]]


def mode_apply(state, mode):
    """state: list of 64 bytes (int 0..255). Apply AES MDS M on the axis of `mode`."""
    out = [0] * 64
    for line in range(16):
        ii = ids(mode, line)
        v = [state[i] for i in ii]
        for r in range(4):
            acc = 0
            for c in range(4):
                acc ^= gf_mul(M[r][c], v[c])
            out[ii[r]] = acc
    return out


def mode_apply_inv(state, mode):
    out = [0] * 64
    for line in range(16):
        ii = ids(mode, line)
        v = [state[i] for i in ii]
        for r in range(4):
            acc = 0
            for c in range(4):
                acc ^= gf_mul(MINV[r][c], v[c])
            out[ii[r]] = acc
    return out


def sigma_apply(state):
    # Y[sigma(n)] = X[n], sigma(n) = (5n+17) mod 64
    out = [0] * 64
    for n in range(64):
        out[(5 * n + 17) % 64] = state[n]
    return out


def lambda_apply(state):
    s = list(state)
    for mode in range(3):
        s = mode_apply(s, mode)
    return sigma_apply(s)


def lambda_apply_inv(state):
    s = sigma_apply_inv(state)
    for mode in (2, 1, 0):
        s = mode_apply_inv(s, mode)
    return s


def sigma_apply_inv(state):
    out = [0] * 64
    for n in range(64):
        out[n] = state[(5 * n + 17) % 64]
    return out


def reconstruct_x_from_layers(a):
    """Find a real byte vector x whose activity pattern equals a0,a1,a2,a3.

    Linear system over GF(256): given desired zero/nonzero support per layer,
    we solve Lambda x = y with y chosen supported on a3, then check the
    intermediate supports equal a1,a2.  Here we only need this for the optimum
    pattern: try random y supported on a3 and random nullspace adjustments.
    Returns (x, layers) or None.
    """
    import random
    rng = random.Random(12345)
    a0, a1, a2, a3 = [set(i for i in range(64) if a[l][i]) for l in range(4)]
    # random y supported on a3 (and try a few)
    for trial in range(2000):
        y = [0] * 64
        for i in a3:
            y[i] = rng.randrange(1, 256)
        x = lambda_apply_inv(y)
        s0 = set(i for i in range(64) if x[i])
        s1 = mode_apply(x, 0); s1s = set(i for i in range(64) if s1[i])
        s2 = mode_apply(s1, 1); s2s = set(i for i in range(64) if s2[i])
        if s0 == a0 and s1s == a1 and s2s == a2:
            return x
    return None


def recompute_witness(hexstr):
    x = list(bytes.fromhex(hexstr))
    assert len(x) == 64
    y = lambda_apply(x)
    layers = [x]
    s = list(x)
    for mode in range(3):
        s = mode_apply(s, mode)
        layers.append(list(s))
    assert layers[-1] == y
    res = {
        "x_hex": bytes(x).hex(), "y_hex": bytes(y).hex(),
        "wt_byte_x": sum(1 for b in x if b), "wt_byte_y": sum(1 for b in y if b),
        "sum_byte": sum(1 for b in x if b) + sum(1 for b in y if b),
        "wt_bit_x": sum(bin(b).count("1") for b in x),
        "wt_bit_y": sum(bin(b).count("1") for b in y),
        "sum_bit": sum(bin(b).count("1") for b in x) + sum(bin(b).count("1") for b in y),
        "intermediate_wt": [sum(1 for b in L if b) for L in layers[1:4]],
        "activity_pattern_layers": ["".join("1" if b else "0" for b in L) for L in layers[:4]],
    }
    return res


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--K", type=int, default=None)
    ap.add_argument("--time", type=float, default=900.0)
    ap.add_argument("--tag", default="b_byte")
    ap.add_argument("--threads", type=int, default=None)
    ap.add_argument("--no-fix0", action="store_true")
    ap.add_argument("--nonzero", action="store_true", help="add sum(a0)>=1 (needed when --no-fix0)")
    ap.add_argument("--model", default=None)
    ap.add_argument("--out", default=None)
    args = ap.parse_args()
    outp = args.out or os.path.join(HERE, f"{args.tag}.json")
    model = args.model or os.path.join(HERE, f"{args.tag}.lp")
    res = solve_and_report(K=args.K, tag=args.tag, time_limit=args.time, fix0=not args.no_fix0,
                           in_nonzero=args.nonzero, threads=args.threads, model_path=model)
    with open(outp, "w", encoding="utf-8") as f:
        json.dump(res, f, indent=2)
    print(json.dumps({k: v for k, v in res.items() if k not in ("pattern_bits", "z_bits")}, indent=2)[:4000])
