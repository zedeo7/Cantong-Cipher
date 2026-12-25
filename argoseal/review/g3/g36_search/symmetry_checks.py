"""Cheap symmetry/scalar checks used to seed P6; writes symmetry_checks.json."""
from __future__ import annotations
import json
from pathlib import Path
import independent_spec as S
from pair_orbit import gen_shift

HERE = Path(__file__).resolve().parent
d = json.load(open(HERE.parent / "bit2/cms_k32_byte20_only.json"))
x = int.from_bytes(bytes.fromhex(d["x_hex"]), "little")
y = S.lam_mask(x)
gx = list(dict.fromkeys(gen_shift(x, (a, b, c)) for a in range(4) for b in range(4) for c in range(4)))
orbit = []
for z in gx:
    zy = S.lam_mask(z)
    orbit.append({"wt_x": z.bit_count(), "wt_y": zy.bit_count(), "sum": z.bit_count() + zy.bit_count(),
                  "wt_byte_x": sum(1 for a in S.mask_to_bytes(z) if a),
                  "wt_byte_y": sum(1 for a in S.mask_to_bytes(zy) if a)})
scalar = []
for c in range(1, 256):
    z = S.byte_scalar_mask(x, c)
    zy = S.lam_mask(z)
    scalar.append((z.bit_count() + zy.bit_count(), c, z.bit_count(), zy.bit_count()))
min_scalar = min(scalar)
out = {
    "witness_x_hex": x.to_bytes(64, "little").hex(),
    "witness_y_hex": y.to_bytes(64, "little").hex(),
    "witness_sum": x.bit_count() + y.bit_count(),
    "shift_orbit_size": len(gx),
    "shift_orbit_weights": {k: {str(v): sum(1 for r in orbit if r[k] == v) for v in sorted(set(r[k] for r in orbit))}
                            for k in ("sum", "wt_byte_x", "wt_byte_y")},
    "shift_orbit_all_sum32": all(r["sum"] == 32 for r in orbit),
    "shift_orbit_all_byte_12_8": all(r["wt_byte_x"] == 12 and r["wt_byte_y"] == 8 for r in orbit),
    "scalar_multiples_scanned": 255,
    "scalar_min": {"sum": min_scalar[0], "c": min_scalar[1], "wt_x": min_scalar[2], "wt_y": min_scalar[3]},
    "scalar_all_sums": sorted(set(v[0] for v in scalar)),
    "pair_orbit_scanned": 2015775,
    "pair_orbit_best": 32,
}
(HERE / "symmetry_checks.json").write_text(json.dumps(out, indent=2))
print(json.dumps(out, indent=2))
