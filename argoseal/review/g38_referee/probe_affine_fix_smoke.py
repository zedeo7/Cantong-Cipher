import json
import sys

sys.path.insert(0, r"argoseal\review\g38_referee\after_fix\argoseal\review\g38_affine")
import affine_search as asr
import t64_affine_ref as r

sr = json.load(open(r"argoseal\review\g38_affine\affine_search_results.json"))
basis = [int.from_bytes(bytes.fromhex(x), "little") for x in sr["meta"]["U_basis_hex"]]
allv = [0]
for v in basis:
    allv += [x ^ v for x in allv]
vals = [x for x in allv if x]
R = asr.relation_for(r.pt, 3)


def chk(a, rel):
    y = r.from_int(a)
    acc = 0
    for i in range(1, rel.bit_length() + 1):
        y = r.ptinv(y)
        if (rel >> (i - 1)) & 1:
            acc ^= r.to_int(y)
    if rel.bit_count() & 1:
        acc ^= a
    return acc == 0


def referee_predicate(a):
    return all(chk(a, rel) for rel in R)


idx = list(range(0, 4095, 127)) + [4094]
idx_r = list(range(0, 1024, 31)) + [1023]
rnd = asr.make_random(38038038, 1024)
asr.init_worker(-1)
ok_u = all(asr.pass_candidate(vals[i]) == referee_predicate(vals[i]) for i in idx)
ok_r = all(asr.pass_candidate(rnd[i]) == referee_predicate(rnd[i]) for i in idx_r)
surv_u = [i for i in idx if asr.pass_candidate(vals[i])]
surv_r = [i for i in idx_r if asr.pass_candidate(rnd[i])]
print("U sample n=", len(idx), "random sample n=", len(idx_r))
print("fixed asr q=-1 agrees with referee formula U:", ok_u, "random:", ok_r)
print("sample survivors U:", surv_u, "random:", surv_r)
print("a=0 fixed predicate:", asr.pass_candidate(0), "(expected False for the q=-1 predicate)")
