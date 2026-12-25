#!/usr/bin/env python3
"""G3.6 P2 decision branch: hard CNF = (strong, even) MaxSAT hard part + cardinality
sum(endpoint bits) <= K.  By P5 evenness, K=31 is equivalent to K<=30, so K=30 is
the strongest possible decision instance.  Output DIMACS CNF + metadata.
"""
import argparse
import hashlib
import json
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
REVIEW = HERE.parent
sys.path.insert(0, str(REVIEW / "_pydeps"))

from pysat.formula import WCNF  # noqa: E402
from pysat.card import CardEnc, EncType  # noqa: E402


def endpoint_bits(tag):
    if tag.startswith("flat"):
        return [1 + k for k in range(1024)]          # x: 1..512, y: 513..1024
    return list(range(1, 513)) + list(range(1537, 2049))  # layer0 and layer3 bits


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--src", required=True, help="WCNF whose hard clauses to use")
    ap.add_argument("--tag", required=True)
    ap.add_argument("--K", type=int, default=30)
    ap.add_argument("--encoding", default="totalizer")
    a = ap.parse_args()
    t0 = time.time()
    src = Path(a.src)
    w = WCNF(from_file=str(src))
    tag_src = src.stem
    lits = endpoint_bits(tag_src)
    assert len(lits) == 1024
    ENC = {"totalizer": EncType.totalizer, "seqcounter": EncType.seqcounter,
           "cardnetwrk": EncType.cardnetwrk}
    card = CardEnc.atmost(lits=lits, bound=a.K, top_id=w.nv, encoding=ENC[a.encoding])
    clauses = list(w.hard) + [list(c) for c in card.clauses]
    nv = max(w.nv, card.nv)
    out = HERE / (a.tag + ".cnf")
    with open(out, "w", encoding="ascii") as f:
        f.write("c G3.6 P2 decision CNF: hard part of %s + atmost(%d bits, K=%d)\n" % (tag_src, len(lits), a.K))
        f.write("p cnf %d %d\n" % (nv, len(clauses)))
        for cl in clauses:
            f.write(" ".join(map(str, cl)) + " 0\n")
    meta = {"tag": a.tag, "src_wcnf": src.name, "src_wcnf_sha256": hashlib.sha256(src.read_bytes()).hexdigest(),
            "K": a.K, "card_encoding": a.encoding, "n_card_clauses": len(card.clauses),
            "n_hard": len(w.hard), "n_clauses_total": len(clauses), "nv": nv,
            "cnf_sha256": hashlib.sha256(out.read_bytes()).hexdigest(),
            "endpoint_bits": "layer0 vars 1..512 + layer3 vars 1537..2048" if not tag_src.startswith("flat")
                             else "x vars 1..512 + y vars 513..1024",
            "seconds": round(time.time() - t0, 2)}
    (HERE / (a.tag + ".meta.json")).write_text(json.dumps(meta, indent=2), encoding="utf-8")
    print(json.dumps(meta, indent=2))


if __name__ == "__main__":
    main()
