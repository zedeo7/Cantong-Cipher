p='master_benders.py'
s=open(p,encoding='utf-8').read()
s=s.replace('''    ap.add_argument("--sym-max", type=int, default=64,
                    help="at most this many distinct translation-image cuts per iteration")
    a = ap.parse_args()''','''    ap.add_argument("--sym-max", type=int, default=64,
                    help="at most this many distinct translation-image cuts per iteration")
    ap.add_argument("--seed", type=int, default=None,
                    help="optional random tie-break of the master objective (diversifies runs)")
    a = ap.parse_args()''')
s=s.replace('''    oracle = Oracle()
    h, cell, z = build_master_real()
    print("master vars", h.getNumCol(), "rows", h.getNumRow(), flush=True)''','''    oracle = Oracle()
    h, cell, z = build_master_real()
    if a.seed is not None:
        import random
        rng = random.Random(a.seed)
        for layer in (0, 3):
            for p_ in range(64):
                h.changeColCost(cell[layer][p_].index,
                                100 + rng.randint(0, 40))
    print("master vars", h.getNumCol(), "rows", h.getNumRow(),
          "seed", a.seed, flush=True)''')
s=s.replace('"K_cap": 30, "parity_even": True, "sym_max": a.sym_max,','"K_cap": 30, "parity_even": True, "sym_max": a.sym_max, "seed": a.seed,')
open(p,'w',encoding='utf-8',newline='\n').write(s)
print('ok')
