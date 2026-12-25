p='master_benders.py'
s=open(p,encoding='utf-8').read()
s=s.replace('''    h.addConstr(sum(cell[0]) + sum(cell[3]) >= 20)
    h.addConstr(sum(cell[0]) + sum(cell[3]) <= 31)
    return h, cell, z''','''    h.addConstr(sum(cell[0]) + sum(cell[3]) >= 20)
    # Even-parity fact (G3.6 P5): every codeword of C_bit has even total bit
    # weight because all 512 columns of Lambda have odd bit weight.  Hence
    # wt_bit(x)+wt_bit(Lambda x) <= 31 is equivalent to <= 30.
    h.addConstr(sum(cell[0]) + sum(cell[3]) <= 30)
    return h, cell, z''')
s=s.replace('''    ap.add_argument("--no-sym-cuts", action="store_true")
    a = ap.parse_args()''','''    ap.add_argument("--no-sym-cuts", action="store_true")
    ap.add_argument("--sym-max", type=int, default=64,
                    help="at most this many distinct translation-image cuts per iteration")
    a = ap.parse_args()''')
s=s.replace('''        if not a.no_sym_cuts:
            for p in TRANSLATIONS[1:]:
                if add_cut_raw(translate_set(S, p), translate_set(U, p), kind + "_sym"):
                    added += 1
        return added''','''        if not a.no_sym_cuts:
            for p in TRANSLATIONS[1:]:
                if added >= a.sym_max:
                    break
                if add_cut_raw(translate_set(S, p), translate_set(U, p), kind + "_sym"):
                    added += 1
        return added''')
s=s.replace('w, bx, ex = oracle.min_weight(basis, stop_at=31)','w, bx, ex = oracle.min_weight(basis, stop_at=30)')
s=s.replace('if w <= 31:\n                ym','if w <= 30:\n                ym')
s=s.replace('"minutes": a.minutes, "dmax": a.dmax, "oracle_crosscheck": oracle.crosscheck,','"minutes": a.minutes, "dmax": a.dmax, "oracle_crosscheck": oracle.crosscheck,\n         "K_cap": 30, "parity_even": True, "sym_max": a.sym_max,')
open(p,'w',encoding='utf-8',newline='\n').write(s)
print('patched')
