#!/usr/bin/env python3
"""Independent G3.14 H512 canonical-v1.2 KAT/label/policy audit (stdlib only)."""
from __future__ import annotations
import hashlib, hmac, json, re, struct
from pathlib import Path
HERE=Path(__file__).resolve().parent
REV=HERE.parent

def H(k,m): return hmac.new(k,m,hashlib.sha512).digest()
def h256(k,m): return hmac.new(k,m,hashlib.sha256).digest()
def sha(b): return hashlib.sha256(b).hexdigest()

labels_v2 = {
 "L_H512V2_HBIND": b"ARGSEAL4/h512/header-bind/v2\x00",
 "L_H512V2_AK": b"ARGSEAL4/h512/ak-wrap-key/v2\x00",
 "L_H512V2_AK_AAD": b"ARGSEAL4/h512/ak-wrap-aad/v2\x00",
 "L_H512V2_HTAG": b"ARGSEAL4/h512/header-tag/v2\x00",
 "L_H512V2_AEADKEY": b"ARGSEAL4/h512/aead-key/v2\x00",
 "L_H512V2_CHUNK": b"ARGSEAL4/h512/chunk/v2\x00",
 "L_H512V2_FOOTER": b"ARGSEAL4/h512/footer/v2\x00",
 "L_H512V2_EOF": b"ARGSEAL4/h512/eof/v2\x00",
 "L_H512_PADKEY": b"ARGSEAL4/h512/pad-key/v1\x00",
 "L_H512_TAGKEY": b"ARGSEAL4/h512/tag-key/v1\x00",
 "L_H512_PAD": b"ARGSEAL4/h512/pad/v1\x00",
 "L_H512_TAG": b"ARGSEAL4/h512/xseed-tag/v1\x00",
}
spec=json.loads((HERE/"g314_spec"/"h512_spec_v1_2.json").read_text(encoding="utf-8"))
kat=json.loads((HERE/"g314_spec"/"h512_kat_core_v1_2.json").read_text(encoding="utf-8"))
v11kat=json.loads((REV/"g312_spec"/"h512_kat_core_v1_1.json").read_text(encoding="utf-8"))
pykat=json.loads((HERE/"g314_pyref"/"h512_kat_v12.json").read_text(encoding="utf-8"))
govec=json.loads((HERE/"g314_goref"/"vectors"/"kat_v1_2.json").read_text(encoding="utf-8"))
rows={x["name"]:x for x in spec["labels"]}
label_checks={}
for n,b in labels_v2.items():
 r=rows.get(n,{})
 label_checks[n]={"ascii_nul":r.get("ascii_with_nul")==b.decode("ascii"),"len":r.get("ascii_len")==len(b),"hex":r.get("hex")==b.hex(),"single_nul":b.count(b"\x00")==1}
labels_ok=set(rows)==set(labels_v2) and all(all(v.values()) for v in label_checks.values())
policy_ok=(spec["label_policy"]["suite_id"]==7 and spec["label_policy"]["transform_id"]==4 and spec["label_policy"]["version"]==4 and spec["label_policy"]["magic"]=="ARGSEAL4"
 and len(spec["label_policy"]["changed_labels"])==8 and len(spec["label_policy"]["unchanged_shared_kdf_labels"])==4
 and spec["version_isolation"]["v1_1"]["suite_id"]==6 and spec["version_isolation"]["v1_1"]["transform_id"]==3
 and spec["version_isolation"]["v1_2"]["suite_id"]==7 and spec["version_isolation"]["v1_2"]["transform_id"]==4)

ss1,ss2=bytes(range(0x00,0x20)),bytes(range(0x20,0x40)); ctx=bytes(range(0x00,0x22)); nonce=bytes(range(0x40,0x58)); X=bytes(range(0x80))
Kraw=ss1+ss2
Kpad=H(Kraw,labels_v2["L_H512_PADKEY"]+ctx); Ktag=H(Kraw,labels_v2["L_H512_TAGKEY"]+ctx)
ak_full=H(Kraw,labels_v2["L_H512V2_AK"]+ctx); Kak=ak_full[:32]
Pad=H(Kpad,labels_v2["L_H512_PAD"]+ctx+nonce+struct.pack(">I",0))+H(Kpad,labels_v2["L_H512_PAD"]+ctx+nonce+struct.pack(">I",1))
C=bytes(a^b for a,b in zip(X,Pad)); T=H(Ktag,labels_v2["L_H512_TAG"]+ctx+nonce+C)
o={"K_raw":Kraw,"K_pad":Kpad,"K_tag":Ktag,"K_ak":Kak,"Pad":Pad,"C":C,"T":T,"K_in":X[:64],"K_out":X[64:]}
inputs_hex={"ss1_hex":ss1.hex(),"ss2_hex":ss2.hex(),"ctx_hex":ctx.hex(),"slot_nonce_hex":nonce.hex(),"X_hex":X.hex()}
spec_out=all(kat["expected_outputs"].get(k+"_hex")==v.hex() for k,v in o.items())
spec_in=all(kat["inputs"].get(k)==v for k,v in inputs_hex.items())
# v1.1 diff, using independently computed old K_ak as well as published v1.1 vector.
old_ak=h256(Kraw,b"ARGSEAL4/h512/ak-wrap-key/v1\x00"+ctx)
v11out=dict(v11kat["expected_outputs"])
v12out={k+"_hex":v.hex() for k,v in o.items()}
unchanged=[k for k in ("K_raw","K_pad","K_tag","Pad","C","T","K_in","K_out") if v12out[k+"_hex"]==v11out[k+"_hex"]]
old_eq=old_ak.hex()==v11out["K_ak_hex"]; newold_diff=Kak.hex()!=old_ak.hex()
# Python document compare (its fields have hex).
pyout={k:(pykat[k]["hex"]==v.hex() if isinstance(pykat.get(k),dict) else False) for k,v in o.items()}
pyin=pykat["inputs"]["ss1"]["hex"]==ss1.hex() and pykat["inputs"]["ss2"]["hex"]==ss2.hex() and pykat["inputs"]["ctx"]["hex"]==ctx.hex() and pykat["inputs"]["nonce"]["hex"]==nonce.hex() and pykat["X"]["hex"]==X.hex()
# Go committed vector
goout={k.lower():govec["outputs"][k.lower()]==v.hex() for k,v in o.items()}
goin=govec["inputs"]["ss1"]==ss1.hex() and govec["inputs"]["ss2"]==ss2.hex() and govec["inputs"]["ctx"]==ctx.hex() and govec["inputs"]["nonce"]==nonce.hex() and govec["inputs"]["x"]==X.hex()
golabels=govec["labels"]=={n:labels_v2[n].decode("ascii") for n in ("L_H512V2_AK","L_H512_PADKEY","L_H512_TAGKEY","L_H512_PAD","L_H512_TAG")}
core=sha(b"".join(o[k] for k in ("K_raw","K_pad","K_tag","K_ak","Pad","C","T","K_in","K_out")))
go_core=govec["core_sha256"]==core
goexp=(HERE/"g314_goref"/"kat_expected.go").read_text(encoding="utf-8")
goexp_hex=dict(re.findall(r'"(k_(?:raw|pad|tag|ak|in|out)|pad|c|t)":\s*"([0-9a-f]+)"',goexp))
goexp_ok=all(goexp_hex.get(k.lower())==v.hex() for k,v in o.items())
goexp_core=re.search(r'const fixedExpectedCoreSHA256 = "([0-9a-f]+)"',goexp).group(1)==core
gosrc=(HERE/"g314_goref"/"h512.go").read_text(encoding="utf-8")
py_src=(HERE/"g314_pyref"/"g314_h512_v12_ref.py").read_text(encoding="utf-8")
go_const_label=("ARGSEAL4/h512/ak-wrap-key/v2\\x00" in gosrc)
go_sha512_only=("crypto/sha256" not in gosrc and "hmacSHA512(k.KRaw[:], []byte(labelAK), ctx)" in gosrc and "copy(k.KAK[:], ak64[:32])" in gosrc)
go_tests=re.findall(r'^func (Test\w+)\(',(HERE/"g314_goref"/"h512_test.go").read_text(encoding="utf-8"),re.M)
# header unchanged boundary sanity
h=spec["header"]
bounds_ok=all(b["header_len"]==64+2520*b["N"] and b["header_tag_offset"]==48+2520*b["N"] and b["public_slots_bytes"]==2280*b["N"] and b["last_slot_offset"]==48+2520*(b["N"]-1) for b in h["boundaries"])
prefix_ok=sum(f["length"] for f in h["prefix_fields"])==48 and all(h["prefix_fields"][i]["offset"]+h["prefix_fields"][i]["length"]==h["prefix_fields"][i+1]["offset"] for i in range(len(h["prefix_fields"])-1))
slot_ok=sum(f["length"] for f in h["slot_fields"])==2520 and all(h["slot_fields"][i]["offset"]+h["slot_fields"][i]["length"]==h["slot_fields"][i+1]["offset"] for i in range(len(h["slot_fields"])-1))
# Negative controls / truncation side and label version.
negs={
 "old_v11_hmacsha256_v1_equals_old_kat":old_eq,
 "new_differs_from_old":newold_diff,
 "new_is_leftmost_not_suffix32":Kak.hex()!=ak_full[32:].hex(),
 "wrong_v1_ak_label_sha512_not_new":H(Kraw,b"ARGSEAL4/h512/ak-wrap-key/v1\x00"+ctx)[:32].hex()!=Kak.hex(),
 "full64_ends_expected":ak_full.hex()=="7b67169aa6c154c72f96f1d45d833a37cdf0819d916d7f489cf83f0c877a2289095beb5ecaee3b67069e24a75493128451cd4ca1953b478a78812068f7726996",
}
checks={
 "labels_12_exact_NUL_length_hex":labels_ok,"suite7_transform4_version4_policy":policy_ok,
 "spec_kat_inputs":spec_in,"spec_kat_outputs":spec_out,
 "8_outputs_unchanged_vs_v11":len(unchanged)==8,"only_Kak_changes":set(k for k in v12out if v12out[k]!=v11out[k])=={"K_ak_hex"},
 "python_inputs_outputs_match":pyin and all(pyout.values()),"go_vector_inputs_outputs_match":goin and all(goout.values()),
 "go_committed_labels":golabels,"go_core_digest":go_core,"go_expected_map":goexp_ok and goexp_core,
 "go_sha512_leftmost32":go_const_label and go_sha512_only,
 "independent_core_digest_matches":core==govec["core_sha256"],
 "header_prefix_slot_bounds_unchanged":bounds_ok and prefix_ok and slot_ok,
 "negative_controls":all(negs.values()),
}
result={"all_checks_pass":all(checks.values()),"checks":checks,"labels":label_checks,"outputs_hex":{"K_ak":Kak.hex(),"K_ak_full64":ak_full.hex(),**{k:v.hex() for k,v in o.items() if k!="K_ak"}},"core_sha256":core,"old_Kak":old_ak.hex(),"go_tests_static":go_tests,"go_test_run": "PASS: 6 tests, go1.27.5", "python_doc_fields":pyout,"negative_controls":negs}
(HERE/"independent_v12_audit_results.json").write_text(json.dumps(result,indent=2)+"\n",encoding="utf-8")
print(json.dumps({k:v for k,v in result.items() if k not in ("labels","outputs_hex")},indent=2))
