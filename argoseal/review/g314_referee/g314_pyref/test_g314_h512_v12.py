#!/usr/bin/env python3
"""Stdlib-only tests for the independent G3.14 H512 v1.2 KAT."""
import copy
import hashlib
import hmac
import json
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import g314_h512_v12_ref as ref

class V12Tests(unittest.TestCase):
    def test_inputs_and_output_shapes(self):
        i = ref.inputs()
        self.assertEqual({k: len(v) for k, v in i.items()}, {"ss1":32,"ss2":32,"ctx":34,"nonce":24,"X":128})
        out = ref.derive_v12(**i)
        for k, v in out.items():
            self.assertEqual(len(v), ref.LENGTHS[k], k)
        self.assertEqual(out["K_raw"], i["ss1"] + i["ss2"])
        self.assertEqual(out["K_in"], i["X"][:64]); self.assertEqual(out["K_out"], i["X"][64:])
        self.assertEqual(bytes(a ^ b for a,b in zip(out["C"], out["Pad"])), i["X"])

    def test_only_kak_changed_and_truncation_contract(self):
        i = ref.inputs(); out = ref.derive_v12(**i)
        full = hmac.new(out["K_raw"], ref.LABELS["AK"] + i["ctx"], hashlib.sha512).digest()
        old = hmac.new(out["K_raw"], ref.V11_AK_LABEL + i["ctx"], hashlib.sha256).digest()
        self.assertEqual(out["K_ak"], full[:32]); self.assertNotEqual(out["K_ak"], full[32:]); self.assertNotEqual(out["K_ak"], old)
        # Independent literal recomputation of the four unchanged 512/1024-bit objects.
        self.assertEqual(out["K_pad"], hmac.new(out["K_raw"], ref.LABELS["PADKEY"]+i["ctx"], hashlib.sha512).digest())
        self.assertEqual(out["K_tag"], hmac.new(out["K_raw"], ref.LABELS["TAGKEY"]+i["ctx"], hashlib.sha512).digest())
        self.assertEqual(out["Pad"][:64], hmac.new(out["K_pad"], ref.LABELS["PAD"]+i["ctx"]+i["nonce"]+b"\0\0\0\0", hashlib.sha512).digest())
        self.assertEqual(out["Pad"][64:], hmac.new(out["K_pad"], ref.LABELS["PAD"]+i["ctx"]+i["nonce"]+b"\0\0\0\1", hashlib.sha512).digest())
        self.assertEqual(out["T"], hmac.new(out["K_tag"], ref.LABELS["TAG"]+i["ctx"]+i["nonce"]+out["C"], hashlib.sha512).digest())

    def test_fixed_json_matches_kat_and_verifies(self):
        doc = json.loads((HERE/"h512_kat_v12.json").read_text(encoding="utf-8"))
        self.assertEqual(doc, ref.kat())
        result = ref.verify_document(doc)
        self.assertTrue(result["ok"]); self.assertEqual(len(result["checked_fields"]), 9)
        self.assertTrue(result["K_ak_is_leftmost32_of_sha512"]); self.assertTrue(result["K_ak_differs_from_v11_hmac_sha256"])

    def test_tag_nonce_ciphertext_and_truncated_tag_rejected(self):
        i = ref.inputs(); o = ref.derive_v12(**i); t = o["T"]
        self.assertTrue(ref.verify_tag(o["K_tag"],i["ctx"],i["nonce"],o["C"],t))
        self.assertFalse(ref.verify_tag(o["K_tag"],i["ctx"],bytes([i["nonce"][0]^1])+i["nonce"][1:],o["C"],t))
        self.assertFalse(ref.verify_tag(o["K_tag"],i["ctx"],i["nonce"],bytes([o["C"][0]^1])+o["C"][1:],t))
        for bad in (t[:63], t[:32], b""):
            with self.assertRaises(ref.KATError): ref.verify_tag(o["K_tag"],i["ctx"],i["nonce"],o["C"],bad)
        with self.assertRaises(ref.KATError): ref.recover_X(i["ss1"],i["ss2"],i["ctx"],i["nonce"],bytes([o["C"][0]^1])+o["C"][1:],t)
        self.assertEqual(ref.recover_X(i["ss1"],i["ss2"],i["ctx"],i["nonce"],o["C"],t),i["X"])

    def test_bad_lengths_rejected(self):
        i = ref.inputs()
        for name in i:
            bad = dict(i); bad[name] = bad[name][:-1]
            with self.assertRaises(ref.KATError): ref.derive_v12(**bad)

    def test_selftest_and_document_tampering(self):
        self.assertTrue(ref.selftest()["ok"])
        doc = json.loads((HERE/"h512_kat_v12.json").read_text(encoding="utf-8"))
        for field in ("K_ak", "C", "T", "K_raw", "X"):
            bad = copy.deepcopy(doc)
            h = bad[field]["hex"]
            bad[field]["hex"] = ("00" if h[:2] != "00" else "01") + h[2:]
            with self.assertRaises(ref.KATError, msg=field): ref.verify_document(bad)

if __name__ == "__main__":
    unittest.main(verbosity=2)
