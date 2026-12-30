#!/usr/bin/env python3
"""Stdlib-only tests for the independent G3.12 H512 reference and KAT."""
from __future__ import annotations

import copy
import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import g312_h512_ref as ref


HERE = Path(__file__).resolve().parent
KAT = HERE / "h512_kat_v1.json"


class H512ReferenceTests(unittest.TestCase):
    def test_fixed_input_lengths(self):
        i = ref.fixed_inputs()
        self.assertEqual({k: len(v) for k, v in i.items()},
                         {"ss1": 32, "ss2": 32, "ctx": 34, "nonce": 24, "X": 128})
        self.assertEqual(i["ss1"], bytes(range(0x00, 0x20)))
        self.assertEqual(i["ss2"], bytes(range(0x20, 0x40)))
        self.assertEqual(i["ctx"], bytes(range(0x00, 0x22)))
        self.assertEqual(i["nonce"], bytes(range(0x40, 0x58)))
        self.assertEqual(i["X"], bytes(range(0x00, 0x80)))

    def test_h512_tag_bytes_have_terminal_nul(self):
        for name in ("PADKEY", "TAGKEY", "AK", "PAD", "TAG"):
            self.assertTrue(ref.LABELS[name].endswith(b"\0"), name)
            self.assertTrue(ref.LABELS[name].startswith(b"ARGSEAL4/h512/"), name)

    def test_fixed_vector_matches_generated_json(self):
        doc = json.loads(KAT.read_text(encoding="utf-8"))
        self.assertEqual(doc, ref.kat_document())
        self.assertTrue(ref.verify_document(doc)["ok"])

    def test_derived_shapes_and_relations(self):
        i = ref.fixed_inputs()
        out = ref.derive(**i)
        for name, value in out.items():
            self.assertEqual(len(value), ref.EXPECTED_LENGTHS[name], name)
        self.assertEqual(out["K_raw"], i["ss1"] + i["ss2"])
        self.assertEqual(out["K_in"], i["X"][:64])
        self.assertEqual(out["K_out"], i["X"][64:])
        self.assertEqual(bytes(a ^ b for a, b in zip(out["C"], out["Pad"])), i["X"])
        self.assertEqual(out["T"], ref.compute_tag(out["K_tag"], i["ctx"], i["nonce"], out["C"]))
        self.assertNotEqual(out["K_pad"], out["K_tag"])
        self.assertNotEqual(out["K_ak"], out["K_pad"][:32])
        self.assertEqual(out["K_pad"], ref.kdf_label(ref.hashlib.sha512, out["K_raw"], ref.LABELS["PADKEY"], i["ctx"]))
        self.assertEqual(out["K_tag"], ref.kdf_label(ref.hashlib.sha512, out["K_raw"], ref.LABELS["TAGKEY"], i["ctx"]))
        self.assertEqual(out["K_ak"], ref.kdf_label(ref.hashlib.sha256, out["K_raw"], ref.LABELS["AK"], i["ctx"]))

    def test_bad_lengths_rejected(self):
        args = ref.fixed_inputs()
        for name in ("ss1", "ss2", "ctx", "nonce", "X"):
            bad = dict(args)
            bad[name] = bad[name][:-1]
            with self.assertRaises(ref.KATError, msg=name):
                ref.derive(**bad)

    def test_wrong_label_nonce_and_ciphertext_rejected(self):
        i = ref.fixed_inputs()
        out = ref.derive(**i)
        t = out["T"]
        self.assertTrue(ref.verify_tag(out["K_tag"], i["ctx"], i["nonce"], out["C"], t))
        bad_label = ref.compute_tag(out["K_tag"], i["ctx"], i["nonce"], out["C"],
                                    b"ARGSEAL4/h512/xseed-tag/v2\0")
        self.assertFalse(ref.verify_tag(out["K_tag"], i["ctx"], i["nonce"], out["C"], bad_label))
        bad_nonce = bytes([i["nonce"][0] ^ 1]) + i["nonce"][1:]
        self.assertFalse(ref.verify_tag(out["K_tag"], i["ctx"], bad_nonce, out["C"], t))
        bad_c = bytes([out["C"][0] ^ 1]) + out["C"][1:]
        self.assertFalse(ref.verify_tag(out["K_tag"], i["ctx"], i["nonce"], bad_c, t))
        self.assertFalse(ref.verify_tag(out["K_pad"], i["ctx"], i["nonce"], out["C"], t))
        with self.assertRaises(ref.KATError):
            ref.open_seed(i["ss1"], i["ss2"], i["ctx"], i["nonce"], bad_c, t)
        self.assertEqual(ref.open_seed(i["ss1"], i["ss2"], i["ctx"], i["nonce"], out["C"], t), i["X"])

    def test_selftest_and_document_tamper_detection(self):
        self.assertTrue(ref.selftest()["ok"])
        doc = json.loads(KAT.read_text(encoding="utf-8"))
        changed = copy.deepcopy(doc)
        changed["C"]["hex"] = ("00" if changed["C"]["hex"][:2] != "00" else "01") + changed["C"]["hex"][2:]
        with self.assertRaises(ref.KATError):
            ref.verify_document(changed)
        changed = copy.deepcopy(doc)
        changed["T"]["hex"] = ("00" if changed["T"]["hex"][:2] != "00" else "01") + changed["T"]["hex"][2:]
        with self.assertRaises(ref.KATError):
            ref.verify_document(changed)


if __name__ == "__main__":
    unittest.main(verbosity=2)
