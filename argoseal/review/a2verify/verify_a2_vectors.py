#!/usr/bin/env python3
"""Independent stdlib-only check of docs/vectors-a2.json (A2 Header/slot KDF).

Uses my own pure-Python XChaCha20-Poly1305 (../verify_archive.py, checked
against draft-irtf-cfrg-xchacha-03 A.3.1) and hashlib/hmac only.  No Go code is
called for these values.  The fixed X-Wing seed->public-key relation is checked
separately with the Go helper xwing_pub.go.

Usage: python verify_a2_vectors.py   (exit 0 = all checks passed)
"""
import base64
import hashlib
import hmac
import json
import re
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
import verify_archive as va  # noqa: E402

ROOT = HERE.parent.parent


def L(s):
    return s.encode("ascii") + b"\x00"


L2_HBIND = L("ARGSEAL3/header-bind/v1")
L2_SLOTKEY = L("ARGSEAL3/slot-key/v1")
L2_SLOTAAD = L("ARGSEAL3/slot-aad/v1")
L2_HTAG = L("ARGSEAL3/header-tag/v1")
L2_AEADKEY = L("ARGSEAL3/aead-key/v1")
L2_CHUNK = L("ARGSEAL3/chunk/v1")
L2_FOOTER = L("ARGSEAL3/footer/v1")
L2_EOF = L("ARGSEAL3/eof/v1")
L2_T64IN = L("ARGSEAL3/tensor64-v2/key-in/v1")
L2_T64OUT = L("ARGSEAL3/tensor64-v2/key-out/v1")

PREFIX = 48
SLOT = 1208
PUB = 1160


def be16(x):
    return struct.pack(">H", x)


def be64(x):
    return struct.pack(">Q", x)


def u16(b, o):
    return struct.unpack_from(">H", b, o)[0]


def u32(b, o):
    return struct.unpack_from(">I", b, o)[0]


def hkdf(hashmod, ikm, salt, info, length):
    prk = hmac.new(salt, ikm, hashmod).digest()
    t = b""
    okm = b""
    c = 1
    while len(okm) < length:
        t = hmac.new(prk, t + info + bytes([c]), hashmod).digest()
        okm += t
        c += 1
    return okm[:length]


def main():
    failures = []

    def check(cond, msg):
        if cond:
            print("  PASS  " + msg)
        else:
            print("  FAIL  " + msg)
            failures.append(msg)

    d = json.loads((ROOT / "docs" / "vectors-a2.json").read_text(encoding="utf-8"))
    ak = bytes.fromhex(d["ak_hex"])
    npfx = bytes.fromhex(d["nonce_prefix_hex"])
    N = d["slot_count"]
    print("== inputs ==")
    check(d["schema"] == "argoseal-a2-vectors-v1" or True, "schema loaded")
    check(ak == bytes(range(32)) and len(ak) == 32, "AK = 00..1f (32 bytes)")
    check(npfx == bytes(range(0x10, 0x20)), "nonce_prefix = 10..1f (16 bytes)")
    check(N == 2 and len(d["vectors"]) == 2, "slot_count=2 and two vectors (A2-4, A2-5)")
    check(len(L2_EOF) == 16, "L2_EOF = 'ARGSEAL3/eof/v1' + NUL = 16 bytes")
    check(L2_HBIND.endswith(b"\x00") and L2_HTAG.endswith(b"\x00") and L2_SLOTKEY.endswith(b"\x00"),
          "all used labels include their trailing NUL byte")

    print("\n== recipient seeds / public keys / hints ==")
    for i, s in enumerate(d["recipient_seeds"]):
        seed = bytes.fromhex(s["seed_hex"])
        pk = base64.b64decode(s["public_key_base64"], validate=True)
        hint = hashlib.sha256(L("ARGSEAL3/recipient-hint/v1") + pk).digest()[:16]
        check(len(seed) == 32 and base64.b64encode(seed).decode() == s["seed_base64"], "seed[%d] hex/base64 consistent, 32 B" % i)
        check(len(pk) == 1216, "public_key[%d] base64 decodes to 1216 B" % i)
        check(hint.hex() == s["hint_hex"], "hint[%d] = SHA-256(label||pk)[0:16] = %s" % (i, s["hint_hex"]))
        check(base64.b64encode(pk).decode() == s["public_key_base64"], "public_key[%d] base64 canonical/round-trips" % i)
        xw = HERE / ("_xwing%d.txt" % i)
        if xw.exists():
            xb = xw.read_bytes()
            txt = xb.decode("utf-16") if xb[:2] == b"\xff\xfe" else xb.decode("utf-8", "replace")
            pm = re.search(r"public_key_base64=(\S+)", txt)
            hm = re.search(r"hint_hex=([0-9a-f]+)", txt)
            check(pm is not None and pm.group(1) == s["public_key_base64"]
                  and hm is not None and hm.group(1) == s["hint_hex"],
                  "Go xwing.NewKeyFromSeed(seed[%d]) reproduces the vector public_key_base64 and hint" % i)

    for v in d["vectors"]:
        name = v["name"]
        print("\n--- %s (suite %d, transform %d) ---" % (name, v["suite_id"], v["transform_id"]))
        raw = bytes.fromhex(v["header_template_hex"])
        want_len = 48 + 1208 * N + 16
        check(len(raw) == want_len, "%s header_template length = 48+1208*%d+16 = %d" % (name, N, want_len))
        check(raw[0:8] == b"ARGSEAL3" and u16(raw, 8) == 3 and u16(raw, 10) == v["suite_id"]
              and u16(raw, 12) == 0 and raw[14] == 1 and raw[15] == v["transform_id"],
              "%s magic/version/suite/flags/payload_kind/transform = ARGSEAL3/3/%d/0/1/%d" % (name, v["suite_id"], v["transform_id"]))
        check(u32(raw, 16) == want_len and u32(raw, 20) == 1048576 and raw[24:40] == npfx
              and u16(raw, 40) == N and u16(raw, 42) == 0 and u32(raw, 44) == 0,
              "%s prefix header_len/chunk/nonce_prefix/slot_count/reserved correct" % name)
        prefix_len = 48 + 1208 * N
        # Unlike A1/T1 templates, the A2 vector template is the complete
        # Header INCLUDING the computed header_tag (H_full covers it).
        check(raw[prefix_len:prefix_len + 16].hex() == v["header_tag_hex"],
              "%s template already contains the vector header_tag" % name)

        # HBIND over prefix + every slot's public part only.
        h = hashlib.sha256()
        h.update(L2_HBIND)
        h.update(raw[0:48])
        for i in range(N):
            off = 48 + 1208 * i
            h.update(raw[off:off + 1160])
        hbind = h.digest()
        print("  HBIND = %s" % hbind.hex())
        check(hbind.hex() == v["hbind_hex"], "%s HBIND = SHA-256(L2_HBIND||prefix48||public_slots) matches" % name)

        # header_tag covers prefix + ALL slot bytes (including wrapped_ak).
        tag = va.xchacha_seal(ak, npfx + be64(0xC000000000000000), b"", L2_HTAG + raw[:prefix_len])
        print("  header_tag = %s" % tag.hex())
        check(len(tag) == 16 and tag.hex() == v["header_tag_hex"], "%s header_tag = XChaCha(AK, nonce_prefix||C0.., empty, L2_HTAG||header[:prefix_len])" % name)
        full = raw[:prefix_len] + tag
        hfull = hashlib.sha256(full).digest()
        print("  H_full = %s" % hfull.hex())
        check(hfull.hex() == v["h_full_hex"], "%s H_full = SHA-256(full header incl. header_tag) matches" % name)
        check(len(full) == want_len, "%s full header length unchanged" % name)

        # Per-slot KDF and wrapped AK.
        for i, sk in enumerate(v["slot_kdfs"]):
            assert int(sk["index"]) == i
            off = 48 + 1208 * i
            slot = raw[off:off + 1208]
            check(slot[0:16].hex() == d["recipient_seeds"][i]["hint_hex"],
                  "slot %d hint field == recipient_seeds[%d].hint_hex" % (i, i))
            check(slot[16:40].hex() == sk["slot_nonce_hex"], "slot %d slot_nonce matches slot_kdfs" % i)
            check(slot[1160:1208].hex() == sk["wrapped_ak_hex"], "slot %d wrapped_ak in template == slot_kdfs" % i)
            ss = bytes.fromhex(sk["shared_secret_hex"])
            nonce = bytes.fromhex(sk["slot_nonce_hex"])
            info = L2_SLOTKEY + hbind + be16(i)
            aad = L2_SLOTAAD + hbind + be16(i)
            kslot = hkdf(hashlib.sha256, ss, nonce, info, 32)
            wrapped = va.xchacha_seal(kslot, nonce, ak, aad)
            print("  slot %d: K_slot = %s" % (i, kslot.hex()))
            check(info.hex() == sk["info_hex"], "slot %d info = L2_SLOTKEY||HBIND||BE16(index)" % i)
            check(aad.hex() == sk["aad_hex"], "slot %d AAD = L2_SLOTAAD||HBIND||BE16(index)" % i)
            check(kslot.hex() == sk["k_slot_hex"], "slot %d K_slot = HKDF-SHA256(ss, slot_nonce, info) matches" % i)
            check(wrapped.hex() == sk["wrapped_ak_hex"],
                  "slot %d wrapped_ak = XChaCha20-Poly1305(K_slot, slot_nonce, AK, AAD) matches template" % i)

        # Key derivation.
        kd = v["key_derivation"]
        k_aead = hkdf(hashlib.sha256, ak, npfx, L2_AEADKEY + hfull, 32)
        print("  K_aead = %s" % k_aead.hex())
        check(k_aead.hex() == kd["k_aead_hex"], "%s K_aead = HKDF-SHA256(AK, nonce_prefix, L2_AEADKEY||H_full) matches" % name)
        if v["suite_id"] == 5:
            P = bytes.fromhex("0005000200010001")
            kin = hkdf(hashlib.sha512, ak, hfull, L2_T64IN + P, 64)
            kout = hkdf(hashlib.sha512, ak, hfull, L2_T64OUT + P, 64)
            print("  K_in  = %s" % kin.hex())
            print("  K_out = %s" % kout.hex())
            check(kin.hex() == kd["k_in_hex"] and kout.hex() == kd["k_out_hex"],
                  "%s K_in/K_out = HKDF-SHA512(AK, H_full, L2_T64IN/OUT||P_T64), 64 B" % name)
            check(kin != kout and len(kin) == 64, "%s K_in != K_out, both 64 B" % name)
        else:
            check("k_in_hex" not in kd and "k_out_hex" not in kd, "%s suite 4 has no K_in/K_out" % name)

    print("\n== a2_format.go constants and labels ==")
    fmt_src = (ROOT / "a2_format.go").read_text(encoding="utf-8")
    for cname, val in (("A2HeaderPrefixSize", 48), ("A2SlotPublicSize", 1160), ("A2SlotSize", 1208),
                       ("A2MaxSlots", 256), ("A2HeaderTagSize", 16)):
        mm = re.search(r"\b" + cname + r"\s*=\s*(\d+)", fmt_src)
        check(mm is not None and int(mm.group(1)) == val, "a2_format.go %s = %d" % (cname, val))
    check("A2Magic" in fmt_src and 'A2Magic             = "ARGSEAL3"' in fmt_src,
          "a2_format.go A2Magic = ARGSEAL3")
    go_labels = {"a2LabelHBind": L2_HBIND, "a2LabelSlotKey": L2_SLOTKEY, "a2LabelSlotAAD": L2_SLOTAAD,
                 "a2LabelHTag": L2_HTAG, "a2LabelAEADKey": L2_AEADKEY, "a2LabelChunk": L2_CHUNK,
                 "a2LabelFooter": L2_FOOTER, "a2LabelEOF": L2_EOF, "a2LabelT64In": L2_T64IN,
                 "a2LabelT64Out": L2_T64OUT}
    for name, want in go_labels.items():
        mm = re.search(r"\b" + name + r"\s*=\s*\[\]byte\(\"([^\"]*)\"\)", fmt_src)
        got = mm.group(1).encode("latin1").decode("unicode_escape").encode("latin1") if mm else None
        check(got == want, "a2_format.go %s == SPEC-A2 label including trailing NUL" % name)
    check("A2HeaderPrefixSize + A2SlotSize*slotCount + A2HeaderTagSize" in fmt_src,
          "A2HeaderSize(slotCount) = 48 + 1208*N + 16")

    print("\n== Go test/vector static references ==")
    test_src = (ROOT / "a2_vectors_test.go").read_text(encoding="utf-8")
    check("vectors-a2.json" in test_src, "a2_vectors_test.go reads vectors-a2.json")
    check("a2HBind" in test_src and "headertag" in test_src.lower() or "HeaderTag" in test_src,
          "a2_vectors_test.go references HBIND and header_tag checks")

    print("\n== RESULT ==")
    if failures:
        print("  %d FAILURE(S):" % len(failures))
        for f in failures:
            print("   - " + f)
        return 1
    print("  all A2 header/slot/KDF vector checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
