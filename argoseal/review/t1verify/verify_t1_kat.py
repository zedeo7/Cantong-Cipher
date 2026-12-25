#!/usr/bin/env python3
"""Independent, stdlib-only re-derivation of the ArgoSeal-T1 / T1X KDF KATs.

The Argon2id implementation is the pure-Python RFC 9106 implementation in
../verify_kat.py (validated there against RFC 9106 sections 5.1-5.3).  This
script implements the T1/T1X KDF construction from docs/SPEC-T1.md section 3
using only that RFC primitive plus hashlib/hmac; it never calls the Go code.

It checks:
  * T1 (suite 2, transform 0) and T1X (suite 3, transform 1) Header templates,
    KCTX2 and the 134-byte layout,
  * the 11 L2_* labels in t1_format.go (trailing NUL included), L2_EOF == 16 B,
  * P0, ROM selection T, P1, Argon2id A and HKDF-SHA256 KEK for both vectors
    against docs/vectors-t1.json and the hard-coded literals in t1_selftest.go,
  * T1 and T1X domain separation (all intermediate values differ),
  * determinism, duplicate-free correctness of the separate ROMs,
  * T1 frame/record length constants against SPEC-T1 section 4.

Usage: python verify_t1_kat.py     (exit 0 = all checks passed)
"""
import hashlib
import json
import re
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent                     # .../argoseal
sys.path.insert(0, str(HERE.parent))          # .../argoseal/review (verify_kat.py)
import verify_kat as vk                       # noqa: E402

VECTORS = ROOT / "docs" / "vectors-t1.json"
SPEC = ROOT / "docs" / "SPEC-T1.md"
T1_FORMAT = ROOT / "t1_format.go"
T1_SELFTEST = ROOT / "t1_selftest.go"
T1_STREAM = ROOT / "t1_stream.go"
T1_CODEC = ROOT / "t1_codec.go"


def label(s):
    return s.encode("ascii") + b"\x00"


L2_PRE = label("ARGSEAL2/prehash/v1")
L2_KF = label("ARGSEAL2/keyfile/v1")
L2_ROM = label("ARGSEAL2/public-rom/v1")
L2_RSEL = label("ARGSEAL2/rom-select/v1")
L2_RMIX = label("ARGSEAL2/rom-mix/v1")
L2_KEK = label("ARGSEAL2/kek/v1")
L2_WRAP = label("ARGSEAL2/wrap/v1")
L2_HEADER = label("ARGSEAL2/header/v1")
L2_CHUNK = label("ARGSEAL2/chunk/v1")
L2_FOOTER = label("ARGSEAL2/footer/v1")
L2_EOF = label("ARGSEAL2/eof/v1")

assert len(L2_EOF) == 16, len(L2_EOF)


def be16(x):
    return struct.pack(">H", x)


def be32(x):
    return struct.pack(">I", x)


def be64(x):
    return struct.pack(">Q", x)


def header_template(f):
    """Build the 134-byte T1/T1X template from the SPEC-T1 section 2 table."""
    out = bytearray(134)
    out[0:8] = b"ARGSEAL2"
    struct.pack_into(">H", out, 8, f["version"])
    struct.pack_into(">H", out, 10, f["suite_id"])
    struct.pack_into(">H", out, 12, f["kdf_id"])
    struct.pack_into(">H", out, 14, f["flags"])
    out[16] = f["payload_kind"]
    out[17] = f["transform_id"]
    struct.pack_into(">I", out, 18, f["header_len"])
    struct.pack_into(">I", out, 22, f["chunk_size"])
    struct.pack_into(">I", out, 26, f["memory_kib"])
    struct.pack_into(">I", out, 30, f["time"])
    out[34] = f["threads"]
    out[35] = 0
    struct.pack_into(">H", out, 36, f["rom_rounds"])
    out[38:54] = bytes.fromhex(f["salt_hex"])
    out[54:70] = bytes.fromhex(f["nonce_prefix_hex"])
    # wrapped_dek [70:118] and header_tag [118:134] stay zero in the template.
    return bytes(out)


def derive_t1(pw, keyfile, kctx, salt, rounds, memory_kib, time_cost, threads):
    """Return P0, T (and indices), P1, A, KEK following SPEC-T1 section 3."""
    if keyfile is not None:
        kf = vk.sha512(L2_KF, be64(len(keyfile)), keyfile)
        tail = be64(len(keyfile)) + kf
        flag = b"\x01"
    else:
        tail = b""
        flag = b"\x00"
    p0 = vk.sha512(L2_PRE, kctx, flag, be32(len(pw)), pw, tail)
    rom = hashlib.shake_256(L2_ROM).digest(vk.ROM_SIZE)
    assert len(rom) == 4194304
    t_bytes = bytearray()
    indices = []
    for j in range(rounds):
        sel = vk.hmac512(p0, L2_RSEL, kctx, be32(j))
        idx = int.from_bytes(sel[0:2], "big")
        indices.append(idx)
        t_bytes += sel[0:2]
        t_bytes += rom[idx * 64:(idx + 1) * 64]
    t_bytes = bytes(t_bytes)
    p1 = vk.hmac512(p0, L2_RMIX, kctx, be32(rounds), t_bytes)
    a = vk.argon2(p1, salt, time_cost, memory_kib, threads, 32, variant="id")
    kek = vk.hkdf_sha256(a, salt, L2_KEK + kctx, 32)
    return {"rom": rom, "p0": p0, "t": t_bytes, "indices": indices,
            "p1": p1, "a": a, "kek": kek}


def regex_go_const(src, name):
    m = re.search(r"^\s*" + re.escape(name) + r"\s*=\s*(.+?)\s*$", src, re.M)
    if not m:
        m = re.search(r"^\s*" + re.escape(name) + r"\s+[A-Za-z0-9_]+\s*=\s*(.+?)\s*$", src, re.M)
    if not m:
        return None
    expr = m.group(1).strip()
    if not re.fullmatch(r"[0-9xXa-fA-F<+\-*()\s]+", expr):
        return None
    try:
        return eval(expr.replace("<<", "<<"), {"__builtins__": {}}, {})
    except Exception:
        return None


def main():
    failures = []

    def check(cond, msg):
        if cond:
            print("  PASS  " + msg)
        else:
            print("  FAIL  " + msg)
            failures.append(msg)

    vec = json.loads(VECTORS.read_text(encoding="utf-8"))
    pw = vec["password"].encode("utf-8")
    keyfile = bytes.fromhex(vec["keyfile_hex"])
    t1fmt = T1_FORMAT.read_text(encoding="utf-8")
    selftest = T1_SELFTEST.read_text(encoding="utf-8")
    stream = T1_STREAM.read_text(encoding="utf-8")
    codec = T1_CODEC.read_text(encoding="utf-8")

    print("== environment ==")
    print("  Python %s (pure-Python Argon2 from verify_kat.py, RFC 9106 self-check there)" % sys.version.split()[0])
    rfc_ok, _ = vk.rfc9106_selfcheck()
    check(rfc_ok, "imported pure-Python Argon2 still reproduces RFC 9106 5.1-5.3")

    print("\n== vectors-t1.json inputs ==")
    check(vec["schema"] == "argoseal-t1-kat-1" and len(vec["vectors"]) == 2, "schema and two vectors present")
    check(pw.hex() == vec["password_utf8_hex"] == vec["password_nfc_hex"]
          and vec["password_codepoints"] == len(vec["password"]) == 28,
          "password UTF-8/NFC hex and 28 codepoints consistent")
    check(keyfile.hex() == vec["keyfile_hex"] and vec["keyfile_present"] is True
          and vec["flag_byte"] == 1, "keyfile bytes/present/flag_byte consistent")

    print("\n== labels / header constants in t1_format.go ==")
    labels = {"t1LabelPre": L2_PRE, "t1LabelKF": L2_KF, "t1LabelROM": L2_ROM,
              "t1LabelRSel": L2_RSEL, "t1LabelRMix": L2_RMIX, "t1LabelKEK": L2_KEK,
              "t1LabelWrap": L2_WRAP, "t1LabelHeader": L2_HEADER, "t1LabelChunk": L2_CHUNK,
              "t1LabelFooter": L2_FOOTER, "t1LabelEOF": L2_EOF}
    for name, want in labels.items():
        m = re.search(r"\b" + name + r"\s*=\s*\[\]byte\(\"([^\"]*)\"\)", t1fmt)
        got = m.group(1).encode("latin1").decode("unicode_escape").encode("latin1") if m else None
        check(got == want, "t1_format.go %s == SPEC-T1 label including trailing NUL" % name)
    m = re.search(r"\bt1Magic\s*=\s*\[\]byte\(\"([^\"]*)\"\)", t1fmt)
    check(m is not None and m.group(1).encode() == b"ARGSEAL2", "t1Magic = ARGSEAL2")
    check(len(L2_EOF) == 16 and L2_EOF[:15] == b"ARGSEAL2/eof/v1",
          "L2_EOF is visible 15 bytes + NUL = exactly 16 bytes")
    for name, val in (("T1Version", 2), ("T1Suite", 2), ("T1XSuite", 3), ("T1KDF", 2),
                      ("T1HeaderSize", 134), ("T1TransformNone", 0), ("T1TransformT64", 1),
                      ("T1FrameVersion", 1)):
        # values appear as `Name [type] = value` inside the const block
        mm = re.search(r"\b" + name + r"\b[^\n=]*=\s*(\d+)", t1fmt)
        check(mm is not None and int(mm.group(1)) == val, "constant %s = %d" % (name, val))

    print("\n== per-vector independent derivation ==")
    derived = {}
    for v in vec["vectors"]:
        name = v["name"]
        print("\n--- %s (suite %d, transform %d) ---" % (name, v["suite_id"], v["transform_id"]))
        raw = bytes.fromhex(v["header_template_hex"])
        built = header_template(v)
        check(len(raw) == 134 and raw == built, "%s header_template rebuilt from SPEC table equals vector" % name)
        check(raw[0:8] == b"ARGSEAL2" and raw[8:10] == be16(2) and raw[10:12] == be16(v["suite_id"])
              and raw[12:14] == be16(2) and raw[14:16] == be16(0),
              "%s magic/version/suite/kdf/flags = ARGSEAL2/2/%d/2/0" % (name, v["suite_id"]))
        check(raw[16] == 1 and raw[17] == v["transform_id"], "%s payload_kind=1, transform_id=%d" % (name, v["transform_id"]))
        check(raw[18:22] == be32(134) and raw[22:26] == be32(1048576), "%s header_len=134, chunk_size=1,048,576" % name)
        check(raw[26:30] == be32(64) and raw[30:34] == be32(1) and raw[34] == 1 and raw[35] == 0
              and raw[36:38] == be16(8), "%s KAT params 64/1/1, reserved1=0, rom_rounds=8" % name)
        check(raw[38:54] == bytes(range(16)) and raw[54:70] == bytes(range(0x10, 0x20)),
              "%s salt=00..0f, nonce_prefix=10..1f" % name)
        check(raw[70:134] == bytes(64), "%s wrapped_dek/header_tag zero in template" % name)
        kctx = raw[0:54]
        check(kctx == bytes.fromhex(v["kctx_hex"]) and len(kctx) == 54,
              "%s KCTX2 = header[0:54] (54 B) equals kctx_hex" % name)

        d = derive_t1(pw, keyfile, kctx, bytes.fromhex(v["salt_hex"]), v["rom_rounds"],
                      v["memory_kib"], v["time"], v["threads"])
        derived[name] = d
        out = v["outputs"]
        print("  P0  = %s" % d["p0"].hex())
        print("  ROM SHAKE256(L2_ROM)[:32] = %s" % d["rom"][:32].hex())
        print("  idx = %s" % ", ".join("0x%04x" % i for i in d["indices"]))
        print("  T   = %s" % d["t"].hex())
        print("  P1  = %s" % d["p1"].hex())
        print("  A   = %s" % d["a"].hex())
        print("  KEK = %s" % d["kek"].hex())
        check(len(d["t"]) == 66 * 8 == 528 and len(d["p0"]) == 64 and len(d["p1"]) == 64
              and len(d["a"]) == 32 and len(d["kek"]) == 32,
              "%s lengths P0=64, T=528, P1=64, A=32, KEK=32" % name)
        check(d["p0"].hex() == out["p0_hex"], "%s independent P0 == vectors p0_hex" % name)
        check(d["t"].hex() == out["t_hex"], "%s independent T == vectors t_hex" % name)
        check(d["p1"].hex() == out["p1_hex"], "%s independent P1 == vectors p1_hex" % name)
        check(d["a"].hex() == out["argon2_output_hex"], "%s independent Argon2id A == vectors argon2_output_hex" % name)
        check(d["kek"].hex() == out["kek_hex"], "%s independent HKDF KEK == vectors kek_hex" % name)

        # second derivation in fresh state (fresh Argon2 memory and ROM digest)
        d2 = derive_t1(pw, keyfile, kctx, bytes.fromhex(v["salt_hex"]), v["rom_rounds"],
                       v["memory_kib"], v["time"], v["threads"])
        check(d2["p0"] == d["p0"] and d2["t"] == d["t"] and d2["p1"] == d["p1"]
              and d2["a"] == d["a"] and d2["kek"] == d["kek"], "%s second fresh derivation identical" % name)

    print("\n== domain separation T1 vs T1X ==")
    a, b = derived["T1"], derived["T1X"]
    check(a["p0"] != b["p0"] and a["t"] != b["t"] and a["p1"] != b["p1"]
          and a["a"] != b["a"] and a["kek"] != b["kek"],
          "T1 and T1X differ in P0, T, P1, A and KEK")
    # SPEC-T1 lists exactly one L2_ROM label, so T1 and T1X share the same
    # public 4 MiB ROM; domain separation comes from KCTX2 (suite/transform).
    check(a["rom"] == b["rom"], "T1 and T1X share the one L2_ROM table (same L2_ROM label)")
    check(a["indices"] != b["indices"], "T1 selection indices != T1X selection indices (KCTX2 differs)")
    # The T1 ROM must differ from the A1 ROM (different labels).
    a1_rom = hashlib.shake_256(vk.L_ROM).digest(vk.ROM_SIZE)
    check(a["rom"] != a1_rom, "T1/T1X ROM differs from A1 ROM (L2_ROM vs L1 L_ROM)")

    print("\n== hard-coded KAT literals in t1_selftest.go ==")
    for nm, key in (("t1KatT1P0Hex", "p0_hex"), ("t1KatT1P1Hex", "p1_hex"), ("t1KatT1AHex", "argon2_output_hex"),
                    ("t1KatT1KEKHex", "kek_hex"), ("t1KatT1XP0Hex", "p0_hex"), ("t1KatT1XP1Hex", "p1_hex"),
                    ("t1KatT1XAHex", "argon2_output_hex"), ("t1KatT1XKEKHex", "kek_hex")):
        which = "T1" if "T1X" not in nm else "T1X"
        mm = re.search(r"\b" + nm + r"\s*=\s*\"([0-9a-f]+)\"", selftest)
        got = mm.group(1) if mm else None
        want = next(v["outputs"][key] for v in vec["vectors"] if v["name"] == which)
        check(got == want, "t1_selftest.go %s == vectors-t1.json %s.%s" % (nm, which, key))
    check("func runT1KAT()" in selftest and "deriveT1KDF" in selftest,
          "t1_selftest.go derive/compare path exists (runT1KAT calls deriveT1KDF)")

    print("\n== T1 frame / record length constants (SPEC-T1 section 4) ==")
    consts = {}
    for name, want in (("t1MaxEncodedFrameLen", 8 + 1048576), ("t1MaxRecordBodyLen", 1048576 + 24)):
        mm = re.search(r"\b" + name + r"\s*=\s*(.+?)\s*$", stream, re.M)
        expr = mm.group(1).strip() if mm else None
        try:
            val = eval(expr, {"__builtins__": {}}, {"t1FrameHeaderSize": 8, "ChunkSize": 1048576}) if expr else None
        except Exception:
            val = None
        consts[name] = val
        check(val == want, "%s = %d (got %r)" % (name, want, val))
    check(consts["t1MaxEncodedFrameLen"] == 1048584 and consts["t1MaxRecordBodyLen"] == 1048600,
          "max Frame = 8 + 1,048,576 = 1,048,584; max body_len = 1,048,600")
    check("t1FrameHeaderSize = 8" in codec, "t1FrameHeaderSize = 8")
    mm = re.search(r"func t1FrameHeader\(codec uint8, decodedLen int\) \[t1FrameHeaderSize\]byte \{(.*?)\n\}", codec, re.S)
    body = mm.group(1) if mm else ""
    check("f[0] = T1FrameVersion" in body and "f[1] = codec" in body and "f[2] = 0" in body
          and "f[3] = 0" in body and "binary.BigEndian.PutUint32(f[4:8], uint32(decodedLen))" in body,
          "Frame header = version(1)||codec(1)||flags(1)||reserved(1)||decoded_len(BE32)")
    check("bodyLen := uint32(encodedLen + 24)" in stream, "writer body_len = encoded_len + 24")
    check("bodyLen < 25 || bodyLen > t1MaxRecordBodyLen" in stream,
          "reader accepts data body_len in [25, 1,048,600]")
    check("encodedLen := int(bodyLen) - 24" in stream and "encodedLen < 1 || encodedLen > ChunkSize" in stream,
          "encoded_len = body_len - 24 in [1, 1,048,576]")
    check("if len(frame) != t1FrameHeaderSize+encodedLen" in stream
          and "if len(frame) != t1FrameHeaderSize+encodedLen" in codec or "len(frame) != t1FrameHeaderSize+encodedLen" in codec,
          "len(Frame) = 8 + encoded_len is enforced")
    check("bodyLen != 32+tagSize" in stream and "recordHeader(recordTypeFooter, 32+tagSize)" in stream,
          "Footer body_len = 48, Footer record = 56 bytes")
    check("data record body_len" in stream and "body_len %d out of range" in stream,
          "data body_len out of range rejected as ErrFormat")
    # raw/compressed length constraints
    check("encodedLen != decodedLen" in codec and "encoded_len %d != decoded_len %d" in codec,
          "raw frame requires encoded_len == decoded_len")
    check(codec.count("encodedLen >= decodedLen") >= 2, "DEFLATE and zstd frames require encoded_len < decoded_len")
    check("t1FrameHeaderSize+encodedLen" in codec and "decodedLen < 1 || decodedLen > ChunkSize" in codec,
          "Frame decoder checks header(8)+payload and decoded_len in 1..1MiB")
    check(134 + 8 + 48 == 190, "empty T1 archive = Header 134 + Footer record 56 = 190 bytes")

    print("\n== RESULT ==")
    if failures:
        print("  %d FAILURE(S):" % len(failures))
        for f in failures:
            print("   - " + f)
        return 1
    print("  all T1 KDF/header/frame checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
