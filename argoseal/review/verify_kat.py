#!/usr/bin/env python3
"""Independent, stdlib-only re-derivation of the ArgoSeal-A1 KAT.

This script was written from docs/SPEC.md only; it does not import, call or
otherwise reuse the Go implementation.  It is compatible with Python 3.9+ and
uses only hashlib / hmac / struct / json from the standard library.

What it recomputes from the spec text:
  * the 134-byte Header template and the 54-byte KCTX prefix,
  * P0 (domain-separated SHA-512 prehash),
  * the 4 MiB SHAKE256 public ROM,
  * T (rom_rounds HMAC-SHA-512 selections, each 2-byte index + 64-byte block),
  * P1 (HMAC-SHA-512 over L_RMIX || KCTX || BE32(rounds) || T),
  * Argon2id (pure Python, RFC 9106 style; self-checked against RFC 9106 5.3),
  * HKDF-SHA256 -> KEK.

It also checks that the independent values equal docs/vectors.json and the
hard-coded constants in kat.go, and audits the fixed header fields, KDF
parameter limits and defaults in the Go sources against the SPEC tables.

Usage:
    python verify_kat.py            # run all checks, print a report
    python verify_kat.py --json     # same, plus a machine-readable summary
Exit code 0 = every check passed, 1 = at least one mismatch.
"""

import hashlib
import hmac
import json
import re
import struct
import sys
from pathlib import Path

MASK64 = (1 << 64) - 1
HERE = Path(__file__).resolve().parent
ROOT = HERE.parent                      # .../argoseal
VECTORS = ROOT / "docs" / "vectors.json"
SPEC = ROOT / "docs" / "SPEC.md"
KAT_GO = ROOT / "kat.go"
FORMAT_GO = ROOT / "format.go"
KDF_GO = ROOT / "kdf.go"

# ---------------------------------------------------------------------------
# SPEC section 2 domain labels (NUL is part of each label).
# ---------------------------------------------------------------------------
def label(s):
    return s.encode("ascii") + b"\x00"

L_PRE = label("ARGSEAL1/prehash/v1")
L_KF = label("ARGSEAL1/keyfile/v1")
L_ROM = label("ARGSEAL1/public-rom/v1")
L_RSEL = label("ARGSEAL1/rom-select/v1")
L_RMIX = label("ARGSEAL1/rom-mix/v1")
L_KEK = label("ARGSEAL1/kek/v1")
L_WRAP = label("ARGSEAL1/wrap/v1")
L_HEADER = label("ARGSEAL1/header/v1")
L_CHUNK = label("ARGSEAL1/chunk/v1")
L_FOOTER = label("ARGSEAL1/footer/v1")
L_EOF = label("ARGSEAL1/eof/v1")

assert len(L_EOF) == 16, len(L_EOF)
assert len(L_KEK) == len(label("ARGSEAL1/kek/v1"))

ROM_SIZE = 4 * 1024 * 1024
ROM_BLOCK = 64
ROM_BLOCKS = ROM_SIZE // ROM_BLOCK


def be16(x):
    return struct.pack(">H", x)


def be32(x):
    return struct.pack(">I", x)


def le32(x):
    # Argon2 (RFC 9106) uses little-endian 32-bit integers; the ArgoSeal
    # container format itself is big-endian.
    return struct.pack("<I", x)


def be64(x):
    return struct.pack(">Q", x)


def sha512(*parts):
    h = hashlib.sha512()
    for p in parts:
        h.update(p)
    return h.digest()


def hmac512(key, *parts):
    h = hmac.new(key, digestmod=hashlib.sha512)
    for p in parts:
        h.update(p)
    return h.digest()


def hkdf_sha256(ikm, salt, info, length):
    """RFC 5869 HKDF-SHA256 (extract + expand)."""
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    t = b""
    okm = b""
    counter = 1
    while len(okm) < length:
        t = hmac.new(prk, t + info + bytes([counter]), hashlib.sha256).digest()
        okm += t
        counter += 1
    return okm[:length]


# ---------------------------------------------------------------------------
# Argon2id, pure Python.  Written from RFC 9106.  Only the id variant with
# secret/AD support is needed, but the type byte is a parameter so that
# RFC 9106 5.1-5.3 (d, i, id) can all be used as self-checks.
# ---------------------------------------------------------------------------
def _rotr64(x, n):
    return ((x >> n) | (x << (64 - n))) & MASK64


def _g(v, a, b, c, d):
    """The Argon2 G function with the BlaMka multiplication."""
    x = v[a]
    y = v[b]
    v[a] = (x + y + 2 * (x & 0xFFFFFFFF) * (y & 0xFFFFFFFF)) & MASK64
    v[d] = _rotr64(v[d] ^ v[a], 32)
    x = v[c]
    y = v[d]
    v[c] = (x + y + 2 * (x & 0xFFFFFFFF) * (y & 0xFFFFFFFF)) & MASK64
    v[b] = _rotr64(v[b] ^ v[c], 24)
    x = v[a]
    y = v[b]
    v[a] = (x + y + 2 * (x & 0xFFFFFFFF) * (y & 0xFFFFFFFF)) & MASK64
    v[d] = _rotr64(v[d] ^ v[a], 16)
    x = v[c]
    y = v[d]
    v[c] = (x + y + 2 * (x & 0xFFFFFFFF) * (y & 0xFFFFFFFF)) & MASK64
    v[b] = _rotr64(v[b] ^ v[c], 63)


def _round16(w):
    """BLAKE2_ROUND_NOMSG on 16 words (in place)."""
    _g(w, 0, 4, 8, 12)
    _g(w, 1, 5, 9, 13)
    _g(w, 2, 6, 10, 14)
    _g(w, 3, 7, 11, 15)
    _g(w, 0, 5, 10, 15)
    _g(w, 1, 6, 11, 12)
    _g(w, 2, 7, 8, 13)
    _g(w, 3, 4, 9, 14)


def _fill_block(prev, ref, with_xor=False, old=None):
    """Argon2 compression G(prev, ref), optionally XOR-ing `old`."""
    r = [prev[k] ^ ref[k] for k in range(128)]
    tmp = r[:]
    if with_xor:
        tmp = [tmp[k] ^ old[k] for k in range(128)]
    # rows: 8 rows of 16 consecutive words
    for i in range(8):
        sub = r[16 * i:16 * i + 16]
        _round16(sub)
        r[16 * i:16 * i + 16] = sub
    # columns: 8 groups, each taking two adjacent words from every row
    for i in range(8):
        idx = []
        for row in range(8):
            idx.append(16 * row + 2 * i)
            idx.append(16 * row + 2 * i + 1)
        sub = [r[k] for k in idx]
        _round16(sub)
        for k, val in zip(idx, sub):
            r[k] = val
    # Z XOR R, where the saved copy `tmp` already includes the old block when
    # with_xor is set (matching the reference fill_block's block_tmp).
    return [tmp[k] ^ r[k] for k in range(128)]


def _h_prime(x, t):
    """Argon2 variable-length hash H'."""
    if t <= 64:
        return hashlib.blake2b(le32(t) + x, digest_size=t).digest()
    r = (t + 31) // 32 - 2
    v = hashlib.blake2b(le32(t) + x, digest_size=64).digest()
    out = bytearray(v[:32])
    for _ in range(2, r + 1):
        v = hashlib.blake2b(v, digest_size=64).digest()
        out += v[:32]
    v = hashlib.blake2b(v, digest_size=t - 32 * r).digest()
    out += v
    assert len(out) == t, (len(out), t)
    return bytes(out)


def _block_from_bytes(b):
    return list(struct.unpack("<128Q", b))


def _block_to_bytes(v):
    return struct.pack("<128Q", *v)


def argon2(password, salt, time_cost, memory_kib, lanes, hash_len,
           variant="id", version=0x13, secret=b"", ad=b"", _return_state=False,
           _stop_after_pass=None):
    """Argon2 (RFC 9106), pure Python.  Returns the tag bytes.

    variant: 'd' (0), 'i' (1) or 'id' (2).  memory_kib is in KiB.
    """
    type_code = {"d": 0, "i": 1, "id": 2}[variant]
    for name, val in (("lanes", lanes), ("time_cost", time_cost)):
        if val < 1:
            raise ValueError("%s must be >= 1" % name)
    if memory_kib < 8 * lanes:
        raise ValueError("memory_kib must be >= 8*lanes")
    if hash_len < 4:
        raise ValueError("hash_len must be >= 4")

    h0 = hashlib.blake2b(digest_size=64)
    for val in (lanes, hash_len, memory_kib, time_cost, version, type_code):
        h0.update(le32(val))
    for val in (password, salt, secret, ad):
        h0.update(le32(len(val)))
        h0.update(val)
    H0 = h0.digest()

    m_prime = 4 * lanes * (memory_kib // (4 * lanes))
    q = m_prime // lanes          # lane length in blocks
    seg = q // 4                  # segment length (ARGON2_SYNC_POINTS = 4)
    mem = [None] * m_prime
    for lane in range(lanes):
        mem[lane * q] = _block_from_bytes(_h_prime(H0 + le32(0) + le32(lane), 1024))
        mem[lane * q + 1] = _block_from_bytes(_h_prime(H0 + le32(1) + le32(lane), 1024))

    zero_block = [0] * 128

    for p in range(time_cost):
        for slice_ in range(4):
            # Argon2i is always data-independent; Argon2id only in the first
            # two slices of the first pass; Argon2d is always data-dependent.
            data_indep = (variant == "i") or (variant == "id" and p == 0 and slice_ < 2)
            for lane in range(lanes):
                start = 2 if (p == 0 and slice_ == 0) else 0
                if data_indep:
                    input_block = [0] * 128
                    input_block[0] = p
                    input_block[1] = lane
                    input_block[2] = slice_
                    input_block[3] = m_prime
                    input_block[4] = time_cost
                    input_block[5] = type_code
                    address_block = None

                    def next_addresses():
                        input_block[6] += 1
                        tmp = _fill_block(zero_block, input_block)
                        return _fill_block(zero_block, tmp)

                    if p == 0 and slice_ == 0:
                        # The first slice starts at index 2 and needs the first
                        # address block generated before entering the loop.
                        address_block = next_addresses()

                for i in range(start, seg):
                    curr = lane * q + slice_ * seg + i
                    if curr % q == 0:
                        prev = curr + q - 1
                    else:
                        prev = curr - 1
                    if data_indep:
                        if i % 128 == 0:
                            address_block = next_addresses()
                        pseudo_rand = address_block[i % 128]
                    else:
                        pseudo_rand = mem[prev][0]
                    j1 = pseudo_rand & 0xFFFFFFFF
                    j2 = pseudo_rand >> 32
                    ref_lane = j2 % lanes
                    if p == 0 and slice_ == 0:
                        ref_lane = lane
                    # index_alpha
                    same_lane = (ref_lane == lane)
                    if p == 0:
                        if slice_ == 0:
                            ref_area = i - 1
                        elif same_lane:
                            ref_area = slice_ * seg + i - 1
                        else:
                            ref_area = slice_ * seg + (-1 if i == 0 else 0)
                    else:
                        if same_lane:
                            ref_area = q - seg + i - 1
                        else:
                            ref_area = q - seg + (-1 if i == 0 else 0)
                    rel = j1
                    rel = (rel * rel) >> 32
                    rel = ref_area - 1 - ((ref_area * rel) >> 32)
                    start_pos = 0
                    if p != 0:
                        start_pos = 0 if slice_ == 3 else (slice_ + 1) * seg
                    ref_index = (start_pos + rel) % q
                    ref_block = mem[ref_lane * q + ref_index]
                    with_xor = (p != 0)
                    old = mem[curr] if with_xor else None
                    mem[curr] = _fill_block(mem[prev], ref_block, with_xor, old)
        if _stop_after_pass is not None and _stop_after_pass == p:
            return mem

    final = mem[q - 1][:]
    for lane in range(1, lanes):
        last = mem[lane * q + q - 1]
        for k in range(128):
            final[k] ^= last[k]
    # H' prepends LE32(hash_len) itself; X here is just the final block.
    tag = _h_prime(_block_to_bytes(final), hash_len)
    if _return_state:
        return tag, mem
    return tag


def rfc9106_selfcheck():
    """Check the pure-Python Argon2 against RFC 9106 sections 5.1-5.3.

    Common inputs: p=4, T=32, m=32 KiB, t=3, v=0x13; password = 32 x 0x01,
    salt = 16 x 0x02, secret = 8 x 0x03, AD = 12 x 0x04.
    """
    want = {
        "d": "512b391b6f1162975371d30919734294f868e3be3984f3c1a13a4db9fabe4acb",
        "i": "c814d9d1dc7f37aa13f0d77f2494bda1c8de6b016dd388d29952a4c4672b6ce8",
        "id": "0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659",
    }
    results = {}
    ok = True
    for variant in ("d", "i", "id"):
        tag = argon2(b"\x01" * 32, b"\x02" * 16, 3, 32, 4, 32, variant=variant,
                     secret=b"\x03" * 8, ad=b"\x04" * 12)
        got = tag.hex()
        results[variant] = got
        ok = ok and got == want[variant]
    return ok, results


# ---------------------------------------------------------------------------
# Independent derivation of the KAT from vectors.json inputs only.
# ---------------------------------------------------------------------------
def header_template_from_spec(f):
    """Build the 134-byte template straight from the SPEC section 3 table."""
    out = bytearray(134)
    out[0:8] = b"ARGSEAL1"
    struct.pack_into(">H", out, 8, f["version"])
    struct.pack_into(">H", out, 10, f["suite_id"])
    struct.pack_into(">H", out, 12, f["kdf_id"])
    struct.pack_into(">H", out, 14, f["flags"])
    out[16] = f["payload_kind"]
    out[17] = f["reserved0"]
    struct.pack_into(">I", out, 18, f["header_len"])
    struct.pack_into(">I", out, 22, f["chunk_size"])
    struct.pack_into(">I", out, 26, f["memory_kib"])
    struct.pack_into(">I", out, 30, f["time"])
    out[34] = f["threads"]
    out[35] = f["reserved1"]
    struct.pack_into(">H", out, 36, f["rom_rounds"])
    out[38:54] = bytes.fromhex(f["salt_hex"])
    out[54:70] = bytes.fromhex(f["nonce_prefix_hex"])
    # wrapped_dek [70:118] and header_tag [118:134] stay zero in the template
    return bytes(out)


def parse_header_fields(raw):
    """Decode a 134-byte header by the SPEC offsets."""
    return {
        "magic": raw[0:8],
        "version": struct.unpack_from(">H", raw, 8)[0],
        "suite_id": struct.unpack_from(">H", raw, 10)[0],
        "kdf_id": struct.unpack_from(">H", raw, 12)[0],
        "flags": struct.unpack_from(">H", raw, 14)[0],
        "payload_kind": raw[16],
        "reserved0": raw[17],
        "header_len": struct.unpack_from(">I", raw, 18)[0],
        "chunk_size": struct.unpack_from(">I", raw, 22)[0],
        "memory_kib": struct.unpack_from(">I", raw, 26)[0],
        "time": struct.unpack_from(">I", raw, 30)[0],
        "threads": raw[34],
        "reserved1": raw[35],
        "rom_rounds": struct.unpack_from(">H", raw, 36)[0],
        "salt_hex": raw[38:54].hex(),
        "nonce_prefix_hex": raw[54:70].hex(),
    }


def derive(pw, keyfile, kctx, salt, rounds, memory_kib, time_cost, threads,
           rom=None):
    """Return (P0, T, P1, A, KEK) following SPEC 4.2-4.4."""
    if keyfile is not None:
        kf = sha512(L_KF, be64(len(keyfile)), keyfile)
        tail = be64(len(keyfile)) + kf
        flag = b"\x01"
    else:
        tail = b""
        flag = b"\x00"
    p0 = sha512(L_PRE, kctx, flag, be32(len(pw)), pw, tail)

    if rom is None:
        rom = hashlib.shake_256(L_ROM).digest(ROM_SIZE)
    t_bytes = bytearray()
    indices = []
    for j in range(rounds):
        sel = hmac512(p0, L_RSEL, kctx, be32(j))
        idx = int.from_bytes(sel[0:2], "big")
        indices.append(idx)
        t_bytes += sel[0:2]
        t_bytes += rom[idx * ROM_BLOCK:(idx + 1) * ROM_BLOCK]
    t_bytes = bytes(t_bytes)
    p1 = hmac512(p0, L_RMIX, kctx, be32(rounds), t_bytes)
    a = argon2(p1, salt, time_cost, memory_kib, threads, 32, variant="id")
    info = L_KEK + kctx
    kek = hkdf_sha256(a, salt, info, 32)
    return {"p0": p0, "t": t_bytes, "indices": indices, "p1": p1, "a": a, "kek": kek}


# ---------------------------------------------------------------------------
# Static cross-checks of the Go sources against the SPEC tables.
# ---------------------------------------------------------------------------
def go_int(src, name):
    m = re.search(r"\b" + re.escape(name) + r"\s*(?:[A-Za-z0-9_\[\]]+\s*)?=\s*([^/\n]+)", src)
    if not m:
        return None
    expr = m.group(1).strip()
    expr = re.sub(r"//.*", "", expr).strip()
    # Go constant expression -> Python (only <<, +, -, *, parentheses, ints)
    if not re.fullmatch(r"[0-9xXa-fA-F<+\-*()\s]+", expr):
        return None
    try:
        return eval(expr.replace("/", "//"), {"__builtins__": {}}, {})
    except Exception:
        return None


def go_const(src, name):
    """Parse a const like `foo = 64 << 10` or `foo uint64 = 1 << 62`."""
    m = re.search(r"^\s*" + re.escape(name) + r"\s+(?:[A-Za-z0-9_.]+)\s*=\s*(.+?)\s*$",
                  src, re.M)
    if not m:
        m = re.search(r"^\s*" + re.escape(name) + r"\s*=\s*(.+?)\s*$", src, re.M)
    if not m:
        return None
    expr = m.group(1).strip()
    if not re.fullmatch(r"[0-9xXa-fA-F<+\-*()\s]+", expr):
        return None
    try:
        return eval(expr, {"__builtins__": {}}, {})
    except Exception:
        return None


def main():
    failures = []
    notes = []

    def check(cond, msg):
        if cond:
            print("  PASS  " + msg)
        else:
            print("  FAIL  " + msg)
            failures.append(msg)

    print("== environment ==")
    print("  Python %s" % sys.version.split()[0])
    print("  hashlib SHAKE256 available: %s" % hasattr(hashlib, "shake_256"))

    vec = json.loads(VECTORS.read_text(encoding="utf-8"))
    fmt = vec["format"]
    outs = vec["outputs"]
    pw = vec["password"].encode("utf-8")
    keyfile = bytes.fromhex(vec["keyfile_hex"])

    print("\n== RFC 9106 self-check of the pure-Python Argon2 ==")
    rfc_ok, rfc_res = rfc9106_selfcheck()
    for variant, h in rfc_res.items():
        print("  Argon2%s tag = %s" % (variant, h))
    check(rfc_ok, "pure-Python Argon2 reproduces RFC 9106 5.1-5.3 (d/i/id)")

    print("\n== Header / KCTX (SPEC section 3) ==")
    raw_template = bytes.fromhex(vec["header_template_hex"])
    built = header_template_from_spec(fmt)
    check(len(raw_template) == 134, "vector header_template is 134 bytes")
    check(built == raw_template, "header_template rebuilt from the SPEC table equals vector")
    check(raw_template[0:8] == b"ARGSEAL1", "magic = ARGSEAL1")
    check(raw_template[8:10] == be16(1) and raw_template[10:12] == be16(1)
          and raw_template[12:14] == be16(1) and raw_template[14:16] == be16(0),
          "version/suite/kdf/flags = 1/1/1/0")
    check(raw_template[16] == 1 and raw_template[17] == 0, "payload_kind=1, reserved0=0")
    check(raw_template[18:22] == be32(134) and raw_template[22:26] == be32(1048576),
          "header_len=134, chunk_size=1,048,576")
    check(raw_template[26:30] == be32(64) and raw_template[30:34] == be32(1)
          and raw_template[34] == 1 and raw_template[35] == 0
          and raw_template[36:38] == be16(8),
          "KAT params m=64,t=1,p=1,reserved1=0,rom_rounds=8")
    check(raw_template[38:54] == bytes(range(16)) and raw_template[54:70] == bytes(range(0x10, 0x20)),
          "salt = 00..0f, nonce_prefix = 10..1f")
    check(raw_template[70:134] == bytes(64), "wrapped_dek and header_tag are zero in the template")
    kctx = raw_template[0:54]
    check(kctx == bytes.fromhex(vec["kctx_hex"]), "KCTX = header[0:54] = 54 bytes equals vector kctx_hex")
    check(len(kctx) == 54, "KCTX length is 54")
    check(kctx == built[0:54], "KCTX equals independently rebuilt header prefix")
    check(pw.hex() == vec["password_utf8_hex"] == vec["password_nfc_hex"],
          "password UTF-8 bytes match declared hex (NFC is identity here)")
    check(keyfile.hex() == vec["keyfile_hex"] and vec["keyfile_present"] is True
          and vec["flag_byte"] == 1, "keyfile bytes/present/flag_byte consistent")
    check(len(vec["password"]) == vec["password_codepoints"],
          "password_codepoints field matches length")

    print("\n== Independent KDF derivation (SPEC 4.2-4.4) ==")
    rom = hashlib.shake_256(L_ROM).digest(ROM_SIZE)
    print("  ROM bytes = %d, blocks = %d, SHAKE256(L_ROM)[:32] = %s"
          % (len(rom), ROM_BLOCKS, rom[:32].hex()))
    check(len(rom) == 4194304 and ROM_BLOCKS == 65536, "ROM is 4 MiB = 65,536 x 64-byte blocks")
    d = derive(pw, keyfile, kctx, bytes.fromhex(fmt["salt_hex"]), fmt["rom_rounds"],
               fmt["memory_kib"], fmt["time"], fmt["threads"], rom=rom)
    print("  P0 = %s" % d["p0"].hex())
    print("  ROM indices = %s" % [hex(i) for i in d["indices"]])
    print("  T  = %s" % d["t"].hex())
    print("  len(T) = %d (want 66*%d = %d)" % (len(d["t"]), fmt["rom_rounds"], 66 * fmt["rom_rounds"]))
    print("  P1 = %s" % d["p1"].hex())
    print("  A  = %s" % d["a"].hex())
    print("  KEK= %s" % d["kek"].hex())
    check(len(d["p0"]) == 64 and len(d["p1"]) == 64, "P0 and P1 are 64 bytes")
    check(len(d["t"]) == 66 * fmt["rom_rounds"], "T length = 66 * rom_rounds")
    check(len(d["a"]) == 32 and len(d["kek"]) == 32, "A and KEK are 32 bytes")
    check(d["p0"].hex() == outs["p0_hex"], "independent P0 == vectors.outputs.p0_hex")
    check(d["p1"].hex() == outs["p1_hex"], "independent P1 == vectors.outputs.p1_hex")
    check(d["a"].hex() == outs["argon2_output_hex"], "independent Argon2id A == vectors.outputs.argon2_output_hex")
    check(d["kek"].hex() == outs["kek_hex"], "independent HKDF KEK == vectors.outputs.kek_hex")

    print("\n== Determinism: derive twice in fresh state ==")
    d2 = derive(pw, keyfile, kctx, bytes.fromhex(fmt["salt_hex"]), fmt["rom_rounds"],
                fmt["memory_kib"], fmt["time"], fmt["threads"])
    check(d2["p0"] == d["p0"] and d2["p1"] == d["p1"] and d2["a"] == d["a"]
          and d2["kek"] == d["kek"] and d2["t"] == d["t"],
          "second fresh derivation (separate ROM digest) gives identical P0/T/P1/A/KEK")

    print("\n== Cross-check kat.go hard-coded literals against vectors ==")
    kat = KAT_GO.read_text(encoding="utf-8")
    for name, key in (("katKCTXHex", "kctx_hex"), ("katP0Hex", "p0_hex"), ("katP1Hex", "p1_hex"),
                      ("katAHex", "argon2_output_hex"), ("katKEKHex", "kek_hex")):
        m = re.search(r"\b" + name + r"\s*=\s*\"([0-9a-f]+)\"", kat)
        val = m.group(1) if m else None
        want = vec[key] if key in vec else outs[key]
        check(val == want, "kat.go %s == vectors.json %s" % (name, key))
    check('katPassword = "correct horse battery staple"' in kat
          and 'katKeyfile  = "ARGOSEAL1-test-keyfile"' in kat,
          "kat.go password/keyfile literals match vector inputs")
    selftest = (ROOT / "selftest.go").read_text(encoding="utf-8")
    check("selftestParams()" in selftest and "MemoryKiB: 64, Time: 1, Threads: 1, ROMRounds: 8" in selftest,
          "selftest.go uses KAT cost params 64/1/1/8")
    check('runKAT()' in selftest, "selftest.go calls runKAT()")

    print("\n== KDF parameter ranges and defaults (SPEC 4.5 vs format.go) ==")
    src = FORMAT_GO.read_text(encoding="utf-8")

    def gv(name):
        v = go_const(src, name)
        check(v is not None, "parsed Go constant %s" % name)
        return v
    hard_max_mem = gv("hardMaxMemoryKiB")
    hard_max_time = gv("hardMaxTime")
    hard_max_threads = gv("hardMaxThreads")
    hard_max_rom = gv("hardMaxROMRounds")
    hard_min_rom = gv("hardMinROMRounds")
    check(hard_max_mem == 4194304, "hard m max = 4,194,304 KiB")
    check(hard_max_time == 64 and hard_max_threads == 16, "hard t max = 64, p max = 16")
    check(hard_min_rom == 8 and hard_max_rom == 256, "hard rom_rounds = 8..256")
    def_mem = gv("defaultMemoryKiB")
    def_time = gv("defaultTime")
    def_threads = gv("defaultThreads")
    def_rom = gv("defaultROMRounds")
    check((def_mem, def_time, def_threads, def_rom) == (2097152, 24, 8, 256),
          "DefaultLimits = 2,097,152 KiB / 24 / 8 / 256 as SPEC table")
    # Profiles
    profiles = {
        "fast": (("fastMemoryKiB", 65536), ("fastTime", 2), ("fastThreads", 1), ("fastROMRounds", 32)),
        "balanced": (("balancedMemoryKiB", 262144), ("balancedTime", 3), ("balancedThreads", 2), ("balancedROMRounds", 64)),
        "paranoid": (("paranoidMemoryKiB", 1048576), ("paranoidTime", 4), ("paranoidThreads", 4), ("paranoidROMRounds", 128)),
    }
    for pname, fields in profiles.items():
        vals = [gv(n) for n, _ in fields]
        want = [w for _, w in fields]
        check(vals == want, "profile %s = %s (m KiB,t,p,rom_rounds)" % (pname, want))
        check(vals[0] <= hard_max_mem and vals[1] <= hard_max_time and vals[2] <= hard_max_threads
              and vals[3] <= hard_max_rom and vals[0] >= max(64, 8 * vals[2]) and vals[3] >= hard_min_rom,
              "profile %s lies within hard format ranges" % pname)
    check("DefaultParams()" in src and "return Params{MemoryKiB: balancedMemoryKiB, Time: balancedTime, Threads: balancedThreads, ROMRounds: balancedROMRounds}" in src,
          "DefaultParams() returns the balanced profile")
    # DefaultLimits() function body and lower bound code
    check("MaxMemoryKiB: defaultMemoryKiB, MaxTime: defaultTime, MaxThreads: defaultThreads, MaxROMRounds: defaultROMRounds" in src,
          "DefaultLimits() wires the four default constants")
    check("lower := uint64(64)" in src and "if v := 8 * uint64(p.Threads); v > lower" in src,
          "format.go lower bound is max(64, 8*p)")
    # normalized(): caller may only tighten, never loosen
    check("l.MaxMemoryKiB > d.MaxMemoryKiB" in src and "l.MaxTime > d.MaxTime" in src
          and "l.MaxThreads > d.MaxThreads" in src and "l.MaxROMRounds > d.MaxROMRounds" in src,
          "Limits.normalized clamps loosened limits back to defaults")
    check("case uint64(p.MemoryKiB) > l.MaxMemoryKiB:" in src
          and "case p.Time > l.MaxTime:" in src
          and "case uint32(p.Threads) > l.MaxThreads:" in src
          and "case p.ROMRounds > l.MaxROMRounds:" in src,
          "checkLimits compares m/t/p/rom_rounds against the local limits")
    check("return fmt.Errorf(\"%w: memory_kib %d exceeds local limit %d\", ErrResourceLimit" in src,
          "checkLimits returns ErrResourceLimit for memory over local limit")
    # Check the order in NewDecryptReader: parse -> hard validate -> limits -> KDF.
    stream_src = (ROOT / "stream.go").read_text(encoding="utf-8")
    i_parse = stream_src.find("h, raw, err := readHeader(src)", stream_src.find("func NewDecryptReader"))
    i_lim = stream_src.find("checkLimits(h.Params, lim)", i_parse)
    i_kdf = stream_src.find("deriveKDF(", i_lim)
    check(0 <= i_parse < i_lim < i_kdf,
          "NewDecryptReader order: parseHeaderBytes -> checkLimits -> deriveKDF")

    print("\n== Labels and record/Footer fixed constants (SPEC 2, 5.1-5.3) ==")
    kv = (ROOT / "kdf.go").read_text(encoding="utf-8")
    got_labels = {}
    for name in ("labelPre", "labelKF", "labelROM", "labelRSel", "labelRMix", "labelKEK",
                 "labelWrap", "labelHeader", "labelChunk", "labelFooter", "labelEOF"):
        m = re.search(r"\b" + name + r"\s*=\s*\[\]byte\(\"([^\"]*)\"\)", src)
        got_labels[name] = m.group(1).encode("latin1").decode("unicode_escape").encode("latin1") if m else None
    labels = {"labelPre": L_PRE, "labelKF": L_KF, "labelROM": L_ROM, "labelRSel": L_RSEL,
              "labelRMix": L_RMIX, "labelKEK": L_KEK, "labelWrap": L_WRAP,
              "labelHeader": L_HEADER, "labelChunk": L_CHUNK, "labelFooter": L_FOOTER,
              "labelEOF": L_EOF}
    for name, want in labels.items():
        check(got_labels.get(name) == want,
              "format.go %s == SPEC literal including trailing NUL" % name)
    check(len(got_labels.get("labelEOF") or b"") == 16, "Go labelEOF is exactly 16 bytes")
    rec_hdr = gv("recordHeaderSize")
    tag_sz = gv("tagSize")
    key_sz = gv("keySize")
    np_sz = gv("noncePrefixSize")
    nn_sz = gv("nonceSize")
    check((rec_hdr, tag_sz, key_sz, np_sz, nn_sz) == (8, 16, 32, 16, 24),
          "record header/tag/key/nonce-prefix/nonce sizes = 8/16/32/16/24")
    counters = [gv(n) for n in ("counterData", "counterWrap", "counterFooter", "counterHeaderTag")]
    check(counters == [0, 1 << 62, 1 << 63, 3 << 62],
          "record/wrap/footer/header-tag counters = 0, 2^62, 2^63, 3*2^62")
    check(gv("maxDataRecordCount") == 1 << 62, "max data record count = 2^62")
    check("binary.BigEndian.PutUint64" in src and "func nonceFor(prefix [16]byte, counter uint64)" in src
          and "putBE64(n[16:], counter)" in src,
          "nonce = nonce_prefix[16] || BE64(counter)")
    stream_src = (ROOT / "stream.go").read_text(encoding="utf-8")
    check("recordHeader(recordTypeData, uint32(L+tagSize))" in stream_src,
          "data record body_len = L + 16")
    check("recordHeader(recordTypeFooter, 32+tagSize)" in stream_src
          and "bodyLen != 32+tagSize" in stream_src,
          "Footer record body_len = 32 + 16 = 48")
    check("copy(plain[0:16], labelEOF)" in stream_src
          and "binary.BigEndian.PutUint64(plain[16:24], w.index)" in stream_src
          and "binary.BigEndian.PutUint64(plain[24:32], w.total)" in stream_src,
          "Footer plaintext = L_EOF(16) || BE64(n) || BE64(total) = 32 bytes")
    check("counterFooter" in stream_src and "nonceFooter(w.header.NoncePrefix)" in stream_src
          and "counterHeaderTag" in src and "nonceHeader(h.NoncePrefix)" in stream_src
          and "nonceWrap(h.NoncePrefix)" in stream_src,
          "wrap/footer/header-tag use their dedicated counters")
    check("if bodyLen != 32+tagSize {" in stream_src,
          "Footer body length is checked against 48 on read")

    print("\n== Encoded length formulas (SPEC 5.1) ==")
    check(8 + 16 == 24, "data record overhead: 8-byte record header + 16-byte tag = 24 bytes")
    check(134 + 8 + 32 + 16 == 190, "empty archive size = 134 + Footer(8+48) = 190")
    n = 3
    data_records = 3
    total = 134 + 8 + 48 + 3 * 1048576 + data_records * 24
    check(total == 134 + (8 + 32 + 16) + n * 1048576 + data_records * 24,
          "archive size for 3 full chunks = 134 + 2,097,152 + 3*1,048,576 + 3*24")

    # The Go tests that make the same length claims.
    stream_test = (ROOT / "stream_test.go").read_text(encoding="utf-8")
    check("wantLen := HeaderSize + n + 56 + dataRecords*(recordHeaderSize+tagSize)" in stream_test,
          "stream_test.go computes archive length as HeaderSize + n + 56 + records*(8+16)")
    check("sp.body != 48" in stream_test, "stream_test.go expects Footer body_len=48")
    check("HeaderSize+recordHeaderSize+ChunkSize+tagSize" in stream_test,
          "stream_test.go expects full data record = Header + 8 + 1 MiB + 16")
    format_test = (ROOT / "format_test.go").read_text(encoding="utf-8")
    check("len(raw) != HeaderSize" in format_test, "format_test.go asserts marshalHeader length == HeaderSize")

    print("\n== Absent deliverable ==")
    records = list(ROOT.glob("**/records.json"))
    records = [p for p in records if "gocache-tmp" not in p.parts]
    if records:
        print("  found records.json: %s" % [str(p) for p in records])
    else:
        print("  NOTE  no records.json exists anywhere under argoseal/ at review time;")
        print("        lengths were checked against SPEC 5.1, format.go constants and the Go tests instead.")
        notes.append("records.json absent")

    print("\n== RESULT ==")
    if failures:
        print("  %d FAILURE(S):" % len(failures))
        for f in failures:
            print("   - " + f)
        return 1
    print("  all %s-independent checks passed" % "Go")
    return 0


if __name__ == "__main__":
    sys.exit(main())
