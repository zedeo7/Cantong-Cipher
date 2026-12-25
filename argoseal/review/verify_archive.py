#!/usr/bin/env python3
"""Optional end-to-end check of an ArgoSeal archive with independent crypto.

Everything cryptographic here is implemented in pure Python (stdlib only):
HChaCha20, ChaCha20, Poly1305 and XChaCha20-Poly1305 (AEAD).  The KDF comes from
verify_kat.py, which is itself implemented from docs/SPEC.md.

The script authenticates a real archive produced by the production code with
the KAT cost parameters (m=64 KiB, t=1, p=1, rom_rounds=8; see gen_archive.go):

  1. parse the 134-byte Header and check all fixed fields,
  2. derive KEK from the random salt/KCTX found in the Header,
  3. unwrap wrapped_dek (XChaCha20-Poly1305, AAD_WRAP, counter 2^62),
  4. verify header_tag (DEK, empty plaintext, AAD_HEADER, counter 3*2^62),
  5. decrypt every data record (chained AAD, counter i, prevTag),
  6. decrypt the Footer (counter 2^63), check L_EOF(16), n, total_len and that
     the Footer record is the last byte of the file.

Before using it against an archive, the XChaCha20-Poly1305 implementation is
checked against the official draft-irtf-cfrg-xchacha-03 Appendix A.3.1 vector.

Usage:
    python verify_archive.py ARCHIVE [EXPECTED_PLAINTEXT_LEN]
The passphrase is "correct horse battery staple" and the keyfile is
"ARGOSEAL1-test-keyfile" (the KAT credentials used by gen_archive.go).
"""

import hashlib
import struct
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import verify_kat as vk  # noqa: E402

MASK32 = 0xFFFFFFFF
CONSTANTS = (0x61707865, 0x3320646E, 0x79622D32, 0x6B206574)
PASS = b"correct horse battery staple"
KEYFILE = b"ARGOSEAL1-test-keyfile"


# ---------------------------------------------------------------------------
# ChaCha20 / HChaCha20 / Poly1305 / XChaCha20-Poly1305 (pure Python)
# ---------------------------------------------------------------------------
def _rotl32(x, n):
    return ((x << n) | (x >> (32 - n))) & MASK32


def _quarter(s, a, b, c, d):
    s[a] = (s[a] + s[b]) & MASK32
    s[d] = _rotl32(s[d] ^ s[a], 16)
    s[c] = (s[c] + s[d]) & MASK32
    s[b] = _rotl32(s[b] ^ s[c], 12)
    s[a] = (s[a] + s[b]) & MASK32
    s[d] = _rotl32(s[d] ^ s[a], 8)
    s[c] = (s[c] + s[d]) & MASK32
    s[b] = _rotl32(s[b] ^ s[c], 7)


def _rounds(s):
    for _ in range(10):
        _quarter(s, 0, 4, 8, 12)
        _quarter(s, 1, 5, 9, 13)
        _quarter(s, 2, 6, 10, 14)
        _quarter(s, 3, 7, 11, 15)
        _quarter(s, 0, 5, 10, 15)
        _quarter(s, 1, 6, 11, 12)
        _quarter(s, 2, 7, 8, 13)
        _quarter(s, 3, 4, 9, 14)


def _words(b):
    return list(struct.unpack("<%dI" % (len(b) // 4), b))


def hchacha20(key, nonce16):
    assert len(key) == 32 and len(nonce16) == 16
    s = list(CONSTANTS) + _words(key) + _words(nonce16)
    w = s[:]
    _rounds(w)
    return struct.pack("<8I", *(w[0:4] + w[12:16]))


def chacha20_block(key, counter, nonce12):
    assert len(key) == 32 and len(nonce12) == 12
    s = list(CONSTANTS) + _words(key) + [counter & MASK32] + _words(nonce12)
    w = s[:]
    _rounds(w)
    return struct.pack("<16I", *[(w[i] + s[i]) & MASK32 for i in range(16)])


def chacha20_xor(key, counter, nonce12, data):
    out = bytearray(len(data))
    pos = 0
    while pos < len(data):
        ks = chacha20_block(key, counter, nonce12)
        n = min(64, len(data) - pos)
        for j in range(n):
            out[pos + j] = data[pos + j] ^ ks[j]
        pos += n
        counter += 1
    return bytes(out)


def poly1305(key32, msg):
    assert len(key32) == 32
    r = int.from_bytes(key32[:16], "little") & 0x0FFFFFFC0FFFFFFC0FFFFFFC0FFFFFFF
    s = int.from_bytes(key32[16:32], "little")
    p = (1 << 130) - 5
    acc = 0
    for i in range(0, len(msg), 16):
        block = msg[i:i + 16]
        n = int.from_bytes(block + b"\x01", "little")
        acc = ((acc + n) * r) % p
    return ((acc + s) & ((1 << 128) - 1)).to_bytes(16, "little")


def _pad16(b):
    return b"\x00" * ((16 - (len(b) % 16)) % 16)


def _ackd(key, nonce12, plaintext, aad):
    otk = chacha20_block(key, 0, nonce12)[:32]
    ct = chacha20_xor(key, 1, nonce12, plaintext)
    mac_data = (aad + _pad16(aad) + ct + _pad16(ct)
                + len(aad).to_bytes(8, "little") + len(ct).to_bytes(8, "little"))
    return ct, poly1305(otk, mac_data)


def xchacha_seal(key, nonce24, plaintext, aad):
    assert len(nonce24) == 24
    subkey = hchacha20(key, nonce24[:16])
    nonce12 = b"\x00" * 4 + nonce24[16:24]
    ct, tag = _ackd(subkey, nonce12, plaintext, aad)
    return ct + tag


def xchacha_open(key, nonce24, ciphertext_with_tag, aad):
    assert len(ciphertext_with_tag) >= 16
    subkey = hchacha20(key, nonce24[:16])
    nonce12 = b"\x00" * 4 + nonce24[16:24]
    ct = ciphertext_with_tag[:-16]
    tag = ciphertext_with_tag[-16:]
    otk = chacha20_block(subkey, 0, nonce12)[:32]
    mac_data = (aad + _pad16(aad) + ct + _pad16(ct)
                + len(aad).to_bytes(8, "little") + len(ct).to_bytes(8, "little"))
    if poly1305(otk, mac_data) != tag:
        raise ValueError("XChaCha20-Poly1305 authentication failed")
    return chacha20_xor(subkey, 1, nonce12, ct)


def aead_selfcheck():
    """draft-irtf-cfrg-xchacha-03 Appendix A.3.1 (AEAD_XCHACHA20_POLY1305)."""
    key = bytes.fromhex("808182838485868788898a8b8c8d8e8f"
                        "909192939495969798999a9b9c9d9e9f")
    nonce = bytes.fromhex("404142434445464748494a4b4c4d4e4f"
                          "5051525354555657")
    aad = bytes.fromhex("50515253c0c1c2c3c4c5c6c7")
    pt = (b"Ladies and Gentlemen of the class of '99: If I could offer you "
          b"only one tip for the future, sunscreen would be it.")
    want_ct = bytes.fromhex(
        "bd6d179d3e83d43b9576579493c0e939572a1700252bfaccbed2902c21396cbb"
        "731c7f1b0b4aa6440bf3a82f4eda7e39ae64c6708c54c216cb96b72e1213b452"
        "2f8c9ba40db5d945b11b69b982c1bb9e3f3fac2bc369488f76b2383565d3fff9"
        "21f9664c97637da9768812f615c68b13b52e")
    want_tag = bytes.fromhex("c0875924c1c7987947deafd8780acf49")
    want_otk = bytes.fromhex("7b191f80f361f099094f6f4b8fb97df8"
                             "47cc6873a8f2b190dd73807183f907d5")
    subkey = hchacha20(key, nonce[:16])
    nonce12 = b"\x00" * 4 + nonce[16:24]
    otk = chacha20_block(subkey, 0, nonce12)[:32]
    out = xchacha_seal(key, nonce, pt, aad)
    ok = (otk == want_otk and out[:-16] == want_ct and out[-16:] == want_tag)
    print("XChaCha20-Poly1305 draft A.3.1 self-check: %s" % ("PASS" if ok else "FAIL"))
    if not ok:
        print("  otk  got", otk.hex())
        print("  otk want", want_otk.hex())
        print("  got  ", out.hex())
    return ok


# ---------------------------------------------------------------------------
# Archive authentication
# ---------------------------------------------------------------------------
def be64(x):
    return struct.pack(">Q", x)


def verify_archive(path, expected_len=None):
    raw = Path(path).read_bytes()
    print("\narchive: %s (%d bytes)" % (path, len(raw)))
    assert len(raw) >= 134, "shorter than a Header"
    hdr = raw[:134]
    h = vk.parse_header_fields(hdr)
    print("  magic=%r version=%d suite=%d kdf=%d flags=%d kind=%d reserved0=%d" %
          (h["magic"], h["version"], h["suite_id"], h["kdf_id"], h["flags"],
           h["payload_kind"], h["reserved0"]))
    print("  header_len=%d chunk=%d m=%d t=%d p=%d rom_rounds=%d reserved1=%d" %
          (h["header_len"], h["chunk_size"], h["memory_kib"], h["time"],
           h["threads"], h["rom_rounds"], h["reserved1"]))
    assert h["magic"] == b"ARGSEAL1"
    assert (h["version"], h["suite_id"], h["kdf_id"], h["flags"]) == (1, 1, 1, 0)
    assert h["payload_kind"] in (1, 2) and h["reserved0"] == 0 and h["reserved1"] == 0
    assert h["header_len"] == 134 and h["chunk_size"] == 1048576
    assert 8 <= h["rom_rounds"] <= 256 and 1 <= h["time"] <= 64 and 1 <= h["threads"] <= 16
    assert max(64, 8 * h["threads"]) <= h["memory_kib"] <= 4194304
    kctx = hdr[:54]
    salt = hdr[38:54]
    prefix = hdr[54:70]
    wrapped = hdr[70:118]
    header_tag = hdr[118:134]

    d = vk.derive(PASS, KEYFILE, kctx, salt, h["rom_rounds"], h["memory_kib"],
                  h["time"], h["threads"])
    print("  KCTX = %s" % kctx.hex())
    print("  KEK  = %s" % d["kek"].hex())
    print("  A    = %s" % d["a"].hex())

    # Unwrap DEK: AAD_WRAP = L_WRAP || KCTX || nonce_prefix, counter 2^62.
    aad_wrap = vk.L_WRAP + kctx + prefix
    nonce_wrap = prefix + be64(0x4000000000000000)
    dek = xchacha_open(d["kek"], nonce_wrap, wrapped, aad_wrap)
    assert len(dek) == 32
    print("  wrapped_dek -> DEK = %s" % dek.hex())

    # Header tag: empty plaintext, AAD_HEADER = L_HEADER || header[0:118].
    aad_header = vk.L_HEADER + hdr[:118]
    nonce_header = prefix + be64(0xC000000000000000)
    try:
        pt = xchacha_open(dek, nonce_header, header_tag, aad_header)
    except ValueError:
        raise SystemExit("FAIL: header_tag does not authenticate")
    assert pt == b""
    print("  header_tag authenticates (DEK, counter 3*2^62, AAD_HEADER)")
    H = hashlib.sha256(hdr).digest()
    print("  H = SHA-256(header[0:134]) = %s" % H.hex())

    # Walk records until a Footer record.
    pos = 134
    index = 0
    total = 0
    prev_tag = b"\x00" * 16
    saw_footer = False
    last_was_short = False
    sizes = []
    footer_plaintext = None
    while pos < len(raw):
        if pos + 8 > len(raw):
            raise SystemExit("FAIL: truncated record header at %d" % pos)
        R = raw[pos:pos + 8]
        typ, flags = R[0], R[1]
        reserved = struct.unpack(">H", R[2:4])[0]
        body_len = struct.unpack(">I", R[4:8])[0]
        if flags != 0 or reserved != 0:
            raise SystemExit("FAIL: non-zero record flags/reserved at %d" % pos)
        if pos + 8 + body_len > len(raw):
            raise SystemExit("FAIL: truncated record body at %d (need %d)" % (pos, body_len))
        body = raw[pos + 8:pos + 8 + body_len]
        if typ == 1:
            if last_was_short:
                raise SystemExit("FAIL: data record follows a short data record")
            if not (17 <= body_len <= 1048592):
                raise SystemExit("FAIL: data record body_len %d out of range" % body_len)
            L = body_len - 16
            aad = vk.L_CHUNK + R + H + be64(index) + prev_tag
            nonce = prefix + be64(index)
            pt = xchacha_open(dek, nonce, body, aad)
            assert len(pt) == L
            # The helper filled the plaintext with byte((i*37+11)&0xff); its
            # first bytes are enough to confirm the record order.
            base = total
            assert pt[:min(L, 64)] == bytes(((base + j) * 37 + 11) & 0xFF for j in range(min(L, 64)))
            if L < 1048576:
                last_was_short = True
            prev_tag = body[-16:]
            sizes.append(L)
            index += 1
            total += L
            pos += 8 + body_len
            print("  data record %d: L=%d body_len=%d, tag OK" % (index - 1, L, body_len))
            continue
        if typ == 2:
            if body_len != 48:
                raise SystemExit("FAIL: Footer body_len %d != 48" % body_len)
            aad = vk.L_FOOTER + R + H + be64(index) + be64(total) + prev_tag
            nonce = prefix + be64(0x8000000000000000)
            pt = xchacha_open(dek, nonce, body, aad)
            footer_plaintext = pt
            assert pt[0:16] == vk.L_EOF, "Footer EOF label mismatch"
            fn, ftotal = struct.unpack(">QQ", pt[16:32])
            assert fn == index and ftotal == total, (fn, index, ftotal, total)
            pos += 8 + body_len
            saw_footer = True
            print("  Footer: plaintext=%s (L_EOF(16) || n=%d || total=%d), tag OK" % (pt.hex(), fn, ftotal))
            break
        raise SystemExit("FAIL: unknown record type %d at %d" % (typ, pos))

    if not saw_footer:
        raise SystemExit("FAIL: no Footer found")
    if pos != len(raw):
        raise SystemExit("FAIL: %d trailing bytes after Footer" % (len(raw) - pos))
    if expected_len is not None:
        assert total == expected_len, (total, expected_len)
    # SPEC length formula: Header(134) + sum(L+24) + Footer(8+48).
    want_len = 134 + sum(L + 24 for L in sizes) + 56
    assert len(raw) == want_len, (len(raw), want_len)
    print("  records=%d total_plaintext=%d archive_len=%d (134 + sum(L+24) + 56) OK" %
          (len(sizes), total, len(raw)))
    return {"n": index, "total": total, "length": len(raw), "dek": dek.hex(),
            "kek": d["kek"].hex(), "H": H.hex(), "footer_plaintext": footer_plaintext.hex()}


def main(argv):
    ok = aead_selfcheck()
    if not ok:
        return 1
    if len(argv) < 2:
        print("usage: verify_archive.py ARCHIVE [EXPECTED_PLAINTEXT_LEN]")
        return 2
    expected = int(argv[2]) if len(argv) > 2 else None
    t0 = time.time()
    verify_archive(argv[1], expected)
    print("verified in %.2fs" % (time.time() - t0))
    print("RESULT: PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
