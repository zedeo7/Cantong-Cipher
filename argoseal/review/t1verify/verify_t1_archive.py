#!/usr/bin/env python3
"""Optional end-to-end independent authentication of a T1 / T1X archive.

The KDF comes from verify_t1_kat.py (pure Python, KAT-validated), XChaCha20-
Poly1305 from ../verify_archive.py (pure Python, draft A.3.1 validated) and the
T64-1 inverse (for suite 3) from verify_t64.py (pure Python, independent KAT).
The archive must have been produced by gen_t1_archive.go, i.e. by the
production T1Seal/T1XSeal with KAT cost parameters (64 KiB, t=1, p=1, rom=8)
and the KAT passphrase/keyfile, from the deterministic 'ABCDEFG' pattern.

Checks: Header fields/domain, KDF, wrapped_dek, header_tag, every data record
(AEAD, T64 inverse for T1X, Frame header, raw/DEFLATE/zstd decode, chained
AAD), Footer and EOF n/total, no trailing bytes, and the length formula
134 + sum(8 + body_len) + 56.

Usage: python verify_t1_archive.py ARCHIVE SUITE EXPECTED_PLAINTEXT_LEN
"""
import hashlib
import struct
import subprocess
import sys
import time
import zlib
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent))
import verify_t1_kat as t1  # noqa: E402
import verify_t64 as t64    # noqa: E402
import verify_archive as va  # noqa: E402

PASS = b"correct horse battery staple"
KEYFILE = b"ARGOSEAL1-test-keyfile"
BASE = b"ABCDEFG"


def be64(x):
    return struct.pack(">Q", x)


def u32(b, o):
    return struct.unpack_from(">I", b, o)[0]


def u16(b, o):
    return struct.unpack_from(">H", b, o)[0]


def expected_plain(total, length):
    return bytes(65 + ((total + j) % 7) for j in range(length))


def main(argv):
    if len(argv) != 4:
        print("usage: verify_t1_archive.py ARCHIVE SUITE EXPECTED_PLAINTEXT_LEN")
        return 2
    path, want_suite, want_len = argv[1], int(argv[2]), int(argv[3])
    raw = Path(path).read_bytes()
    print("\narchive: %s (%d bytes), expected suite=%d, plaintext=%d" % (path, len(raw), want_suite, want_len))
    assert len(raw) >= 190
    hdr = raw[:134]
    assert hdr[0:8] == b"ARGSEAL2"
    version = u16(hdr, 8)
    suite = u16(hdr, 10)
    kdf_id = u16(hdr, 12)
    flags = u16(hdr, 14)
    kind, transform = hdr[16], hdr[17]
    header_len = u32(hdr, 18)
    chunk = u32(hdr, 22)
    m, t, threads = u32(hdr, 26), u32(hdr, 30), hdr[34]
    reserved1 = hdr[35]
    rom = u16(hdr, 36)
    salt, prefix = hdr[38:54], hdr[54:70]
    wrapped, htag = hdr[70:118], hdr[118:134]
    print("  version=%d suite=%d kdf=%d flags=%d kind=%d transform=%d" % (version, suite, kdf_id, flags, kind, transform))
    print("  header_len=%d chunk=%d m=%d t=%d p=%d reserved1=%d rom_rounds=%d" % (header_len, chunk, m, t, threads, reserved1, rom))
    assert version == 2 and kdf_id == 2 and flags == 0 and kind in (1, 2)
    assert suite == want_suite and suite in (2, 3)
    assert transform == (0 if suite == 2 else 1)
    assert header_len == 134 and chunk == 1048576 and reserved1 == 0
    assert (m, t, threads, rom) == (64, 1, 1, 8)
    kctx = hdr[:54]
    assert kctx == bytes.fromhex("4152475345414c32") + hdr[8:54]

    d = t1.derive_t1(PASS, KEYFILE, kctx, salt, rom, m, t, threads)
    print("  KCTX = %s" % kctx.hex())
    print("  KEK  = %s" % d["kek"].hex())
    aad_wrap = t1.L2_WRAP + kctx + prefix
    nonce_wrap = prefix + be64(0x4000000000000000)
    dek = va.xchacha_open(d["kek"], nonce_wrap, wrapped, aad_wrap)
    assert len(dek) == 32
    print("  wrapped_dek -> DEK = %s" % dek.hex())
    try:
        pt = va.xchacha_open(dek, prefix + be64(0xC000000000000000), htag, t1.L2_HEADER + hdr[:118])
    except ValueError:
        raise SystemExit("FAIL: header_tag does not authenticate")
    assert pt == b""
    print("  header_tag authenticates (DEK, AAD_HEADER, counter 3*2^62)")
    H = hashlib.sha256(hdr).digest()
    print("  H = SHA-256(header[0:134]) = %s" % H.hex())
    keys = None
    if suite == 3:
        keys = t64.expand_keys(dek, H)
        print("  T64 TK = %s" % keys["tk"].hex())

    pos = 134
    index = 0
    total = 0
    prev_tag = b"\x00" * 16
    saw_footer = False
    last_short = False
    sizes = []
    codecs_used = set()
    while pos < len(raw):
        if pos + 8 > len(raw):
            raise SystemExit("FAIL: truncated record header at %d" % pos)
        R = raw[pos:pos + 8]
        typ, rflags, reserved, body_len = R[0], R[1], u16(R, 2), u32(R, 4)
        if rflags != 0 or reserved != 0:
            raise SystemExit("FAIL: non-zero record flags/reserved at %d" % pos)
        if pos + 8 + body_len > len(raw):
            raise SystemExit("FAIL: truncated record body at %d" % pos)
        body = raw[pos + 8:pos + 8 + body_len]
        if typ == 1:
            if last_short:
                raise SystemExit("FAIL: data record follows a short decoded record")
            if not (25 <= body_len <= 1048600):
                raise SystemExit("FAIL: body_len %d out of [25, 1048600]" % body_len)
            encoded_len = body_len - 24
            if not (1 <= encoded_len <= 1048576):
                raise SystemExit("FAIL: encoded_len %d out of range" % encoded_len)
            aad = t1.L2_CHUNK + R + H + be64(index) + prev_tag
            frame_star = va.xchacha_open(dek, prefix + be64(index), body, aad)
            if len(frame_star) != 8 + encoded_len:
                raise SystemExit("FAIL: decrypted Frame* length %d != 8+encoded_len" % len(frame_star))
            frame = t64.frame_inverse(frame_star, keys) if suite == 3 else frame_star
            if len(frame) < 8 or len(frame) != 8 + encoded_len:
                raise SystemExit("FAIL: Frame length mismatch")
            fver, codec, fflags, fres = frame[0], frame[1], frame[2], frame[3]
            decoded_len = u32(frame, 4)
            payload = frame[8:]
            if fver != 1 or fflags != 0 or fres != 0:
                raise SystemExit("FAIL: Frame version/flags/reserved invalid")
            if codec not in (0, 1, 2):
                raise SystemExit("FAIL: unknown Frame codec %d" % codec)
            if not (1 <= decoded_len <= 1048576):
                raise SystemExit("FAIL: decoded_len %d out of range" % decoded_len)
            if codec == 0:
                if encoded_len != decoded_len:
                    raise SystemExit("FAIL: raw encoded_len != decoded_len")
                plain = payload
            elif codec == 1:
                if encoded_len >= decoded_len:
                    raise SystemExit("FAIL: DEFLATE encoded_len >= decoded_len")
                obj = zlib.decompressobj(-15)
                out = obj.decompress(payload, decoded_len + 1)
                if len(out) != decoded_len or not obj.eof or obj.unconsumed_tail or obj.unused_data:
                    raise SystemExit("FAIL: raw DEFLATE strict decode failed (len=%d eof=%s unconsumed=%d unused=%d)" %
                                     (len(out), obj.eof, len(obj.unconsumed_tail), len(obj.unused_data)))
                plain = out
            else:
                if encoded_len >= decoded_len:
                    raise SystemExit("FAIL: zstd encoded_len >= decoded_len")
                if payload[:4] != bytes.fromhex("28b52ffd"):
                    raise SystemExit("FAIL: zstd magic missing")
                proc = subprocess.run(["zstd", "-d", "-c", "-q"], input=payload, stdout=subprocess.PIPE,
                                      stderr=subprocess.PIPE)
                if proc.returncode != 0:
                    raise SystemExit("FAIL: zstd CLI decode failed: %r" % proc.stderr[:200])
                plain = proc.stdout
                if len(plain) != decoded_len:
                    raise SystemExit("FAIL: zstd output %d != decoded_len %d" % (len(plain), decoded_len))
            if plain != expected_plain(total, decoded_len):
                raise SystemExit("FAIL: decoded plaintext mismatch at record %d" % index)
            codecs_used.add(codec)
            if decoded_len < 1048576:
                last_short = True
            prev_tag = body[-16:]
            sizes.append((codec, decoded_len, encoded_len))
            index += 1
            total += decoded_len
            pos += 8 + body_len
            print("  data record %d: codec=%d decoded_len=%d encoded_len=%d body_len=%d, tag+decode OK" %
                  (index - 1, codec, decoded_len, encoded_len, body_len))
            continue
        if typ == 2:
            if body_len != 48:
                raise SystemExit("FAIL: Footer body_len %d != 48" % body_len)
            aad = t1.L2_FOOTER + R + H + be64(index) + be64(total) + prev_tag
            pt = va.xchacha_open(dek, prefix + be64(0x8000000000000000), body, aad)
            if len(pt) != 32 or pt[:16] != t1.L2_EOF:
                raise SystemExit("FAIL: Footer plaintext/EOF invalid")
            fn, ftotal = struct.unpack_from(">QQ", pt, 16)
            if fn != index or ftotal != total:
                raise SystemExit("FAIL: Footer counters %d/%d != %d/%d" % (fn, ftotal, index, total))
            pos += 8 + body_len
            saw_footer = True
            print("  Footer: plaintext=%s (L2_EOF(16) || n=%d || total=%d), tag OK" % (pt.hex(), fn, ftotal))
            break
        raise SystemExit("FAIL: unknown record type %d at %d" % (typ, pos))
    if not saw_footer:
        raise SystemExit("FAIL: no Footer")
    if pos != len(raw):
        raise SystemExit("FAIL: %d trailing bytes" % (len(raw) - pos))
    if total != want_len:
        raise SystemExit("FAIL: total %d != expected %d" % (total, want_len))
    want_archive = 134 + 56 + sum(32 + enc for _, _, enc in sizes)
    if len(raw) != want_archive:
        raise SystemExit("FAIL: archive length %d != formula %d" % (len(raw), want_archive))
    print("  records=%d total_plaintext=%d archive_len=%d = 134 + 56 + sum(32+encoded_len) OK" %
          (len(sizes), total, len(raw)))
    print("  codecs used: %s" % sorted(codecs_used))
    print("RESULT: PASS")
    return 0


if __name__ == "__main__":
    t0 = time.time()
    rc = main(sys.argv)
    print("elapsed %.2fs" % (time.time() - t0))
    sys.exit(rc)
