#!/usr/bin/env python3
"""Independent verification of the CTZIP interoperability fixtures.

This script does NOT import or execute any CTZIP code.  Expected names, sizes,
modes and SHA-256 values come from expected/manifest.json, which is built from
the public payload tree by prepare_fixtures.py.

Available checks:
  * plain TAR: Python tarfile (members, modes, contents)
  * plain ZIP: Python zipfile (members, Unix modes, contents)
  * WinZip AES ZIP (AE-1/AE-2): a small stdlib-only reader in this file
    (PBKDF2-HMAC-SHA1, AES-CTR, HMAC-SHA1-80).  It is a verification helper,
    not a production extractor and not constant-time/audited.
  * 7z/RAR, including encrypted 7z and RAR: external 7z.exe extraction and
    exit-code checks; RAR additionally via UnRAR.exe when available.
  * negative tests: wrong password fails; legacy ZipCrypto is classified as
    ZipCrypto and rejected by the AES-only reader even with the bridge key.

pyzipper is optional.  If it is importable (for example from ./_pydeps), a
small positive/negative probe is recorded; its absence does not hide the
stdlib AE reader's cryptographic checks (see results/pyzipper-probe.txt for
the recorded installation/network limitation on the fixture host).
"""
from __future__ import annotations

import argparse
import datetime
import hashlib
import hmac
import json
import os
import platform
import shutil
import struct
import subprocess
import sys
import tarfile
import tempfile
import zipfile
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parent
MANIFEST = ROOT / "expected" / "manifest.json"
RESULTS = ROOT / "results"
WORK = ROOT / "_work"


# --- Pure-Python AES-256 block cipher (encryption only) + CTR keystream ---------
def _xtime(a: int) -> int:
    return ((a << 1) & 0xFF) ^ (0x1B if (a & 0x80) else 0)


def _gmul(a: int, b: int) -> int:
    p = 0
    for _ in range(8):
        if b & 1:
            p ^= a
        a = _xtime(a)
        b >>= 1
    return p


def _gf_pow(a: int, n: int) -> int:
    r = 1
    while n:
        if n & 1:
            r = _gmul(r, a)
        a = _gmul(a, a)
        n >>= 1
    return r


def _rotl8(x: int, n: int) -> int:
    return ((x << n) | (x >> (8 - n))) & 0xFF


def _build_sbox():
    box = []
    for x in range(256):
        inv = 0 if x == 0 else _gf_pow(x, 254)
        s = inv
        for n in (1, 2, 3, 4):
            s ^= _rotl8(inv, n)
        box.append(s ^ 0x63)
    return box


_SBOX = _build_sbox()


class AesBlockCipher:
    """AES forward direction (the SPI for AES-CTR uses encryption only)."""

    def __init__(self, key: bytes):
        if len(key) not in (16, 24, 32):
            raise ValueError("AES key must be 16/24/32 bytes")
        self.nk = len(key) // 4
        self.rounds = self.nk + 6
        w = [list(key[4 * i:4 * i + 4]) for i in range(self.nk)]
        rcon = 1
        for i in range(self.nk, 4 * (self.rounds + 1)):
            temp = w[i - 1][:]
            if i % self.nk == 0:
                temp = temp[1:] + temp[:1]
                temp = [_SBOX[b] for b in temp]
                temp[0] ^= rcon
                rcon = _xtime(rcon)
            elif self.nk > 6 and i % self.nk == 4:
                temp = [_SBOX[b] for b in temp]
            w.append([w[i - self.nk][j] ^ temp[j] for j in range(4)])
        self.round_keys = [sum(w[4 * r:4 * r + 4], []) for r in range(self.rounds + 1)]

    def encrypt_block(self, block: bytes) -> bytes:
        if len(block) != 16:
            raise ValueError("block must be 16 bytes")
        s = list(block)
        rk = self.round_keys
        for i in range(16):
            s[i] ^= rk[0][i]
        for rnd in range(1, self.rounds):
            s = [_SBOX[b] for b in s]
            t = s[:]
            for row in range(1, 4):
                for col in range(4):
                    s[4 * col + row] = t[4 * ((col + row) % 4) + row]
            for col in range(4):
                i = 4 * col
                a0, a1, a2, a3 = s[i:i + 4]
                s[i + 0] = _xtime(a0) ^ (_xtime(a1) ^ a1) ^ a2 ^ a3
                s[i + 1] = a0 ^ _xtime(a1) ^ (_xtime(a2) ^ a2) ^ a3
                s[i + 2] = a0 ^ a1 ^ _xtime(a2) ^ (_xtime(a3) ^ a3)
                s[i + 3] = (_xtime(a0) ^ a0) ^ a1 ^ a2 ^ _xtime(a3)
            for i in range(16):
                s[i] ^= rk[rnd][i]
        s = [_SBOX[b] for b in s]
        t = s[:]
        for row in range(1, 4):
            for col in range(4):
                s[4 * col + row] = t[4 * ((col + row) % 4) + row]
        for i in range(16):
            s[i] ^= rk[self.rounds][i]
        return bytes(s)


def aes_ctr_xor(key: bytes, data: bytes) -> bytes:
    """WinZip AES-CTR: AES-CTR, 128-bit little-endian counter, initial value 1."""
    cipher = AesBlockCipher(key)
    out = bytearray()
    counter = 1
    for off in range(0, len(data), 16):
        keystream = cipher.encrypt_block(counter.to_bytes(16, "little"))
        chunk = data[off:off + 16]
        out.extend(a ^ b for a, b in zip(chunk, keystream))
        counter += 1
    return bytes(out)


class FixtureError(Exception):
    pass


class NotWinZipAES(FixtureError):
    pass


class AESAuthError(FixtureError):
    pass


# --- ZIP metadata / WinZip AES reader ----------------------------------------
def _extra_fields(extra: bytes) -> dict:
    fields = {}
    off = 0
    while off < len(extra):
        if off + 4 > len(extra):
            raise FixtureError("truncated ZIP extra field header")
        hid, hlen = struct.unpack_from("<HH", extra, off)
        val = extra[off + 4:off + 4 + hlen]
        if len(val) != hlen:
            raise FixtureError("truncated ZIP extra field body")
        fields[hid] = val
        off += 4 + hlen
    return fields


def _parse_aes_extra(val: bytes | None) -> dict | None:
    if val is None:
        return None
    if len(val) != 7:
        raise FixtureError("bad 0x9901 AES extra length %d" % len(val))
    version, vendor, strength, actual_method = struct.unpack("<H2sBH", val)
    return {
        "vendor_version": version,
        "vendor_id": vendor.decode("latin1"),
        "strength": strength,
        "actual_method": actual_method,
    }


def _effective_zip_name(raw_name: bytes, flags: int, fields: dict) -> str:
    """Resolve the display name the way an interoperable ZIP reader must.

    Python's zipfile only implements the UTF-8 flag (bit 11) and CP437.  7-Zip
    21.07 and WinRAR 6.00 on a Chinese-locale Windows host instead write the
    raw name in the local code page (GBK) and add Info-ZIP Unicode Path Extra
    Field 0x7075 carrying CRC32(raw name) + UTF-8 name.  Refuse a malformed
    extra rather than silently picking a mojibake name.
    """
    if 0x7075 in fields:
        val = fields[0x7075]
        if len(val) < 5 or val[0] != 1:
            raise FixtureError("bad Info-ZIP Unicode Path extra")
        want_crc = struct.unpack_from("<I", val, 1)[0]
        if want_crc != (zlib.crc32(raw_name) & 0xFFFFFFFF):
            raise FixtureError("0x7075 Unicode Path CRC does not match raw ZIP name")
        try:
            return val[5:].decode("utf-8")
        except UnicodeDecodeError as exc:
            raise FixtureError("0x7075 Unicode Path is not UTF-8: %s" % exc)
    if flags & 0x800:
        try:
            return raw_name.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise FixtureError("UTF-8-flagged ZIP name is not UTF-8: %s" % exc)
    return raw_name.decode("cp437")


def zip_classify(path: Path):
    """Return (overall_kind, entries) from central directory + local headers."""
    entries = []
    unicode_path_entries = 0
    with zipfile.ZipFile(path, "r") as zf:
        infos = zf.infolist()
        raw = path.read_bytes()
        for zi in infos:
            ex = _extra_fields(zi.extra)
            aes = _parse_aes_extra(ex.get(0x9901))
            # Cross-check with the local header, because the local header is what
            # an extractor consumes for the payload and extra fields.
            off = zi.header_offset
            if raw[off:off + 4] != b"PK\x03\x04":
                raise FixtureError("bad local header signature for %r" % zi.filename)
            (l_ver, l_flags, l_method, l_crc, l_csize, l_usize) = struct.unpack_from(
                "<HHHIII", raw, off + 4
            )
            nlen, xlen = struct.unpack_from("<HH", raw, off + 26)
            local_name_raw = raw[off + 30:off + 30 + nlen]
            local_extra = raw[off + 30 + nlen:off + 30 + nlen + xlen]
            local_fields = _extra_fields(local_extra)
            local_aes = _parse_aes_extra(local_fields.get(0x9901))
            if local_aes != aes or l_flags != zi.flag_bits or l_method != zi.compress_type:
                raise FixtureError("local/central AES metadata mismatch for %r" % zi.filename)
            central_name_raw = zi.filename.encode("utf-8" if zi.flag_bits & 0x800 else "cp437")
            effective_name = _effective_zip_name(central_name_raw, zi.flag_bits, ex)
            if _effective_zip_name(local_name_raw, l_flags, local_fields) != effective_name:
                raise FixtureError("local/central ZIP name mismatch for %r" % zi.filename)
            if 0x7075 in ex or 0x7075 in local_fields:
                unicode_path_entries += 1
            is_dir = effective_name.endswith("/")
            if is_dir:
                if zi.flag_bits & 1:
                    raise FixtureError("directory entry unexpectedly encrypted: %r" % zi.filename)
                entry = {"name": effective_name.rstrip("/"), "is_dir": True,
                         "method": zi.compress_type, "flags": zi.flag_bits}
                entries.append(entry)
                continue

            if zi.flag_bits & 1:
                if zi.compress_type == 99:
                    if aes is None or aes["vendor_id"] != "AE":
                        raise FixtureError("method 99 without WinZip AE extra: %r" % zi.filename)
                    if aes["strength"] not in (1, 2, 3):
                        raise FixtureError("unknown AES strength %d" % aes["strength"])
                    if aes["vendor_version"] not in (1, 2):
                        raise FixtureError("unknown WinZip AE vendor version %d" % aes["vendor_version"])
                    keybits = {1: 128, 2: 192, 3: 256}[aes["strength"]]
                    kind = "aes%d_ae%d" % (keybits, aes["vendor_version"])
                    if aes["vendor_version"] == 2 and zi.CRC != 0:
                        raise FixtureError("AE-2 member has non-zero CRC: %r" % zi.filename)
                elif zi.compress_type in (0, 8) and aes is None:
                    # Traditional PKWARE ZipCrypto.  Not WinZip AES despite bit 0.
                    kind = "zipcrypto_legacy"
                    aes = None
                else:
                    kind = "encrypted_other"
            else:
                if zi.compress_type == 99:
                    raise FixtureError("method 99 member is not flagged as encrypted")
                kind = "none"
            entry = {
                "name": effective_name,
                "is_dir": False,
                "kind": kind,
                "method": zi.compress_type,
                "flags": zi.flag_bits,
                "crc": zi.CRC,
                "compress_size": zi.compress_size,
                "file_size": zi.file_size,
                "header_offset": zi.header_offset,
                "data_offset": off + 30 + nlen + xlen,
                "aes": aes,
            }
            entries.append(entry)

    kinds = sorted({e["kind"] for e in entries if not e["is_dir"]})
    if kinds and all(k.startswith("aes") for k in kinds):
        strengths = sorted({e["aes"]["strength"] for e in entries if not e["is_dir"]})
        if len(strengths) == 1:
            bits = {1: 128, 2: 192, 3: 256}[strengths[0]]
            overall = kinds[0] if len(kinds) == 1 else ("aes%d_ae_mixed" % bits)
        else:
            overall = "mixed:" + ",".join(kinds)
    else:
        overall = kinds[0] if len(kinds) == 1 else ("mixed:" + ",".join(kinds) if kinds else "empty")
    return overall, entries, unicode_path_entries


def decrypt_winzip_aes_zip(path: Path, password: str) -> dict:
    """Decrypt and verify every regular member with WinZip AES (AE-1 or AE-2).

    Raises NotWinZipAES for ZipCrypto/plain ZIP, AESAuthError for a bad password
    or failed verification, FixtureError for malformed metadata.
    """
    overall, entries, _unicode_path_entries = zip_classify(path)
    if not overall.startswith("aes"):
        raise NotWinZipAES("ZIP is %s, not WinZip AES" % overall)
    enc_pw = password.encode("utf-8")
    raw = path.read_bytes()
    result = {}
    with zipfile.ZipFile(path, "r") as zf:
        for e in entries:
            if e["is_dir"]:
                continue
            aes = e["aes"]
            strength = aes["strength"]
            version = aes["vendor_version"]
            actual_method = aes["actual_method"]
            salt_len = {1: 8, 2: 12, 3: 16}[strength]
            key_len = {1: 16, 2: 24, 3: 32}[strength]
            blob = raw[e["data_offset"]:e["data_offset"] + e["compress_size"]]
            if len(blob) != e["compress_size"]:
                raise FixtureError("truncated member data: %r" % e["name"])
            if e["compress_size"] < salt_len + 2 + 10:
                raise FixtureError("AES member too short: %r" % e["name"])
            salt = blob[:salt_len]
            pw_verify = blob[salt_len:salt_len + 2]
            ciphertext = blob[salt_len + 2:-10]
            auth_code = blob[-10:]
            dk = hashlib.pbkdf2_hmac("sha1", enc_pw, salt, 1000, dklen=2 * key_len + 2)
            enc_key = dk[:key_len]
            mac_key = dk[key_len:2 * key_len]
            dk_verify = dk[2 * key_len:2 * key_len + 2]
            if not hmac.compare_digest(pw_verify, dk_verify):
                raise AESAuthError("password verification failed for %r" % e["name"])
            mac = hmac.new(mac_key, ciphertext, hashlib.sha1).digest()[:10]
            if not hmac.compare_digest(mac, auth_code):
                raise AESAuthError("HMAC-SHA1-80 mismatch for %r" % e["name"])
            compressed = aes_ctr_xor(enc_key, ciphertext)
            if actual_method == 0:
                plain = compressed
            elif actual_method == 8:
                plain = zlib.decompress(compressed, -15)
            else:
                raise FixtureError("unsupported actual compression method %d" % actual_method)
            if len(plain) != e["file_size"]:
                raise FixtureError("uncompressed size mismatch for %r" % e["name"])
            crc = zlib.crc32(plain) & 0xFFFFFFFF
            if version == 1:
                if crc != e["crc"]:
                    raise FixtureError("AE-1 CRC mismatch for %r" % e["name"])
            elif version == 2:
                if e["crc"] != 0:
                    raise FixtureError("AE-2 CRC field is not zero for %r" % e["name"])
            result[e["name"]] = {
                "data": plain,
                "sha256": hashlib.sha256(plain).hexdigest(),
                "ae_version": version,
                "strength": strength,
                "actual_method": actual_method,
                "mac_bits": 80,
            }
    return {"overall": overall, "members": result}


# --- Tree comparison ----------------------------------------------------------
def scan_tree(root: Path):
    dirs = set()
    files = {}
    for base, dnames, fnames in os.walk(root, followlinks=False):
        bp = Path(base)
        for dn in dnames:
            p = bp / dn
            if p.is_symlink():
                raise FixtureError("extracted symlink directory: %s" % p)
            dirs.add(p.relative_to(root).as_posix())
        for fn in fnames:
            p = bp / fn
            if p.is_symlink() or not p.is_file():
                raise FixtureError("extracted non-regular file: %s" % p)
            data = p.read_bytes()
            files[p.relative_to(root).as_posix()] = {
                "size": len(data), "sha256": hashlib.sha256(data).hexdigest()
            }
    return dirs, files


def compare_tree(root: Path, payload: dict) -> list:
    problems = []
    dirs, files = scan_tree(root)
    expected_files = {f["path"]: f for f in payload["files"]}
    expected_dirs = set(payload["dirs"])
    if set(files) != set(expected_files):
        problems.append("file set mismatch: missing=%r extra=%r" % (
            sorted(set(expected_files) - set(files)), sorted(set(files) - set(expected_files))))
    for name in sorted(set(files) & set(expected_files)):
        if files[name]["size"] != expected_files[name]["size"]:
            problems.append("size mismatch: %s (%d != %d)" % (name, files[name]["size"], expected_files[name]["size"]))
        if files[name]["sha256"] != expected_files[name]["sha256"]:
            problems.append("sha256 mismatch: %s" % name)
    if dirs != expected_dirs:
        problems.append("directory set mismatch: missing=%r extra=%r" % (
            sorted(expected_dirs - dirs), sorted(dirs - expected_dirs)))
    return problems


def run_tool(argv, timeout=90):
    p = subprocess.run(
        [str(a) for a in argv], stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=timeout,
    )
    return p.returncode, p.stdout.decode("utf-8", errors="replace")


# --- pyzipper optional probe -------------------------------------------------
def pyzipper_probe(roc: Path, manifest: dict) -> dict:
    report = {"available": False}
    try:
        sys.path.insert(0, str(ROOT / "_pydeps"))
        import pyzipper  # type: ignore
    except Exception as exc:
        report["reason"] = "import failed: %s: %s" % (type(exc).__name__, exc)
        return report
    report["available"] = True
    report["version"] = getattr(pyzipper, "__version__", "unknown")
    aes_zip = roc / "samples" / "aes256_ae2_7zip.zip"
    key = manifest["passwords"]["bridge_key"]
    try:
        with pyzipper.AESZipFile(aes_zip) as zf:
            zf.setpassword(key.encode("utf-8"))
            names = zf.namelist()
            read = {}
            for n in names:
                if not n.endswith("/"):
                    data = zf.read(n)
                    read[n] = hashlib.sha256(data).hexdigest()
        report["read_ae2"] = {"ok": True, "member_count": len(names), "sha256": read}
    except Exception as exc:
        report["read_ae2"] = {"ok": False, "error": "%s: %s" % (type(exc).__name__, exc)}
    try:
        with pyzipper.AESZipFile(aes_zip) as zf:
            zf.setpassword(b"wrong-password")
            zf.read("README.txt")
        report["wrong_password_rejected"] = False
    except Exception as exc:
        report["wrong_password_rejected"] = True
        report["wrong_password_error"] = type(exc).__name__
    # Write probe: write an AE-2 archive into _work, then read it back through
    # the same library.  This is an independent-library write test only.
    try:
        probe_dir = Path(tempfile.mkdtemp(prefix="pyzipper-", dir=str(WORK)))
        out = probe_dir / "pyzipper-write-probe.zip"
        with pyzipper.AESZipFile(out, "w", compression=pyzipper.ZIP_DEFLATED,
                                encryption=pyzipper.WZ_AES) as zf:
            zf.setpassword(key.encode("utf-8"))
            zf.setencryption(pyzipper.WZ_AES, nbits=256)
            zf.writestr("probe/hello.txt", b"pyzipper public write probe\n")
            zf.writestr("\u8bf4\u660e.txt", "pyzipper \u5199\u5165\u63a2\u9488\n".encode("utf-8"))
        with pyzipper.AESZipFile(out) as zf:
            zf.setpassword(key.encode("utf-8"))
            ok = zf.read("probe/hello.txt") == b"pyzipper public write probe\n"
        report["write_ae2_roundtrip"] = {"ok": ok, "file": str(out.relative_to(ROOT)),
                                         "note": "probe archive is in _work and may be deleted"}
    except Exception as exc:
        report["write_ae2_roundtrip"] = {"ok": False, "error": "%s: %s" % (type(exc).__name__, exc)}
    return report


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--7z", dest="sevenzip", default=os.environ.get("CTZIP_7Z", r"C:\Program Files\7-Zip\7z.exe"))
    ap.add_argument("--unrar", default=os.environ.get("CTZIP_UNRAR", r"C:\Program Files\WinRAR\UnRAR.exe"))
    ap.add_argument("--skip-tools", action="store_true", help="only run the stdlib tar/zip/AES checks")
    ap.add_argument("--keep-work", action="store_true")
    args = ap.parse_args()

    roc = ROOT
    manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
    payload = manifest["payload"]
    expected_files = {f["path"]: f for f in payload["files"]}
    pw = manifest["passwords"]
    sevenzip = Path(args.sevenzip)
    unrar = Path(args.unrar)
    RESULTS.mkdir(exist_ok=True)
    if WORK.exists():
        shutil.rmtree(WORK)
    WORK.mkdir(parents=True)

    checks = []

    def add(name, ok, detail=""):
        checks.append({"name": name, "ok": bool(ok), "detail": detail})
        print(("[PASS] " if ok else "[FAIL] ") + name + ((" :: " + detail) if detail and not ok else ""))

    def check_tree_with_7z(label, archive: Path, password=None):
        out = Path(tempfile.mkdtemp(prefix="7z-", dir=str(WORK)))
        argv = [sevenzip, "x", "-y", "-bd", "-o" + str(out)]
        if password is not None:
            argv.append("-p" + password)
        argv.append(archive)
        rc, text = run_tool(argv)
        problems = []
        if rc != 0:
            problems.append("7z exit=%d output=%r" % (rc, text[-500:]))
        else:
            problems = compare_tree(out, payload)
        add(label, not problems, "; ".join(problems))
        shutil.rmtree(out, ignore_errors=True)
        return rc, text

    def expect_tool_failure(label, argv):
        rc, text = run_tool(argv)
        add(label, rc != 0, "unexpected exit 0: %s" % text[-300:])
        return rc, text

    add("payload manifest is public-only and passwords are public fixture keys",
        manifest.get("public_only") is True and len(pw["bridge_key"]) == 64, "")

    # Validate payload source tree itself against the manifest.
    payload_dir = roc / "payload"
    add("payload tree matches manifest before archive checks", not compare_tree(payload_dir, payload),
        "; ".join(compare_tree(payload_dir, payload)))

    # Expected fixture list is driven by the manifest, but classification comes from inspecting bytes.
    for fx in manifest["fixtures"]:
        archive = roc / fx["file"]
        name = Path(fx["file"]).name
        fmt = fx["format"]
        enc = fx["encryption"]
        if not archive.is_file():
            add("fixture exists: " + name, False, str(archive))
            continue
        add("fixture exists: " + name, True)
        magic = archive.read_bytes()[:8]
        if fmt == "tar":
            ok_magic = len(magic) >= 8 and archive.read_bytes()[257:262] == b"ustar"
            add(name + " has ustar magic at 257", ok_magic)
            with tarfile.open(archive, "r:") as tf:
                members = tf.getmembers()
                files = {}
                dirs = set()
                problems = []
                for ti in members:
                    if ti.isdir():
                        dirs.add(ti.name.rstrip("/"))
                    elif ti.isreg():
                        data = tf.extractfile(ti).read()
                        files[ti.name] = {"size": len(data), "sha256": hashlib.sha256(data).hexdigest(),
                                          "mode": ti.mode}
                        exp_mode = int(expected_files[ti.name]["mode"], 8)
                        if (ti.mode & 0o777) != exp_mode:
                            problems.append("mode mismatch %s: %o != %o" % (ti.name, ti.mode & 0o777, exp_mode))
                    else:
                        problems.append("unexpected member type: %s" % ti.name)
                if set(files) != set(expected_files):
                    problems.append("tar file set mismatch")
                for n in sorted(set(files) & set(expected_files)):
                    if files[n]["sha256"] != expected_files[n]["sha256"] or files[n]["size"] != expected_files[n]["size"]:
                        problems.append("tar content mismatch: " + n)
                if dirs != set(payload["dirs"]):
                    problems.append("tar dir set mismatch: missing=%r extra=%r" % (
                        sorted(set(payload["dirs"]) - dirs), sorted(dirs - set(payload["dirs"]))))
                add(name + ": stdlib tar member set/modes/sha256 match payload", not problems, "; ".join(problems))
            if not args.skip_tools:
                check_tree_with_7z(name + ": 7z extraction matches payload", archive)
            continue

        if fmt == "zip":
            overall, entries, unicode_path_entries = zip_classify(archive)
            if unicode_path_entries:
                add("%s: Info-ZIP Unicode Path extra 0x7075 CRC+UTF-8 resolved for %d entries" % (
                    name, unicode_path_entries), True)
            expected_kind_ok = False
            if enc == "none":
                expected_kind_ok = overall == "none"
            elif enc == "aes256_ae2":
                expected_kind_ok = overall == "aes256_ae2"
            elif enc == "aes256_ae":
                expected_kind_ok = overall in ("aes256_ae1", "aes256_ae2", "aes256_ae_mixed")
            elif enc == "zipcrypto_legacy":
                expected_kind_ok = overall == "zipcrypto_legacy"
            add("%s: independent ZIP classification %r matches expected %r" % (name, overall, enc),
                expected_kind_ok, "got %r" % overall)
            reg = [e for e in entries if not e["is_dir"]]
            dirs = {e["name"] for e in entries if e["is_dir"]}
            problems = []
            if {e["name"] for e in reg} != set(expected_files):
                problems.append("regular member set mismatch: missing=%r extra=%r" % (
                    sorted(set(expected_files) - {e["name"] for e in reg}),
                    sorted({e["name"] for e in reg} - set(expected_files))))
            if dirs != set(payload["dirs"]):
                problems.append("directory member set mismatch: missing=%r extra=%r" % (
                    sorted(set(payload["dirs"]) - dirs), sorted(dirs - set(payload["dirs"]))))
            for e in reg:
                if e["name"] in expected_files and e["file_size"] != expected_files[e["name"]]["size"]:
                    problems.append("declared size mismatch: " + e["name"])
            add(name + ": exact ZIP member set (files + dirs) and declared sizes", not problems, "; ".join(problems))

            if overall == "none":
                with zipfile.ZipFile(archive) as zf:
                    for e in reg:
                        data = zf.read(e["name"])
                        if hashlib.sha256(data).hexdigest() != expected_files.get(e["name"], {}).get("sha256"):
                            problems.append("content sha256 mismatch: " + e["name"])
                        # Verify Unix executable mode bits stored by the plain ZIP fixture.
                        mode = (zf.getinfo(e["name"]).external_attr >> 16) & 0o777
                        want = int(expected_files[e["name"]]["mode"], 8)
                        if mode != want:
                            problems.append("ZIP mode mismatch %s: %o != %o" % (e["name"], mode, want))
                add(name + ": stdlib zipfile content/mode checks", not problems, "; ".join(problems))
            elif overall in ("aes256_ae1", "aes256_ae2", "aes256_ae_mixed"):
                key = pw["bridge_key"]
                try:
                    res = decrypt_winzip_aes_zip(archive, key)
                    problems = []
                    if set(res["members"]) != set(expected_files):
                        problems.append("decrypted regular member set mismatch")
                    for n, got in res["members"].items():
                        exp = expected_files.get(n)
                        if exp is None or got["sha256"] != exp["sha256"]:
                            problems.append("decrypted sha256 mismatch: " + n)
                    add("%s: stdlib pure-Python WinZip AES reads %s, %d files match SHA-256" % (
                        name, res["overall"], len(res["members"])), not problems, "; ".join(problems))
                except Exception as exc:
                    add(name + ": pure-Python WinZip AES decrypts and authenticates", False,
                        "%s: %s" % (type(exc).__name__, exc))
                try:
                    decrypt_winzip_aes_zip(archive, pw["wrong_password_for_negative_tests"])
                    add(name + ": pure-Python AES reader rejects wrong password", False, "wrong key unexpectedly accepted")
                except AESAuthError as exc:
                    add(name + ": pure-Python AES reader rejects wrong password", True, str(exc))
                except Exception as exc:
                    add(name + ": pure-Python AES reader rejects wrong password", False,
                        "unexpected %s: %s" % (type(exc).__name__, exc))
                # Cross-tool: 7-Zip CLI must also read it with the right password and reject a wrong one.
                if not args.skip_tools:
                    check_tree_with_7z(name + ": 7z extracts AES ZIP and matches payload", archive, key)
                    expect_tool_failure(name + ": 7z rejects wrong password for AES ZIP",
                                        [sevenzip, "x", "-y", "-bd", "-p" + pw["wrong_password_for_negative_tests"],
                                         "-o" + str(Path(tempfile.mkdtemp(prefix="7zbad-", dir=str(WORK)))), archive])
            elif overall == "zipcrypto_legacy":
                try:
                    decrypt_winzip_aes_zip(archive, pw["bridge_key"])
                    add(name + ": AES-only reader refuses ZipCrypto even with bridge key", False,
                        "ZipCrypto accepted by AES reader")
                except NotWinZipAES as exc:
                    add(name + ": AES-only reader refuses ZipCrypto even with bridge key", True, str(exc))
                except Exception as exc:
                    add(name + ": AES-only reader refuses ZipCrypto even with bridge key", False,
                        "unexpected %s: %s" % (type(exc).__name__, exc))
                if not args.skip_tools:
                    check_tree_with_7z(name + ": 7z extracts legacy ZipCrypto only with its own legacy password",
                                       archive, pw["zipcrypto_legacy"])
                    expect_tool_failure(name + ": 7z rejects bridge key on ZipCrypto fixture",
                                        [sevenzip, "x", "-y", "-bd", "-p" + pw["bridge_key"],
                                         "-o" + str(Path(tempfile.mkdtemp(prefix="7zbad-", dir=str(WORK)))), archive])
                    expect_tool_failure(name + ": 7z rejects wrong password on ZipCrypto fixture",
                                        [sevenzip, "x", "-y", "-bd", "-p" + pw["wrong_password_for_negative_tests"],
                                         "-o" + str(Path(tempfile.mkdtemp(prefix="7zbad-", dir=str(WORK)))), archive])
            else:
                add(name + ": unexpected ZIP kind " + overall, False)
            continue

        if fmt in ("7z", "rar"):
            if fmt == "7z":
                add(name + ": 7z magic at offset 0", magic[:6] == bytes.fromhex("377abcaf271c"))
            else:
                add(name + ": RAR5 magic at offset 0", magic == bytes.fromhex("526172211a070100"))
            if args.skip_tools:
                continue
            if not sevenzip.is_file():
                add(name + ": 7z tool available", False, str(sevenzip))
                continue
            # Listing checks (method, header encryption behaviour).
            list_argv = [sevenzip, "l", "-slt", archive]
            key = pw["bridge_key"]
            if enc == "none":
                rc, text = run_tool(list_argv)
                add(name + ": 7z lists without password", rc == 0, "exit=%d %r" % (rc, text[-300:]))
                if fmt == "7z" and "bcj" in name:
                    add(name + ": listing method shows BCJ + LZMA2", "BCJ" in text and "LZMA2" in text,
                        text[:300])
                elif fmt == "7z":
                    add(name + ": listing method shows LZMA2", "LZMA2" in text, text[:300])
                check_tree_with_7z(name + ": 7z extraction matches payload", archive)
            elif enc in ("aes256_header_encrypted", "rar5_aes256_header_encrypted"):
                rc, text = run_tool(list_argv)  # no -p, stdin is DEVNULL
                add(name + ": 7z listing WITHOUT password fails (header/names encrypted)", rc != 0,
                    "unexpected exit=0, output=%r" % text[:300])
                rc, text = run_tool(list_argv + ["-p" + key])
                ok = rc == 0 and ("7zAES" in text if fmt == "7z" else True)
                add(name + ": 7z lists WITH fixture key" + (" and shows 7zAES" if fmt == "7z" else ""), ok,
                    "exit=%d %r" % (rc, text[:300]))
                if fmt == "7z":
                    add(name + ": listing method shows LZMA2 + 7zAES", "LZMA2" in text and "7zAES" in text)
                check_tree_with_7z(name + ": 7z extracts encrypted archive with key; payload matches",
                                   archive, key)
                expect_tool_failure(name + ": 7z rejects wrong password",
                                    list_argv + ["-o" + str(Path(tempfile.mkdtemp(prefix="7zbad-", dir=str(WORK))))]
                                    if False else
                                    [sevenzip, "x", "-y", "-bd", "-p" + pw["wrong_password_for_negative_tests"],
                                     "-o" + str(Path(tempfile.mkdtemp(prefix="7zbad-", dir=str(WORK)))), archive])
            elif enc == "aes256_data_only":
                rc, text = run_tool(list_argv)
                add(name + ": 7z lists names WITHOUT password (data-only encryption)", rc == 0,
                    "exit=%d %r" % (rc, text[-300:]))
                add(name + ": data-only 7z still exposes a plaintext filename", "README.txt" in text,
                    text[:300])
                rc, text = run_tool(list_argv + ["-p" + key])
                add(name + ": 7z lists WITH key and shows LZMA2 + 7zAES", rc == 0 and "LZMA2" in text and "7zAES" in text,
                    "exit=%d" % rc)
                check_tree_with_7z(name + ": 7z extracts data-only encrypted archive with key; payload matches",
                                   archive, key)
                expect_tool_failure(name + ": 7z rejects extraction without password",
                                    [sevenzip, "x", "-y", "-bd", "-o" + str(Path(tempfile.mkdtemp(
                                        prefix="7zbad-", dir=str(WORK)))), archive])
                expect_tool_failure(name + ": 7z rejects wrong password on data-only archive",
                                    [sevenzip, "x", "-y", "-bd", "-p" + pw["wrong_password_for_negative_tests"],
                                     "-o" + str(Path(tempfile.mkdtemp(prefix="7zbad-", dir=str(WORK)))), archive])
            # RAR: second independent CLI (UnRAR) for both plain and encrypted fixtures.
            if fmt == "rar" and unrar.is_file():
                def unrar_extract(label, with_pw):
                    out = Path(tempfile.mkdtemp(prefix="unrar-", dir=str(WORK)))
                    pwd_arg = "-p" + with_pw if with_pw is not None else "-p-"
                    rc, text = run_tool([unrar, "x", "-o+", "-y", pwd_arg, archive, str(out) + os.sep])
                    problems = []
                    if rc != 0:
                        problems.append("unrar exit=%d output=%r" % (rc, text[-400:]))
                    else:
                        problems = compare_tree(out, payload)
                    add(label, not problems, "; ".join(problems))
                    shutil.rmtree(out, ignore_errors=True)
                    return rc
                if enc == "none":
                    unrar_extract(name + ": UnRAR extraction matches payload", None)
                else:
                    unrar_extract(name + ": UnRAR extraction with key matches payload", key)
                    out = Path(tempfile.mkdtemp(prefix="unrarbad-", dir=str(WORK)))
                    rc, text = run_tool([unrar, "x", "-o+", "-y", "-p" + pw["wrong_password_for_negative_tests"],
                                         archive, str(out) + os.sep])
                    add(name + ": UnRAR rejects wrong password", rc != 0,
                        "unexpected exit 0; output=%r" % text[-300:])
                    shutil.rmtree(out, ignore_errors=True)
            continue

    # Optional pyzipper probe.
    pz = pyzipper_probe(roc, manifest)
    add("pyzipper optional probe", True, "availability recorded in report (not a pass/fail fixture check)")

    all_ok = all(c["ok"] for c in checks)
    report = {
        "schema": "ctzip-interop-fixtures-verify/1",
        "checked_at_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "host_python": sys.version.replace("\n", " "),
        "host_platform": platform.platform(),
        "all_checks_passed": all_ok,
        "total_checks": len(checks),
        "failed_checks": [c for c in checks if not c["ok"]],
        "checks": checks,
        "pyzipper": pz,
        "limits": [
            "No CTZIP code was invoked; this checks fixtures, not a CTZIP implementation.",
            "7z/RAR encrypted payloads were verified only by the external 7z.exe/UnRAR.exe CLIs, not by a stdlib parser.",
            "The pure-Python AES reader in this script is an independent verification helper, not audited production code.",
            "No WinRAR GUI interaction, no WinRAR >= 7.13 release matrix, no UOS host test was done.",
        ],
    }
    (RESULTS / "verify-report.json").write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n",
                                                encoding="utf-8")
    print("TOTAL checks=%d failed=%d all_ok=%s" % (len(checks), len(report["failed_checks"]), all_ok))
    if not args.keep_work:
        shutil.rmtree(WORK, ignore_errors=True)
    return 0 if all_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
