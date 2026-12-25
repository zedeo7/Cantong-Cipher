"""Independent, review-only probes for the public CTZIP test export.

All work stays under ctzip-review-scripts/_work.  The Bridge Key is an
ephemeral throw-away test value and is never logged or passed on the command
line by ctzip.  References to the review-only 7z are for observation only.
"""
import hashlib
import json
import os
import shutil
import struct
import subprocess
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent
WS = ROOT.parents[2]
BIN = WS / "cantong-cipher" / "bin" / "ctzip-windows-amd64.exe"
FIX = WS / "cantong-cipher" / "design" / "ctzip-interop-fixtures"
WORK = ROOT / "_work" / "zip"
SEVEN = Path(r"C:\Program Files\7-Zip\7z.exe")
PUB = FIX / "payload"
VAULT = FIX / "results" / "candidate-export" / "fixture-vault.avlt"
RECIP = FIX / "results" / "candidate-export" / "fixture-recipient.json"
PASS = FIX / "results" / "candidate-export" / "vault-passphrase.txt"


def run(argv):
    p = subprocess.run([str(a) for a in argv], stdin=subprocess.DEVNULL,
                       stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=90)
    return p.returncode, p.stdout.decode("utf-8", "replace"), p.stderr.decode("utf-8", "replace")


def main():
    if WORK.exists():
        shutil.rmtree(WORK)
    WORK.mkdir(parents=True)
    zp = WORK / "review.portable.zip"
    kp = WORK / "review.portable.ctkey"
    results = {}
    rc, out, err = run([BIN, "export-portable", PUB, "-o", zp, "--to", RECIP])
    results["export"] = {"rc": rc, "stdout": out, "stderr": err,
                         "files": sorted(p.name for p in WORK.iterdir())}
    if rc:
        print(json.dumps(results, ensure_ascii=False, indent=2))
        return
    rc, out, err = run([BIN, "key-unlock", "-i", kp, "--vault", VAULT, "--passphrase-file", PASS, "--reveal"])
    results["reveal"] = {"rc": rc, "stderr": err, "shape_ok": len(out) == 65 and out.endswith("\n")}
    key = out.strip()
    assert len(key) == 64
    raw_key = bytes.fromhex(key)
    results["key_not_plaintext_in_outputs"] = {
        "ascii_zip": key.encode() not in zp.read_bytes(),
        "binary_zip": raw_key not in zp.read_bytes(),
        "ascii_ctkey": key.encode() not in kp.read_bytes(),
        "binary_ctkey": raw_key not in kp.read_bytes(),
    }
    keyfile = WORK / "bridge-key.test-only.txt"
    keyfile.write_text(key + "\n", encoding="ascii")
    rc, out, err = run([BIN, "key-unlock", "-i", kp, "--vault", VAULT, "--passphrase-file", PASS,
                        "--portable", zp, "--verify-only"])
    results["verify_default_no_key"] = {"rc": rc, "stdout": out, "stderr": err, "contains_key": key in out}
    rc, out, err = run([BIN, "key-unlock", "-i", kp, "--vault", VAULT, "--passphrase-file", PASS, "--portable", zp])
    results["verify_summary_no_key"] = {"rc": rc, "stdout": out, "stderr": err, "contains_key": key in out}

    zp0 = zp.read_bytes()
    with zipfile.ZipFile(zp) as z:
        regular = [i for i in z.infolist() if not i.is_dir()]
        info = regular[0]
        start = info.header_offset
        nlen, elen = struct.unpack_from("<HH", zp0, start + 26)
        data_start = start + 30 + nlen + elen
        tag_pos = data_start + info.compress_size - 1
        cipher_pos = data_start + 16 + 2
        results["target"] = {"name": info.filename, "method": info.compress_type,
                             "flags": hex(info.flag_bits), "compressed": info.compress_size,
                             "uncompressed": info.file_size, "header_offset": start,
                             "local_name_len": nlen, "local_extra_len": elen}

    # Only the authentication tag changes; all metadata and plaintext are intact.
    t = bytearray(zp0)
    t[tag_pos] ^= 1
    tagzip = WORK / "hmac-tag-flipped.portable.zip"
    tagzip.write_bytes(t)
    rc, out, err = run([BIN, "key-unlock", "-i", kp, "--vault", VAULT, "--passphrase-file", PASS,
                        "--portable", tagzip, "--verify-only"])
    results["hmac_tag_flip_verify"] = {"rc": rc, "stdout": out, "stderr": err}
    outdir = WORK / "hmac-extract"
    rc, out, err = run([BIN, "extract", tagzip, "-o", outdir, "--password-file", keyfile])
    results["hmac_tag_flip_extract"] = {"rc": rc, "stdout": out, "stderr": err,
                                         "out_exists": outdir.exists(),
                                         "staging": [p.name for p in WORK.iterdir() if ".ctzip-partial-" in p.name]}

    # A ciphertext bit mutation (not a tag mutation).
    t = bytearray(zp0)
    t[cipher_pos] ^= 1
    ctxzip = WORK / "ciphertext-flipped.portable.zip"
    ctxzip.write_bytes(t)
    rc, out, err = run([BIN, "extract", ctxzip, "-o", WORK / "cipher-extract", "--password-file", keyfile])
    results["ciphertext_flip_extract"] = {"rc": rc, "out_exists": (WORK / "cipher-extract").exists(),
                                          "stderr": err[:250]}

    # Same-length local-header name mutation. Central directory is unchanged.
    local_name = zp0[start + 30:start + 30 + nlen].decode("utf-8")
    alt = "EVILXX.txt" if local_name == "README.txt" else ("X" * nlen)
    assert len(alt.encode()) == nlen
    t = bytearray(zp0)
    t[start + 30:start + 30 + nlen] = alt.encode()
    lhzip = WORK / "local-name-mismatch.portable.zip"
    lhzip.write_bytes(t)
    rc, out, err = run([BIN, "key-unlock", "-i", kp, "--vault", VAULT, "--passphrase-file", PASS,
                        "--portable", lhzip, "--verify-only"])
    results["local_name_mismatch_verify"] = {"rc": rc, "stdout": out, "stderr": err,
                                               "central": local_name, "local": alt}
    if SEVEN.exists():
        rc7, out7, err7 = run([SEVEN, "l", "-slt", f"-p{key}", lhzip])
        results["local_name_mismatch_7z_list"] = {
            "rc": rc7, "stderr": err7[-500:],
            "central_name_visible": local_name in out7, "local_name_visible": alt in out7,
        }
        dst = WORK / "sevenzip-mismatch"
        rc7, out7, err7 = run([SEVEN, "x", "-y", f"-o{dst}", f"-p{key}", lhzip])
        results["local_name_mismatch_7z_extract"] = {
            "rc": rc7, "stderr": err7[-500:], "files": sorted(str(p.relative_to(dst)) for p in dst.rglob("*") if p.is_file()) if dst.exists() else [],
        }

    # Arbitrary bytes after EOCD: not covered by the manifest or per-member HMAC.
    trailzip = WORK / "trailing.portable.zip"
    trailzip.write_bytes(zp0 + b"REVIEW-TRAILING-BYTES")
    rc, out, err = run([BIN, "key-unlock", "-i", kp, "--vault", VAULT, "--passphrase-file", PASS,
                        "--portable", trailzip, "--verify-only"])
    results["trailing_bytes_verify"] = {"rc": rc, "stdout": out, "stderr": err}
    if SEVEN.exists():
        rc7, out7, err7 = run([SEVEN, "t", f"-p{key}", trailzip])
        results["trailing_bytes_7z_test"] = {"rc": rc7, "stderr": err7[-500:]}

    # A fresh export must use distinct key material.
    zp2 = WORK / "second.portable.zip"
    kp2 = WORK / "second.portable.ctkey"
    rc, out, err = run([BIN, "export-portable", PUB, "-o", zp2, "--to", RECIP])
    rc2, out2, err2 = run([BIN, "key-unlock", "-i", kp2, "--vault", VAULT, "--passphrase-file", PASS, "--reveal"])
    results["second_export"] = {"export_rc": rc, "reveal_rc": rc2, "distinct_key": out2.strip() != key,
                                 "reveal_shape_ok": len(out2) == 65}
    print(json.dumps(results, ensure_ascii=False, indent=2))
    (ROOT / "probe_zip_results.json").write_text(json.dumps(results, ensure_ascii=False, indent=2), encoding="utf-8")


if __name__ == "__main__":
    main()
