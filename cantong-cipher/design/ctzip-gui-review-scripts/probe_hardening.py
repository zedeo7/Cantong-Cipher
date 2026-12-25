"""Review-only probes for dictionary caps, compressed-size caps, and true boundaries."""
import json
import re
import shutil
import struct
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parent
WS = ROOT.parents[2]
BIN = WS / "cantong-cipher" / "bin" / "ctzip-windows-amd64.exe"
FIX = WS / "cantong-cipher" / "design" / "ctzip-interop-fixtures" / "results" / "candidate-export"
HARD = WS / "argoseal" / "cmd" / "ctzip" / "testdata" / "hardening"
SEVEN = Path(r"C:\Program Files\7-Zip\7z.exe")
WORK = ROOT / "_work" / "hardening"
MAX = 256 << 20


def run(argv, cwd=None, timeout=90):
    p = subprocess.run([str(a) for a in argv], cwd=str(cwd) if cwd else None, stdin=subprocess.DEVNULL,
                       stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout)
    return p.returncode, p.stdout.decode("utf-8", "replace"), p.stderr.decode("utf-8", "replace")


def first_central(data, predicate):
    eocd = data.rfind(b"PK\x05\x06")
    cd_off = struct.unpack_from("<I", data, eocd + 16)[0]
    entries = struct.unpack_from("<H", data, eocd + 10)[0]
    out = []
    pos = cd_off
    for _ in range(entries):
        assert data[pos:pos + 4] == b"PK\x01\x02"
        flags, method = struct.unpack_from("<HH", data, pos + 8)
        csize, usize = struct.unpack_from("<II", data, pos + 20)
        nlen, xlen, clen = struct.unpack_from("<HHH", data, pos + 28)
        name = data[pos + 46:pos + 46 + nlen].decode("utf-8", "replace")
        if predicate(flags, method, name):
            out.append({"off": pos, "csize": csize, "usize": usize, "name": name})
        pos += 46 + nlen + xlen + clen
    return out


def mutate(src, dst, offset, value):
    b = bytearray(src)
    struct.pack_into("<I", b, offset, value)
    dst.write_bytes(b)


def summarize(rc, out, err, key=""):
    text = out + "\n" + err
    return {"rc": rc, "stdout_len": len(out), "stderr_tail": err.strip()[-220:],
            "key_in_output": bool(key and key in text)}


def main():
    if WORK.exists():
        shutil.rmtree(WORK)
    WORK.mkdir(parents=True)
    result = {}
    # Oversized real 7z fixtures, expected resource exit 7.
    for label, name in (("lzma2_96m", "lzma2_dict96m.7z"), ("lzma1_66m", "lzma1_dict66m.7z")):
        outdir = WORK / ("out-" + label)
        rc, out, err = run([BIN, "extract", HARD / name, "-o", outdir])
        result[label] = {"rc": rc, "committed": outdir.exists(),
                         "staging": [p.name for p in WORK.iterdir() if ".ctzip-partial-" in p.name],
                         "stderr_tail": err.strip()[-260:]}
    # Generate and actually decode in-cap boundaries, including very small output.
    src = WORK / "src"
    src.mkdir()
    # Input must exceed 64 MiB, otherwise 7z silently chooses a much smaller
    # dictionary even when d=64m was requested.
    (src / "cap.txt").write_bytes((b"PUBLIC-BOUNDARY-PROBE-" + bytes(range(32))) * ((65 << 20) // 52 + 1))
    for label, method in (("lzma2_64m", "lzma2:d=64m"), ("lzma1_64m", "lzma:d=64m")):
        arc = WORK / (label + ".7z")
        rc, out, err = run([SEVEN, "a", "-t7z", "-m0=" + method, "-ms=off", str(arc), "cap.txt"], cwd=src)
        info = {"create_rc": rc, "create_tail": out[-160:]}
        if rc == 0:
            lrc, lout, lerr = run([SEVEN, "l", "-slt", arc])
            info["method_lines"] = [ln.strip() for ln in lout.splitlines() if ln.strip().startswith("Method =")]
            dst = WORK / ("out-" + label)
            erc, eout, eerr = run([BIN, "extract", arc, "-o", dst])
            info.update({"extract_rc": erc, "committed": dst.exists(),
                         "content_ok": (dst / "cap.txt").read_bytes() == (src / "cap.txt").read_bytes() if dst.exists() else False,
                         "stderr_tail": eerr.strip()[-220:]})
        result[label] = info

    # Mutate only central-directory compressed size on the public portable export.
    zp = WORK / "portable-copy.zip"
    shutil.copyfile(FIX / "ctzip-fixture.portable.zip", zp)
    data = zp.read_bytes()
    ck = FIX / "ctzip-fixture.portable.ctkey"
    vault = FIX / "fixture-vault.avlt"
    vpass = FIX / "vault-passphrase.txt"
    key = (FIX / "revealed-test-bridge-key.txt").read_text(encoding="ascii").strip()
    keyfile = WORK / "public-test-key.txt"
    keyfile.write_text(key + "\n", encoding="ascii")
    regular = first_central(data, lambda f, m, n: (f & 1) != 0 and m == 99)
    result["zip_preflight"] = {
        "regular_member_count": len(regular),
        "first_member": regular[0]["name"] if regular else None,
        "actual_csize": regular[0]["csize"] if regular else None,
    }
    for label, value in (("over_max", MAX + 1), ("exact_max", MAX), ("uint32_max", 0xFFFFFFFF)):
        target = WORK / ("size-" + label + ".zip")
        mutate(data, target, regular[0]["off"] + 20, value)
        outdir = WORK / ("zip-extract-" + label)
        rc, out, err = run([BIN, "extract", target, "-o", outdir, "--password-file", keyfile])
        item = summarize(rc, out, err, key)
        item["committed"] = outdir.exists()
        item["staging"] = [p.name for p in WORK.iterdir() if ".ctzip-partial-" in p.name]
        rc2, out2, err2 = run([BIN, "key-unlock", "--input", ck, "--vault", vault, "--passphrase-file", vpass,
                               "--portable", target, "--reveal"])
        item["verify_rc"] = rc2
        item["verify_stdout_empty"] = out2 == ""
        item["verify_key_in_output"] = bool(key in out2 or key in err2)
        item["verify_stderr_tail"] = err2.strip()[-220:]
        result["zip_" + label] = item
    # A declaration smaller than the real encrypted member must not authenticate.
    target = WORK / "size-smaller.zip"
    mutate(data, target, regular[0]["off"] + 20, regular[0]["csize"] - 1)
    outdir = WORK / "zip-extract-smaller"
    rc, out, err = run([BIN, "extract", target, "-o", outdir, "--password-file", keyfile])
    item = summarize(rc, out, err, key)
    item["committed"] = outdir.exists()
    result["zip_smaller_by_one"] = item
    print(json.dumps(result, ensure_ascii=False, indent=2))
    (ROOT / "probe_hardening_results.json").write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")


if __name__ == "__main__":
    main()
