"""Check whether a CRC-invalid, stored 7z member can be committed by ctzip."""
import hashlib
import json
import shutil
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parent
WS = ROOT.parents[2]
BIN = WS / "cantong-cipher" / "bin" / "ctzip-windows-amd64.exe"
SEVEN = Path(r"C:\Program Files\7-Zip\7z.exe")
WORK = ROOT / "_work" / "sevenz-crc"


def run(argv):
    p = subprocess.run([str(a) for a in argv], stdin=subprocess.DEVNULL,
                       stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60)
    return p.returncode, p.stdout.decode("utf-8", "replace"), p.stderr.decode("utf-8", "replace")


def main():
    if WORK.exists():
        shutil.rmtree(WORK)
    WORK.mkdir(parents=True)
    src = WORK / "src"
    src.mkdir()
    plain = (b"UNIQUE-REVIEW-7Z-STORED-CONTENT-" + bytes(range(32))) * 4
    (src / "important.txt").write_bytes(plain)
    arc = WORK / "stored.7z"
    rc, out, err = run([SEVEN, "a", "-t7z", "-mx=0", arc, "important.txt"], )
    # -mx=0 needs cwd, run again from src if required.
    if rc or not arc.exists():
        p = subprocess.run([str(SEVEN), "a", "-t7z", "-mx=0", str(arc), "important.txt"],
                           cwd=str(src), stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                           stderr=subprocess.PIPE, timeout=60)
        rc = p.returncode
        out = p.stdout.decode("utf-8", "replace")
        err = p.stderr.decode("utf-8", "replace")
    results = {"sevenzip_create": {"rc": rc, "stdout": out[-1200:], "stderr": err[-300:]}}
    b = bytearray(arc.read_bytes())
    pos = b.find(plain[:64])
    results["needle_offset"] = pos
    if pos < 0:
        results["error"] = "plaintext block not found; no mutation attempted"
    else:
        b[pos + 5] ^= 0x01  # inside the stored content, CRC no longer matches
        bad = WORK / "crc-invalid.7z"
        bad.write_bytes(b)
        rc, out, err = run([SEVEN, "t", bad])
        results["sevenzip_test_bad_archive"] = {"rc": rc, "stdout": out[-1000:], "stderr": err[-300:]}
        dst = WORK / "ctzip-out"
        rc, out, err = run([BIN, "extract", bad, "-o", dst])
        results["ctzip_extract"] = {"rc": rc, "stdout": out, "stderr": err,
                                     "committed": dst.exists(),
                                     "staging": [p.name for p in WORK.iterdir() if ".ctzip-partial-" in p.name]}
        if dst.exists():
            got = (dst / "important.txt").read_bytes()
            results["content"] = {"equal_to_source": got == plain,
                                  "sha256_source": hashlib.sha256(plain).hexdigest(),
                                  "sha256_got": hashlib.sha256(got).hexdigest(),
                                  "differing_offsets": [i for i, (x, y) in enumerate(zip(plain, got)) if x != y][:20]}
    print(json.dumps(results, ensure_ascii=False, indent=2))
    (ROOT / "probe_7z_crc_results.json").write_text(json.dumps(results, ensure_ascii=False, indent=2), encoding="utf-8")


if __name__ == "__main__":
    main()
