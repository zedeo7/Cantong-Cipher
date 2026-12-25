"""Check wrong-password handling for a 7z Copy+AES archive (test credentials only)."""
import json
import shutil
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parent
WS = ROOT.parents[2]
BIN = WS / "cantong-cipher" / "bin" / "ctzip-windows-amd64.exe"
SEVEN = Path(r"C:\Program Files\7-Zip\7z.exe")
WORK = ROOT / "_work" / "sevenz-aes-copy"


def run(argv, cwd=None):
    p = subprocess.run([str(a) for a in argv], cwd=str(cwd) if cwd else None, stdin=subprocess.DEVNULL,
                       stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60)
    return p.returncode, p.stdout.decode("utf-8", "replace"), p.stderr.decode("utf-8", "replace")


def main():
    if WORK.exists():
        shutil.rmtree(WORK)
    (WORK / "src").mkdir(parents=True)
    src = WORK / "src"
    plain = (b"PUBLIC-REVIEW-AES-COPY-PLAINTEXT-" + bytes(range(32))) * 4
    (src / "important.txt").write_bytes(plain)
    arc = WORK / "aes-copy.7z"
    correct = "review-throwaway-correct-password"
    wrong = "review-throwaway-wrong-password"
    p, out, err = run([SEVEN, "a", "-t7z", "-mx=0", "-mhe=off", f"-p{correct}", str(arc), "important.txt"], src)
    result = {"create_rc": p, "create_tail": out[-500:], "create_err": err[-300:]}
    for label, pw in (("correct", correct), ("wrong", wrong)):
        kf = WORK / f"{label}.txt"
        kf.write_text(pw + "\n", encoding="utf-8")
        dst = WORK / f"ctzip-{label}"
        rc, out, err = run([BIN, "extract", arc, "-o", dst, "--password-file", kf])
        item = {"rc": rc, "stdout": out, "stderr": err, "committed": dst.exists(),
                "staging": [p.name for p in WORK.iterdir() if ".ctzip-partial-" in p.name]}
        if dst.exists():
            got = (dst / "important.txt").read_bytes()
            item["equal_to_source"] = got == plain
            item["got_hex_prefix"] = got[:48].hex()
        result[f"ctzip_{label}"] = item
        t_rc, t_out, t_err = run([SEVEN, "t", f"-p{pw}", arc])
        result[f"7z_test_{label}"] = {"rc": t_rc, "stderr": t_err[-300:]}
    print(json.dumps(result, ensure_ascii=False, indent=2))
    (ROOT / "probe_7z_aes_copy_results.json").write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")


if __name__ == "__main__":
    main()
