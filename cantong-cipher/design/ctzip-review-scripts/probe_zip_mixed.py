"""Append an unencrypted member to the public AES ZIP and test generic extract."""
import json
import shutil
import subprocess
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent
WS = ROOT.parents[2]
BIN = WS / "cantong-cipher" / "bin" / "ctzip-windows-amd64.exe"
WORK = ROOT / "_work" / "zip"
mixed = WORK / "mixed-injected.portable.zip"
shutil.copyfile(WORK / "review.portable.zip", mixed)
with zipfile.ZipFile(mixed, "a", compression=zipfile.ZIP_DEFLATED) as z:
    z.writestr("injected.txt", b"unencrypted attacker-chosen content\n")
outdir = WORK / "mixed-extract"
if outdir.exists():
    shutil.rmtree(outdir)
p = subprocess.run([str(BIN), "extract", str(mixed), "-o", str(outdir),
                    "--password-file", str(WORK / "bridge-key.test-only.txt")],
                   stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60)
res = {"rc": p.returncode, "stdout": p.stdout.decode("utf-8", "replace"),
       "stderr": p.stderr.decode("utf-8", "replace"), "out_exists": outdir.exists(),
       "injected_exists": (outdir / "injected.txt").exists(),
       "injected_content": (outdir / "injected.txt").read_text(encoding="utf-8") if (outdir / "injected.txt").exists() else None}
print(json.dumps(res, ensure_ascii=False, indent=2))
(ROOT / "probe_zip_mixed_results.json").write_text(json.dumps(res, ensure_ascii=False, indent=2), encoding="utf-8")
