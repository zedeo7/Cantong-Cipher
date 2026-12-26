"""Independent black-box probe for CTZIP Lens using public throw-away fixtures."""
import hashlib
import json
import os
import shutil
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parent
WS = ROOT.parents[2]
BIN = WS / "cantong-cipher" / "bin" / "ctzip-windows-amd64.exe"
FIX = WS / "cantong-cipher" / "design" / "ctzip-interop-fixtures" / "results" / "candidate-export"
VAULT = FIX / "fixture-vault.avlt"
RECIP = FIX / "fixture-recipient.json"
PASS = FIX / "vault-passphrase.txt"
WORK = ROOT / "_work" / "lens"


def run(args, timeout=60, cwd=None):
    e = os.environ.copy()
    e["TEMP"] = e["TMP"] = str(ROOT / "tmp")
    p = subprocess.run([str(x) for x in args], cwd=str(cwd) if cwd else None, env=e,
                       stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout)
    return p.returncode, p.stdout, p.stderr


def text(b):
    return b.decode("utf-8", "replace")


def main():
    if WORK.exists():
        shutil.rmtree(WORK)
    work = WORK / "work"
    src = WORK / "input"
    work.mkdir(parents=True)
    src.mkdir()
    zh = "第一行：文献检索\nSecond Line ALPHA\n第三行：中文\n"
    gbk_text = "中文文献检索\nGBK 行\n"
    (src / "zh.txt").write_bytes(zh.encode("utf-8"))
    (src / "gbk.txt").write_bytes(gbk_text.encode("gbk"))
    (src / "binary.txt").write_bytes(b"fake\x00binary\n\x01\x02\n")
    (src / "skip.bin").write_bytes(b"not a default text extension\n")
    archive = work / "review.ctar"
    rc, out, err = run([BIN, "pack", "--to=" + str(RECIP), "--output=" + str(archive), "--profile=fast", "--", src], cwd=work)
    r = {"pack": {"rc": rc, "stdout": text(out), "stderr": text(err), "sha256": hashlib.sha256(archive.read_bytes()).hexdigest() if archive.exists() else None}}
    if rc:
        print(json.dumps(r, ensure_ascii=False, indent=2)); return
    base = [BIN, "lens", "--vault=" + str(VAULT), "--passphrase-file=" + str(PASS)]
    before = sorted(p.name for p in work.iterdir())

    def one(label, extra, tamper=None, pass_override=None, expect=0):
        a = archive
        if tamper is not None:
            a = work / (label + ".ctar")
            b = bytearray(archive.read_bytes())
            if tamper == "footer_last":
                b[-1] ^= 1
            elif tamper == "truncate_last":
                b = b[:-1]
            a.write_bytes(b)
        args = list(base)
        if pass_override is not None:
            args[args.index("--passphrase-file=" + str(PASS))] = "--passphrase-file=" + str(pass_override)
        args += [str(a)] + extra
        code, o, e = run(args, cwd=work)
        item = {"rc": code, "stdout_len": len(o), "stdout": text(o)[:4000], "stderr": text(e)[:1200],
                "stdout_has_plaintext": ("文献检索" in text(o)), "stderr_has_plaintext": ("文献检索" in text(e))}
        r[label] = item
        return code, o, e

    code, out, err = one("query_utf8_auto", ["--query=文献"], expect=0)
    code, out, err = one("query_json", ["--query=文献", "--json"], expect=0)
    try: r["query_json"]["parsed"] = json.loads(text(out))
    except Exception as ex: r["query_json"]["parse_error"] = str(ex)
    one("list", ["--list"], expect=0)
    code, out, err = one("show_gbk", ["--show=gbk.txt"], expect=0)
    r["show_gbk"]["equals_expected_utf8"] = out == gbk_text.encode("utf-8")
    one("show_utf8", ["--show=zh.txt"], expect=0)
    one("regex_case_insensitive", ["--query=^second", "--regex"], expect=0)
    one("case_sensitive_no_hit", ["--query=second", "--case-sensitive"], expect=0)
    one("max_hits_1", ["--query=文献", "--max-hits=1"], expect=0)
    one("max_output_small", ["--list", "--max-output=64"], expect=7)
    one("show_binary_not_found", ["--show=binary.txt"], expect=4)

    wrong = ROOT / "_work" / "wrong-passphrase.txt"
    wrong.write_text("public-review-wrong-passphrase\n", encoding="utf-8")
    for label, extra, tamper, pf in [
        ("tamper_footer_query", ["--query=文献"], "footer_last", None),
        ("tamper_footer_list", ["--list"], "footer_last", None),
        ("tamper_footer_show", ["--show=gbk.txt"], "footer_last", None),
        ("tamper_footer_json", ["--query=文献", "--json"], "footer_last", None),
        ("tamper_footer_maxhits1", ["--query=文献", "--max-hits=1"], "footer_last", None),
        ("truncate_last_query", ["--query=文献"], "truncate_last", None),
        ("wrong_pass_query", ["--query=文献"], None, wrong),
        ("wrong_pass_show", ["--show=zh.txt"], None, wrong),
    ]:
        one(label, extra, tamper=tamper, pass_override=pf)
    after = [p.name for p in work.iterdir() if p.name not in ("review.ctar",) and not p.name.endswith(".ctar")]
    r["work_files_before"] = before
    r["work_files_after_excluding_mutants"] = after
    r["archive_sha256_after"] = hashlib.sha256(archive.read_bytes()).hexdigest()
    print(json.dumps(r, ensure_ascii=False, indent=2))
    (ROOT / "probe_lens_results.json").write_text(json.dumps(r, ensure_ascii=False, indent=2), encoding="utf-8")


if __name__ == "__main__":
    main()
