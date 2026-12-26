"""Independent black-box probe of 0.6.0 browser Lens API and multi-query CLI.

Uses only public throw-away fixture Vault/recipient files and a fresh review build.
"""
import http.client
import json
import os
import re
import shutil
import subprocess
import time
import urllib.parse
from pathlib import Path

ROOT = Path(__file__).resolve().parent
WS = ROOT.parents[2]
BIN = ROOT / "ctzip-review-0.6.exe"
FIX = WS / "cantong-cipher" / "design" / "ctzip-interop-fixtures" / "results" / "candidate-export"
VAULT, RECIP, PASS = FIX / "fixture-vault.avlt", FIX / "fixture-recipient.json", FIX / "vault-passphrase.txt"
WORK = ROOT / "_work" / "webui"


def run(args, timeout=90):
    p = subprocess.run([str(a) for a in args], cwd=str(WORK), stdin=subprocess.DEVNULL,
                       stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout)
    return p.returncode, p.stdout, p.stderr


def req(port, method, path, token=None, obj=None):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=120)
    h = {}
    if token:
        h["X-CTZIP-Token"] = token
    body = None
    if obj is not None:
        h["Content-Type"] = "application/json"
        body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
    c.request(method, path, body=body, headers=h)
    r = c.getresponse()
    raw = r.read()
    c.close()
    try: parsed = json.loads(raw.decode("utf-8"))
    except Exception: parsed = None
    return r.status, parsed, raw


def main():
    if WORK.exists():
        shutil.rmtree(WORK)
    work = WORK / "work"; src = WORK / "input"
    work.mkdir(parents=True); src.mkdir()
    (src / "zh.txt").write_bytes("第一行：文献检索\nSecond Line NEEDLE\n".encode("utf-8"))
    (src / "gbk.txt").write_bytes("中文文献检索\nGBK 行\n".encode("gbk"))
    (src / "binary.txt").write_bytes(b"secret\x00" + "文献\n".encode("utf-8"))
    bigline = "NEEDLE " + ("x" * 5000) + "\n"
    (src / "big.txt").write_bytes((bigline * 1000).encode("utf-8"))
    arc = work / "review.ctar"
    rc, out, err = run([BIN, "pack", "--to=" + str(RECIP), "--output=" + str(arc), "--profile=fast", "--", src])
    res = {"version": run([BIN, "--version"])[1].decode().strip(), "pack_rc": rc, "archive_bytes": arc.stat().st_size}
    p = subprocess.Popen([str(BIN), "gui", "--no-open", "--lang", "en"], cwd=str(work),
                         stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, encoding="utf-8", errors="replace",
                         env={**os.environ, "TEMP": str(ROOT / "tmp"), "TMP": str(ROOT / "tmp")})
    try:
        first = p.stdout.readline().strip()
        m = re.fullmatch(r"CTZIP GUI: (http://127\.0\.0\.1:(\d+)/#token=([A-Za-z0-9_-]{43}))", first)
        assert m, first
        port, token = int(m.group(2)), m.group(3)
        p.stdout.readline()
        base = {"action": "lens", "archive": str(arc), "vault": str(VAULT), "passphrase_file": str(PASS)}
        def call(label, extra):
            obj = dict(base); obj.update(extra)
            st, j, raw = req(port, "POST", "/api/run", token, obj)
            item = {"http": st, "ok": j.get("ok") if j else None, "code": j.get("code") if j else None,
                    "error_key": j.get("error_key") if j else None, "action": j.get("action") if j else None,
                    "output_len": len(j.get("output", "")) if j and isinstance(j.get("output"), str) else 0,
                    "output_truncated": j.get("output_truncated") if j else None,
                    "has_output_field": "output" in j if isinstance(j, dict) else None,
                    "message_len": len(j.get("message", "")) if j and isinstance(j.get("message"), str) else 0}
            res[label] = item
            return j, raw
        j,_ = call("search", {"lens_mode": "search", "query": "文献"})
        res["search"]["output"] = j.get("output", "")[:500]
        j,_ = call("list", {"lens_mode": "list"})
        res["list"]["output"] = j.get("output", "")[:500]
        j,_ = call("show_gbk", {"lens_mode": "show", "lens_path": "gbk.txt"})
        res["show_gbk"]["output"] = j.get("output", "")
        res["show_gbk"]["equals_expected"] = j.get("output") == "中文文献检索\nGBK 行\n"
        j,_ = call("search_big_truncation", {"lens_mode": "search", "query": "NEEDLE", "max_hits": "1000"})
        res["search_big_truncation"]["output_has_marker"] = "GUI stdout truncated" in j.get("output", "")
        res["search_big_truncation"]["hit_count_est"] = j.get("output", "").count("\nbig.txt:")
        res["search_big_truncation"]["output_has_plaintext"] = "NEEDLE" in j.get("output", "")
        # Mutants.
        b = bytearray(arc.read_bytes()); b[-1] ^= 1
        badarc = work / "tampered-footer.ctar"; badarc.write_bytes(b)
        oldarc = base["archive"]; base["archive"] = str(badarc)
        j,raw = call("tamper_footer_search", {"lens_mode": "search", "query": "文献"})
        res["tamper_footer_search"]["has_plaintext"] = "文献" in raw.decode("utf-8", "replace")
        j,_ = call("tamper_footer_list", {"lens_mode": "list"})
        j,_ = call("tamper_footer_show", {"lens_mode": "show", "lens_path": "gbk.txt"})
        base["archive"] = oldarc
        wrong = WORK / "wrong-passphrase.txt"; wrong.write_text("public-review-wrong-passphrase\n", encoding="utf-8")
        base["passphrase_file"] = str(wrong)
        j,_ = call("wrong_pass", {"lens_mode": "search", "query": "文献"})
        j,_ = call("wrong_pass_show", {"lens_mode": "show", "lens_path": "gbk.txt"})
        base["passphrase_file"] = str(PASS)
        # Request validation and isolation.
        cases = {
            "old_pack_with_lens_field": {"action": "pack", "input_dir": str(src), "out": str(work / "x.ctar"),
                                          "to": [str(RECIP)], "query": ""},
            "old_pack_with_max_hits": {"action": "pack", "input_dir": str(src), "out": str(work / "x.ctar"),
                                        "to": [str(RECIP)], "max_hits": 1},
            "list_with_query": dict(base, lens_mode="list", query="x"),
            "search_with_lens_path": dict(base, lens_mode="search", query="x", lens_path="zh.txt"),
            "missing_passphrase": {k: v for k, v in dict(base, lens_mode="list").items() if k != "passphrase_file"},
            "not_ctar_suffix": dict(base, lens_mode="list", archive=str(work / "x.zip")),
            "unknown_argv": dict(base, lens_mode="list", argv=["whoami"]),
            "bad_max_hits_float": dict(base, lens_mode="search", query="文", max_hits=1.5),
            "bad_max_hits_exp": dict(base, lens_mode="search", query="文", max_hits=1e3),
        }
        for label, obj in cases.items():
            st, j, raw = req(port, "POST", "/api/run", token, obj)
            res["validation_" + label] = {"http": st, "ok": j.get("ok") if j else None, "code": j.get("code") if j else None,
                                            "error_key": j.get("error_key") if j else None}
        st, j, raw = req(port, "POST", "/api/run", None, dict(base, lens_mode="list"))
        res["unauthorized_lens"] = {"http": st}
        st, j, raw = req(port, "POST", "/api/run", "A" * 43, dict(base, lens_mode="list"))
        res["wrong_token_lens"] = {"http": st}
        # Some old GUI action should still work (read-only state) unchanged.
        st, j, raw = req(port, "GET", "/api/state", token)
        res["state_ok"] = {"http": st, "version": j.get("version") if j else None, "lang": j.get("lang") if j else None}
        res["token_not_in_success_response"] = token not in json.dumps(j)
    finally:
        p.terminate()
        try: out, err = p.communicate(timeout=10)
        except subprocess.TimeoutExpired:
            p.kill(); out, err = p.communicate()
    res["gui_stderr_empty"] = err == ""
    # Multi-query CLI direct probe.
    qfile = WORK / "queries.txt"; qfile.write_bytes("文献\nSecond\n".encode("utf-8"))
    rc, out, err = run([BIN, "lens", "--vault=" + str(VAULT), "--passphrase-file=" + str(PASS),
                        "--queries-file=" + str(qfile), "--", arc])
    res["multiquery_human"] = {"rc": rc, "stdout": out.decode("utf-8", "replace")[:800], "stderr": err.decode("utf-8", "replace")[:400]}
    rc, out, err = run([BIN, "lens", "--vault=" + str(VAULT), "--passphrase-file=" + str(PASS),
                        "--queries-file=" + str(qfile), "--json", "--", arc])
    try:
        mj = json.loads(out.decode("utf-8"))
        res["multiquery_json"] = {"rc": rc, "keys": sorted(mj.keys()), "queries": mj.get("queries"),
                                    "hits_len": len(mj.get("hits", [])), "hit_keys": sorted(mj["hits"][0].keys()) if mj.get("hits") else [],
                                    "no_top_query": "query" not in mj}
    except Exception as e:
        res["multiquery_json"] = {"rc": rc, "parse_error": str(e), "stderr": err.decode("utf-8", "replace")[:300]}
    rc, out, err = run([BIN, "lens", "--vault=" + str(VAULT), "--passphrase-file=" + str(PASS),
                        "--queries-file=" + str(qfile), "--regex", "--", arc])
    res["multiquery_as_regex"] = {"rc": rc, "stdout_len": len(out), "stderr": err.decode("utf-8", "replace")[:300]}
    rc, out, err = run([BIN, "lens", "--vault=" + str(VAULT), "--passphrase-file=" + str(PASS),
                        "--queries-file=" + str(qfile), "--list", "--", arc])
    res["multiquery_list_conflict"] = {"rc": rc, "stdout_len": len(out), "stderr": err.decode("utf-8", "replace")[:300]}
    badarc = work / "tampered-footer.ctar"
    rc, out, err = run([BIN, "lens", "--vault=" + str(VAULT), "--passphrase-file=" + str(PASS),
                        "--queries-file=" + str(qfile), "--max-hits=1", "--", badarc])
    res["multiquery_tamper_maxhits"] = {"rc": rc, "stdout_len": len(out), "has_plaintext": "文献" in out.decode("utf-8", "replace")}
    print(json.dumps(res, ensure_ascii=False, indent=2))
    (ROOT / "probe_webui_lens_results.json").write_text(json.dumps(res, ensure_ascii=False, indent=2), encoding="utf-8")


if __name__ == "__main__":
    main()
