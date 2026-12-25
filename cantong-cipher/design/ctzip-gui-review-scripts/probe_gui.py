"""Review-only black-box HTTP probes for the rebuilt Windows CTZIP GUI."""
import http.client
import json
import os
import re
import shutil
import subprocess
import tempfile
import time
import urllib.parse
from pathlib import Path

ROOT = Path(__file__).resolve().parent
WS = ROOT.parents[2]
BIN = WS / "cantong-cipher" / "bin" / "ctzip-windows-amd64.exe"
FIX = WS / "cantong-cipher" / "design" / "ctzip-interop-fixtures" / "results" / "candidate-export"
WORK = ROOT / "_work" / "gui"


def req(port, method, path, token=None, body=None, ctype="application/json", headers=None):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=20)
    h = dict(headers or {})
    if token is not None:
        h["X-CTZIP-Token"] = token
    if ctype and body is not None:
        h["Content-Type"] = ctype
    c.request(method, path, body=body, headers=h)
    r = c.getresponse()
    data = r.read()
    out = {"status": r.status, "headers": {k.lower(): v for k, v in r.getheaders()},
           "text": data.decode("utf-8", "replace")}
    c.close()
    return out


def main():
    if WORK.exists():
        shutil.rmtree(WORK)
    WORK.mkdir(parents=True)
    env = os.environ.copy()
    env["TEMP"] = env["TMP"] = str(ROOT / "tmp")
    p = subprocess.Popen([str(BIN), "gui", "--no-open", "--lang", "en"], cwd=str(WORK),
                         stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                         encoding="utf-8", errors="replace", env=env)
    res = {}
    try:
        first = p.stdout.readline().strip()
        m = re.fullmatch(r"CTZIP GUI: (http://127\.0\.0\.1:(\d+)/#token=([A-Za-z0-9_-]{43}))", first)
        assert m, first
        url, port, token = m.group(1), int(m.group(2)), m.group(3)
        res["startup"] = {"url_shape": True, "token_len": len(token), "loopback_port": port}
        p.stdout.readline()
        res["state_no_token"] = req(port, "GET", "/api/state")["status"]
        res["state_wrong_token"] = req(port, "GET", "/api/state", "A" * 43)["status"]
        res["state_token_in_query_only"] = req(port, "GET", "/api/state?token=" + token)["status"]
        st = req(port, "GET", "/api/state", token)
        res["state_valid"] = {"status": st["status"], "json": json.loads(st["text"]),
                               "cache": st["headers"].get("cache-control"),
                               "csp": st["headers"].get("content-security-policy")}
        unauth = {}
        for method, path in [("GET", "/api/state"), ("GET", "/api/browse"), ("POST", "/api/run"),
                             ("GET", "/api/nope"), ("GET", "/api/run")]:
            unauth[f"{method} {path}"] = req(port, method, path, body=b"{}" if method == "POST" else None)["status"]
        res["api_without_token"] = unauth
        bad = {}
        for label, hdr in {
            "host_external": {"Host": "evil.example:%d" % port},
            "host_other_port": {"Host": "127.0.0.1:%d" % (port + 1)},
            "host_localhost_ok": {"Host": "localhost:%d" % port},
            "origin_external": {"Origin": "http://evil.example"},
            "origin_null": {"Origin": "null"},
            "origin_https": {"Origin": "https://127.0.0.1:%d" % port},
            "origin_same_http": {"Origin": "http://127.0.0.1:%d" % port},
            "origin_userinfo": {"Origin": "http://x@127.0.0.1:%d" % port},
            "fetch_cross_site": {"Sec-Fetch-Site": "cross-site"},
            "fetch_same_origin": {"Sec-Fetch-Site": "same-origin"},
        }.items():
            bad[label] = req(port, "GET", "/api/state", token, headers=hdr)["status"]
        res["host_origin_fetch"] = bad
        html = req(port, "GET", "/")
        res["static_headers"] = {"status": html["status"],
                                  "csp": html["headers"].get("content-security-policy"),
                                  "nosniff": html["headers"].get("x-content-type-options"),
                                  "frame": html["headers"].get("x-frame-options"),
                                  "referrer": html["headers"].get("referrer-policy"),
                                  "cache": html["headers"].get("cache-control"),
                                  "inline_script": bool(re.search(r"<script(?![^>]*\bsrc=)", html["text"], re.I)),
                                  "style_attr": bool(re.search(r"\sstyle\s*=", html["text"], re.I)),
                                  "on_attr": bool(re.search(r"\son[a-z]+\s*=", html["text"], re.I))}

        def run(payload, raw=None):
            body = raw if raw is not None else json.dumps(payload, ensure_ascii=False).encode("utf-8")
            r = req(port, "POST", "/api/run", token, body=body)
            try:
                j = json.loads(r["text"])
            except Exception:
                j = None
            return r["status"], j

        bad_run = {}
        for label, payload in {
            "unknown_action": {"action": "exec"},
            "unknown_field_argv": {"action": "pack", "argv": ["whoami"]},
            "unknown_field_command": {"action": "extract", "command": "whoami"},
            "both_export_inputs": {"action": "export_portable", "input_dir": "a", "input_ctar": "b",
                                    "to": ["r"], "out_zip": "o.zip", "vault": "v", "passphrase_file": "p"},
            "extract_vault_without_passfile": {"action": "extract", "archive": "a.ctar", "out": "o",
                                                "vault": "v"},
            "unlock_without_passfile": {"action": "unlock", "ctkey": "a.ctkey", "vault": "v"},
            "reveal_wrong_type": {"action": "unlock", "ctkey": "a.ctkey", "vault": "v",
                                   "passphrase_file": "p", "reveal": "yes"},
            "pack_bad_profile": {"action": "pack", "input_dir": "a", "out": "b.ctar", "to": ["r"],
                                  "profile": "fast --help"},
            "pack_no_recipients": {"action": "pack", "input_dir": "a", "out": "b.ctar", "to": []},
        }.items():
            code, j = run(payload)
            bad_run[label] = {"http": code, "ok": j.get("ok") if j else None,
                               "code": j.get("code") if j else None,
                               "error_key": j.get("error_key") if j else None}
        body = json.dumps({"action": "pack", "input_dir": "a" * 130000, "out": "b.ctar", "to": ["r"]}).encode()
        code, j = run(None, raw=body)
        bad_run["body_over_128KiB"] = {"http": code, "ok": j.get("ok") if j else None,
                                         "code": j.get("code") if j else None}
        r = req(port, "POST", "/api/run", token, body=b"{}", ctype="text/plain")
        bad_run["wrong_content_type"] = {"http": r["status"]}
        r = req(port, "GET", "/api/run", token)
        bad_run["GET_run"] = {"http": r["status"], "allow": r["headers"].get("allow")}
        r = req(port, "GET", "/api/nope", token)
        bad_run["unknown_api_with_token"] = {"http": r["status"]}
        res["run_validation"] = bad_run

        # Browse boundaries.
        brow = {}
        for label, query in {
            "valid_cwd": {"mode": "any", "path": str(WS)},
            "relative": {"mode": "any", "path": "cantong-cipher"},
            "traversal": {"mode": "any", "path": str(WS) + r"\cantong-cipher\..\cantong-cipher"},
            "nul": {"mode": "any", "path": str(WS) + "\x00x"},
            "newline": {"mode": "any", "path": str(WS) + "\nx"},
            "bad_mode": {"mode": "everything", "path": str(WS)},
            "missing": {"mode": "dir", "path": str(WORK / "does-not-exist")},
            "file_as_dir": {"mode": "dir", "path": str(BIN)},
        }.items():
            r = req(port, "GET", "/api/browse?" + urllib.parse.urlencode(query), token)
            try:
                j = json.loads(r["text"])
                brow[label] = {"http": r["status"], "ok": j.get("ok"), "code": j.get("code"),
                               "error_key": j.get("error_key")}
            except Exception:
                brow[label] = {"http": r["status"]}
        symlink_note = ""
        try:
            link = WORK / "dir-link-for-probe"
            os.symlink(str(WORK), str(link), target_is_directory=True)
            r = req(port, "GET", "/api/browse?" + urllib.parse.urlencode({"mode": "any", "path": str(WORK)}), token)
            j = json.loads(r["text"])
            names = [e["name"] for e in j.get("entries", [])]
            brow["symlink_entry"] = {"http": r["status"], "link_listed": "dir-link-for-probe" in names,
                                       "ordinary_dir_listed": "src" in names}
            link.unlink()
        except OSError as e:
            symlink_note = "symlink creation unavailable: %s" % e.__class__.__name__
        res["browse"] = brow
        if symlink_note:
            res["symlink_note"] = symlink_note

        # Public fixture: verify-only must not return key; explicit reveal only in key field.
        base = {"action": "unlock", "ctkey": str(FIX / "ctzip-fixture.portable.ctkey"),
                "vault": str(FIX / "fixture-vault.avlt"),
                "passphrase_file": str(FIX / "vault-passphrase.txt"),
                "portable": str(FIX / "ctzip-fixture.portable.zip")}
        code, jv = run(dict(base, reveal=False))
        rv_text = json.dumps(jv, ensure_ascii=False)
        res["unlock_verify"] = {"http": code, "ok": jv.get("ok") if jv else None, "code": jv.get("code") if jv else None,
                                 "revealed": jv.get("revealed") if jv else None,
                                 "has_key_field": "key" in jv if jv else None,
                                 "has_64hex": bool(re.search(r"[0-9a-f]{64}", rv_text)),
                                 "output_has_CTK1_OK": "CTK1 OK" in (jv.get("output", "") if jv else "")}
        code, jr = run(dict(base, reveal=True))
        key = jr.get("key", "") if jr else ""
        res["unlock_reveal"] = {"http": code, "ok": jr.get("ok") if jr else None, "code": jr.get("code") if jr else None,
                                 "revealed": jr.get("revealed") if jr else None,
                                 "key_shape": bool(re.fullmatch(r"[0-9a-f]{64}", key)),
                                 "output_has_key": key in (jr.get("output", "") if jr else "") if key else None}
        wrong_pass = WORK / "wrong-vault-passphrase.txt"
        wrong_pass.write_text("public-review-wrong-passphrase\n", encoding="utf-8")
        code, jw = run(dict(base, reveal=True, passphrase_file=str(wrong_pass)))
        wt = json.dumps(jw, ensure_ascii=False)
        res["unlock_reveal_wrong_password"] = {"http": code, "ok": jw.get("ok") if jw else None,
                                                 "code": jw.get("code") if jw else None,
                                                 "has_key_field": "key" in jw if jw else None,
                                                 "has_64hex": bool(re.search(r"[0-9a-f]{64}", wt)),
                                                 "any_returned_key_equals_real_key": bool(key and key in wt)}
        # Common side-channel hygiene: no API response should echo the session token.
        res["token_not_echoed_by_checked_responses"] = all(token not in x["text"] for x in [st, html])
    finally:
        p.terminate()
        try:
            out, err = p.communicate(timeout=10)
        except subprocess.TimeoutExpired:
            p.kill()
            out, err = p.communicate()
    res["process_capture"] = {"stdout_lines": len(out.splitlines()), "stderr_empty": err == "",
                               "stdout_after_start": "CTZIP GUI:" in out.replace(first, "") if 'first' in locals() else None}
    print(json.dumps(res, ensure_ascii=False, indent=2))
    (ROOT / "probe_gui_results.json").write_text(json.dumps(res, ensure_ascii=False, indent=2), encoding="utf-8")


if __name__ == "__main__":
    main()
