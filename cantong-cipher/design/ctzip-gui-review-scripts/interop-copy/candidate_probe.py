#!/usr/bin/env python3
"""Probe the candidate ctzip binary against this fixture corpus (read-only w.r.t. product code).

Everything generated here uses a throw-away PUBLIC vault passphrase, PUBLIC
fixture payload and a fresh test Bridge Key.  Nothing is suitable for real use.
The script writes only under ctzip-interop-fixtures/ (_work and results).
"""
from __future__ import annotations

import datetime
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent
WORKSPACE = ROOT.parents[3]
CTZIP = WORKSPACE / "cantong-cipher" / "bin" / "ctzip-windows-amd64.exe"
ARGOSEAL = WORKSPACE / "argoseal" / "dist" / "argoseal.exe"
RESULTS = ROOT / "results"
WORK = ROOT / "_work" / "candidate"
EXPORT_ARTIFACTS = RESULTS / "candidate-export"
MANIFEST = json.loads((ROOT / "expected" / "manifest.json").read_text(encoding="utf-8"))
PAYLOAD = MANIFEST["payload"]
BRIDGE_FIXTURE_KEY = MANIFEST["passwords"]["bridge_key"]
WRONG_FIXTURE_KEY = MANIFEST["passwords"]["wrong_password_for_negative_tests"]
ZIPCRYPTO_KEY = MANIFEST["passwords"]["zipcrypto_legacy"]
PUBLIC_VAULT_PASS = "ctzip-interop-public-vault-passphrase-2026"

sys.path.insert(0, str(ROOT))
import verify_fixtures as vf  # noqa: E402  (independent fixture verifier)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def run(label, argv, cwd=None, timeout=120):
    argv = [str(a) for a in argv]
    p = subprocess.run(
        argv, cwd=str(cwd) if cwd else None, stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout,
    )
    out = p.stdout.decode("utf-8", errors="replace")
    err = p.stderr.decode("utf-8", errors="replace")
    return {
        "label": label,
        "tool": Path(argv[0]).name,
        "argv": argv,
        "exit_code": p.returncode,
        "stdout": out,
        "stderr": err,
    }


def brief(r, keep=2500):
    d = dict(r)
    d["stdout"] = r["stdout"][-keep:]
    d["stderr"] = r["stderr"][-keep:]
    return d


def write_text(path: Path, text: str):
    path.write_text(text, encoding="utf-8")


def main():
    report = {
        "schema": "ctzip-candidate-probe/1",
        "checked_at_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "note": "PUBLIC synthetic fixtures and throw-away vault passphrase only",
        "binary": {},
        "setup": [],
        "extract": [],
        "export": {},
        "key_unlock": {},
        "independent_verify": {},
        "tamper_checks": [],
        "limitations": [
            "This probes ctzip 0.1.0-p0 Windows amd64 as built at probe time; it is not a security audit.",
            "pyzipper was unavailable (no network); independence for AES ZIP uses stdlib pure-Python reader + 7z 21.07 CLI.",
            "No WinRAR GUI test, no WinRAR >= 7.13 target matrix, no UOS host test.",
        ],
    }

    if not CTZIP.is_file() or not ARGOSEAL.is_file():
        report["error"] = "candidate binary or argoseal missing: %s / %s" % (CTZIP, ARGOSEAL)
        (RESULTS / "candidate-probe.json").write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        print(report["error"])
        return 2

    report["binary"] = {
        "path": str(CTZIP),
        "sha256": sha256_file(CTZIP),
        "size": CTZIP.stat().st_size,
        "mtime": datetime.datetime.fromtimestamp(CTZIP.stat().st_mtime).isoformat(),
        "version_output": run("ctzip version", [CTZIP, "version"])["stdout"].strip(),
        "argoseal_path": str(ARGOSEAL),
        "argoseal_sha256": sha256_file(ARGOSEAL),
    }
    print("candidate", report["binary"]["version_output"], report["binary"]["sha256"][:16])

    if WORK.exists():
        shutil.rmtree(WORK)
    WORK.mkdir(parents=True)
    if EXPORT_ARTIFACTS.exists():
        shutil.rmtree(EXPORT_ARTIFACTS)
    EXPORT_ARTIFACTS.mkdir(parents=True)

    pass_file = WORK / "vault-passphrase.txt"
    write_text(pass_file, PUBLIC_VAULT_PASS + "\n")
    key_file = WORK / "bridge-key.txt"
    wrong_file = WORK / "wrong-key.txt"
    legacy_file = WORK / "legacy-key.txt"
    write_text(key_file, BRIDGE_FIXTURE_KEY + "\n")
    write_text(wrong_file, WRONG_FIXTURE_KEY + "\n")
    write_text(legacy_file, ZIPCRYPTO_KEY + "\n")

    vault = WORK / "fixture-vault.avlt"
    recipient = WORK / "fixture-recipient.json"
    r = run("vault-init", [ARGOSEAL, "vault-init", "-o", vault, "--profile", "fast", "--passphrase-file", pass_file])
    report["setup"].append(brief(r))
    print("vault-init", r["exit_code"])
    r = run("vault-pub", [ARGOSEAL, "vault-pub", "-i", vault, "-o", recipient, "--passphrase-file", pass_file])
    report["setup"].append(brief(r))
    print("vault-pub", r["exit_code"])
    if vault.exists() is False or recipient.exists() is False or any(s["exit_code"] != 0 for s in report["setup"]):
        report["error"] = "vault/recipient setup failed"
        (RESULTS / "candidate-probe.json").write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        return 2

    # ---- extract fixture matrix -------------------------------------------------
    pw_by_name = {
        "aes256_lzma2_data_only.7z": ("bridge", True, True),       # (password kind, should accept, supports missing password reject)
        "aes256_lzma2_header_encrypted.7z": ("bridge", True, True),
        "aes256_ae2_7zip.zip": ("bridge", True, True),
        "aes256_winrar.zip": ("bridge", True, True),
        "zipcrypto_legacy_7zip.zip": ("none", False, False),
        "aes256_rar5_header_encrypted.rar": ("bridge", True, True),
    }
    for fx in MANIFEST["fixtures"]:
        archive = ROOT / fx["file"]
        name = archive.name
        entry = {"fixture": fx["file"], "expected_encryption": fx["encryption"]}
        password_kind, should_accept, _ = pw_by_name.get(name, ("none", True, False))
        out = WORK / "extract" / name
        out.parent.mkdir(parents=True, exist_ok=True)
        argv = [CTZIP, "extract", archive, "-o", out]
        if should_accept and password_kind == "bridge":
            argv += ["--password-file", key_file]
        elif name == "zipcrypto_legacy_7zip.zip":
            argv += ["--password-file", key_file]  # bridge key on legacy archive must not help
        r = run("extract " + name, argv)
        entry["result"] = brief(r)
        entry["output_exists"] = out.exists()
        problems = []
        if should_accept:
            if r["exit_code"] != 0:
                problems.append("expected accept, exit=%d" % r["exit_code"])
            if out.exists():
                problems.extend(vf.compare_tree(out, PAYLOAD))
            else:
                problems.append("output dir missing")
        else:
            if r["exit_code"] == 0:
                problems.append("expected reject, got exit 0")
            if out.exists():
                problems.append("rejected archive still left final output directory")
        entry["expected_accept"] = should_accept
        entry["problems"] = problems
        entry["pass"] = not problems
        report["extract"].append(entry)
        print(("PASS " if not problems else "FAIL ") + name + " exit=" + str(r["exit_code"]) +
              ("" if not problems else " :: " + "; ".join(problems)))

        # Negative: no password and wrong password for encrypted archives.
        if should_accept and password_kind == "bridge":
            for label, extra in (("no_password", []), ("wrong_password", ["--password-file", wrong_file])):
                out2 = WORK / "extract-neg" / (name + "." + label)
                out2.parent.mkdir(parents=True, exist_ok=True)
                rn = run("extract " + name + " " + label, [CTZIP, "extract", archive, "-o", out2] + extra)
                ok = rn["exit_code"] != 0 and not out2.exists()
                report["extract"].append({
                    "fixture": fx["file"], "variant": label, "result": brief(rn),
                    "output_exists": out2.exists(), "expected_accept": False,
                    "problems": [] if ok else ["negative extraction did not fail cleanly"],
                    "pass": ok,
                })
                print(("PASS " if ok else "FAIL ") + name + " " + label + " exit=" + str(rn["exit_code"]))

        if name == "zipcrypto_legacy_7zip.zip":
            # Even with its own (legacy) password, ctzip must not treat ZipCrypto as AES.
            out3 = WORK / "extract-neg" / (name + ".legacy_password")
            out3.parent.mkdir(parents=True, exist_ok=True)
            rn = run("extract " + name + " legacy password", [CTZIP, "extract", archive, "-o", out3,
                                                               "--password-file", legacy_file])
            ok = rn["exit_code"] != 0 and not out3.exists()
            report["extract"].append({
                "fixture": fx["file"], "variant": "legacy_password", "result": brief(rn),
                "output_exists": out3.exists(), "expected_accept": False,
                "problems": [] if ok else ["ZipCrypto archive accepted with legacy password"],
                "pass": ok,
            })
            print(("PASS " if ok else "FAIL ") + name + " legacy_password exit=" + str(rn["exit_code"]))

    # ---- export-portable -------------------------------------------------------
    export_dir = WORK / "export"
    export_dir.mkdir(parents=True)
    portable_zip = export_dir / "ctzip-fixture.portable.zip"
    r = run("export-portable dir", [CTZIP, "export-portable", ROOT / "payload", "-o", portable_zip,
                                    "--to", recipient])
    export = {"result": brief(r), "output_zip": str(portable_zip)}
    portable_ctkey = portable_zip.with_suffix(".ctkey")
    export["output_ctkey"] = str(portable_ctkey)
    export["zip_exists"] = portable_zip.exists()
    export["ctkey_exists"] = portable_ctkey.exists()
    if portable_zip.exists():
        export["zip_sha256"] = sha256_file(portable_zip)
        export["zip_size"] = portable_zip.stat().st_size
    if portable_ctkey.exists():
        export["ctkey_sha256"] = sha256_file(portable_ctkey)
        export["ctkey_size"] = portable_ctkey.stat().st_size
    report["export"] = export
    print("export-portable exit=", r["exit_code"], "zip=", portable_zip.exists(), "ctkey=", portable_ctkey.exists())
    if r["exit_code"] != 0 or not portable_zip.exists() or not portable_ctkey.exists():
        report["error"] = "export-portable failed; deeper checks skipped"
        (RESULTS / "candidate-probe.json").write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        return 1

    # Copy public-test artifacts for the lead (fresh random test key; not sensitive data).
    for p in (portable_zip, portable_ctkey, vault, recipient, pass_file):
        shutil.copy2(p, EXPORT_ARTIFACTS / p.name)

    # ---- key-unlock checks ------------------------------------------------------
    ku = {}
    common = [CTZIP, "key-unlock", "-i", portable_ctkey, "--vault", vault,
              "--passphrase-file", pass_file, "--portable", portable_zip]
    rv = run("key-unlock --verify-only", common + ["--verify-only"])
    ku["verify_only"] = brief(rv)
    print("key-unlock verify-only exit=", rv["exit_code"], "::", rv["stdout"].strip()[:200])
    rsum = run("key-unlock summary", common)
    ku["summary"] = brief(rsum)
    print("key-unlock summary exit=", rsum["exit_code"])
    rr = run("key-unlock --reveal", common + ["--reveal"])
    ku["reveal"] = brief(rr)
    lines = [ln.strip() for ln in rr["stdout"].splitlines() if ln.strip()]
    key_lines = [ln for ln in lines if re.fullmatch(r"[0-9a-f]{64}", ln)]
    ku["revealed_key_candidate_count"] = len(key_lines)
    if len(key_lines) == 1:
        tkey = key_lines[0]
        ku["revealed_key"] = tkey
        ku["revealed_key_is_64_lower_hex"] = True
        ku["fresh_not_fixture_key"] = tkey != BRIDGE_FIXTURE_KEY
        ku["not_equal_to_vault_pass"] = tkey != PUBLIC_VAULT_PASS
        # summary must not reveal it
        ku["summary_hides_key"] = tkey not in rsum["stdout"] and "bridge_key=HIDDEN" in rsum["stdout"]
        ku["verify_only_hides_key"] = tkey not in rv["stdout"]
        # artifact bytes must not contain the clear key (it is only in the A2-S capsule)
        ku["key_not_in_zip_bytes"] = tkey.encode() not in portable_zip.read_bytes()
        ku["key_not_in_ctkey_bytes"] = tkey.encode() not in portable_ctkey.read_bytes()
        print("key-unlock reveal: key length 64 lower-hex; fresh=", ku["fresh_not_fixture_key"],
              "summary_hides=", ku["summary_hides_key"])
    report["key_unlock"] = ku

    # ---- independent verification of candidate portable.zip --------------------
    indep = {}
    if len(key_lines) == 1:
        tkey = key_lines[0]
        try:
            overall, entries, unicode_extra_count = vf.zip_classify(portable_zip)
            reg = [e for e in entries if not e["is_dir"]]
            d = {"classification": overall,
                 "regular_members": len(reg), "directory_members": len(entries) - len(reg),
                 "all_regular_are_aes256_ae2": all(e["kind"] == "aes256_ae2" for e in reg),
                 "all_regular_encrypted": all(bool(e["flags"] & 1) for e in reg),
                 "unicode_path_extra_entries": unicode_extra_count}
            for e in reg:
                a = e["aes"] or {}
                d.setdefault("members", []).append({
                    "name": e["name"], "kind": e["kind"], "method": e["method"],
                    "flags": e["flags"], "crc_field": e["crc"], "aes_extra": a,
                    "compress_size": e["compress_size"], "file_size": e["file_size"],
                })
            indep["zip_structure"] = d
            res = vf.decrypt_winzip_aes_zip(portable_zip, tkey)
            prob = []
            got = res["members"]
            if set(got) != {f["path"] for f in PAYLOAD["files"]}:
                prob.append("member set mismatch")
            for n, g in got.items():
                exp = next((f for f in PAYLOAD["files"] if f["path"] == n), None)
                if exp is None or g["sha256"] != exp["sha256"]:
                    prob.append("sha256 mismatch: " + n)
                if g["ae_version"] != 2 or g["strength"] != 3:
                    prob.append("not AE-2/AES-256: " + n)
            indep["stdlib_aes_decrypt"] = {
                "overall": res["overall"], "file_count": len(got),
                "all_sha256_match": not any(p.startswith("sha256") for p in prob),
                "all_ae2_aes256": not any("AE-2/AES-256" in p for p in prob),
                "problems": prob,
            }
            # wrong key through pure-Python reader
            try:
                vf.decrypt_winzip_aes_zip(portable_zip, WRONG_FIXTURE_KEY)
                indep["stdlib_wrong_key_rejected"] = False
            except vf.AESAuthError:
                indep["stdlib_wrong_key_rejected"] = True
            indep["stdlib_sha256"] = {n: g["sha256"] for n, g in got.items()}
        except Exception as exc:
            indep["error"] = "%s: %s" % (type(exc).__name__, exc)

        # 7z independent CLI extraction + wrong key
        seven = r"C:\Program Files\7-Zip\7z.exe"
        out7 = WORK / "portable-7z-extract"
        out7.mkdir(parents=True, exist_ok=True)
        r7 = run("7z extract candidate portable", [seven, "x", "-y", "-bd", "-p" + tkey,
                                                   "-o" + str(out7), portable_zip])
        p7 = vf.compare_tree(out7, PAYLOAD) if r7["exit_code"] == 0 else ["7z exit=%d" % r7["exit_code"]]
        indep["7z_extract"] = {"exit_code": r7["exit_code"], "problems": p7,
                               "stdout_tail": r7["stdout"][-800:]}
        out7bad = WORK / "portable-7z-extract-wrong"
        out7bad.mkdir(parents=True, exist_ok=True)
        r7b = run("7z extract candidate portable wrong key", [seven, "x", "-y", "-bd",
                                                              "-p" + WRONG_FIXTURE_KEY, "-o" + str(out7bad), portable_zip])
        indep["7z_wrong_key_rejected"] = (r7b["exit_code"] != 0)
        # 7z test command
        rt = run("7z t candidate portable", [seven, "t", "-bd", "-p" + tkey, portable_zip])
        indep["7z_test_exit"] = rt["exit_code"]

        # candidate extract on its own portable zip
        outself = WORK / "portable-self-extract"
        revealed_key_file = WORK / "revealed-test-bridge-key.txt"
        write_text(revealed_key_file, tkey + "\n")
        r_self = run("ctzip extract candidate portable.zip", [CTZIP, "extract", portable_zip, "-o", outself,
                                                             "--password-file", revealed_key_file])
        problems = [] if r_self["exit_code"] == 0 else ["exit=%d" % r_self["exit_code"]]
        if outself.exists():
            problems.extend(vf.compare_tree(outself, PAYLOAD))
        else:
            problems.append("output dir missing")
        indep["ctzip_extract_own_portable"] = {"exit_code": r_self["exit_code"], "problems": problems,
                                                "stdout_tail": r_self["stdout"][-1000:],
                                                "stderr_tail": r_self["stderr"][-1000:]}

        # ---- tamper checks (manifest/hash and HMAC must fail) -----------------
        tamper_dir = WORK / "tamper"
        tamper_dir.mkdir(parents=True, exist_ok=True)
        tampered = tamper_dir / "ctzip-fixture.portable.zip"
        data = bytearray(portable_zip.read_bytes())
        _, ents, _ = vf.zip_classify(portable_zip)
        readme = next(e for e in ents if e["name"] == "README.txt")
        salt_len = {1: 8, 2: 12, 3: 16}[readme["aes"]["strength"]]
        flip_at = readme["data_offset"] + salt_len + 2 + 3
        data[flip_at] ^= 0x01
        tampered.write_bytes(data)
        r_t = run("key-unlock tampered zip --verify-only", [CTZIP, "key-unlock", "-i", portable_ctkey,
                                                           "--vault", vault, "--passphrase-file", pass_file,
                                                           "--portable", tampered, "--verify-only"])
        report["tamper_checks"].append({
            "name": "key-unlock --verify-only rejects a 1-bit AES ciphertext tamper in README.txt",
            "exit_code": r_t["exit_code"], "stdout": r_t["stdout"][-1000:], "stderr": r_t["stderr"][-1500:],
            "pass": r_t["exit_code"] != 0 and "CTK1 OK" not in r_t["stdout"],
        })
        out_tamper = WORK / "tamper-extract"
        r_tx = run("ctzip extract tampered portable.zip", [CTZIP, "extract", tampered, "-o", out_tamper,
                                                            "--password-file", key_file])
        report["tamper_checks"].append({
            "name": "ctzip extract rejects the tampered AES ZIP (AE-2 HMAC) and leaves no output dir",
            "exit_code": r_tx["exit_code"], "stdout": r_tx["stdout"][-1000:], "stderr": r_tx["stderr"][-1500:],
            "output_exists": out_tamper.exists(),
            "pass": r_tx["exit_code"] != 0 and not out_tamper.exists(),
        })
        print("tamper checks:", [c["pass"] for c in report["tamper_checks"]])

        # write revealed key and unlock outputs for reproducibility (PUBLIC test only)
        write_text(EXPORT_ARTIFACTS / "revealed-test-bridge-key.txt", tkey + "\n")
        write_text(EXPORT_ARTIFACTS / "key-unlock-verify-only.stdout.txt", rv["stdout"])
        write_text(EXPORT_ARTIFACTS / "key-unlock-summary.stdout.txt", rsum["stdout"])
        write_text(EXPORT_ARTIFACTS / "key-unlock-reveal.stdout.txt", rr["stdout"])

    report["independent_verify"] = indep
    report["all_extract_checks_passed"] = all(e["pass"] for e in report["extract"])
    report["export_ok"] = r["exit_code"] == 0 and export["zip_exists"] and export["ctkey_exists"]
    report["post_binary_sha256"] = sha256_file(CTZIP)
    report["binary_unchanged_during_probe"] = report["post_binary_sha256"] == report["binary"]["sha256"]

    (RESULTS / "candidate-probe.json").write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print("extract checks all pass:", report["all_extract_checks_passed"])
    print("binary unchanged:", report["binary_unchanged_during_probe"])
    # exit 0 if the probe ran; individual failures are in the report for the lead
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
