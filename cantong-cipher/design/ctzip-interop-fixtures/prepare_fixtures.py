#!/usr/bin/env python3
"""Rebuild the public CTZIP interoperability fixtures.

Only Python's standard library is required.  .7z and encrypted ZIP fixtures
are produced by the official 7-Zip console program (7z.exe, version 21.07 on
the machine that produced the committed samples); .rar fixtures are produced
by the locally installed RAR console program (WinRAR 6.00).  Neither program
is copied into the repository.

All passwords below are PUBLIC, throw-away fixture values.  Do not use them
for real data.  Command lines contain those public passwords because this is
how the fixture writer tools accept a password; that is acceptable only for
this synthetic fixture corpus.
"""
from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import platform
import shutil
import subprocess
import sys
import tarfile
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent
PAYLOAD = ROOT / "payload"
SAMPLES = ROOT / "samples"
EXPECTED = ROOT / "expected"
RESULTS = ROOT / "results"

# 64 lowercase hex characters: shaped like a CTZIP Bridge Key, but public.
BRIDGE_KEY = "0123456789abcdef" * 4
ZIPCRYPTO_PASSWORD = "ctzip-fixture-ZipCrypto-legacy-not-for-bridges"
WRONG_PASSWORD = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
FIXED_MTIME_INT = 1767225600  # 2026-01-01T00:00:00Z
FIXED_ZIP_DATE = (2026, 1, 1, 0, 0, 0)

# (bytes, Unix mode).  All content is synthetic/public-domain test data.
X86_PATTERN = bytes.fromhex(
    "554889e54883ec20488d0510000000e8f0ffffff4883c4205dc3"
) * 32
FILES = {
    "README.txt": (
        b"CTZIP interoperability fixture\n"
        b"Public synthetic test data. No secrets, no personal information.\n"
        b"This file is shared by every plain/encrypted fixture.\n",
        0o644,
    ),
    "code/demo_x86.bin": (
        X86_PATTERN,
        0o644,
    ),
    "data/pattern.bin": (bytes(range(256)) * 4, 0o644),
    "docs/notes/hello world.txt": (
        b"hello from a nested directory with a space in its name\n",
        0o644,
    ),
    "docs/notes/zero-byte.txt": (b"", 0o644),
    "docs/\u8bf4\u660e.txt": (
        "\u8fd9\u662f CTZIP \u4e92\u64cd\u4f5c\u5939\u5177\u7684\u516c\u5f00\u6d4b\u8bd5\u6587\u672c\u3002\n"
        "\u5d4c\u5957\u76ee\u5f55\u3001Unicode \u6587\u4ef6\u540d\u4e0e\u4e2d\u6587\u5185\u5bb9\u5747\u4e0d\u542b\u654f\u611f\u4fe1\u606f\u3002\n"
        "Nested directory / Unicode name / executable mode smoke fixture.\n".encode("utf-8"),
        0o644,
    ),
    "nested/level1/level2/leaf.txt": (b"leaf\n", 0o644),
    "tools/not_executable.sh": (b"#!/bin/sh\necho not-executable\n", 0o644),
    "tools/run.sh": (b"#!/bin/sh\necho ctzip-fixture\n", 0o755),
}
DIRS = [
    "code",
    "data",
    "docs",
    "docs/notes",
    "empty-dir",
    "nested",
    "nested/level1",
    "nested/level1/level2",
    "tools",
]
TOP_ENTRIES = ["README.txt", "code", "data", "docs", "empty-dir", "nested", "tools"]


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def write_payload() -> None:
    if PAYLOAD.exists():
        shutil.rmtree(PAYLOAD)
    for d in DIRS:
        (PAYLOAD / d).mkdir(parents=True, exist_ok=True)
    for name, (data, mode) in FILES.items():
        p = PAYLOAD / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)
        os.chmod(p, mode)
        os.utime(p, (FIXED_MTIME_INT, FIXED_MTIME_INT))
    for d in DIRS:
        os.utime(PAYLOAD / d, (FIXED_MTIME_INT, FIXED_MTIME_INT))


def make_tar(path: Path) -> None:
    """Uncompressed POSIX PAX tar so Unicode/long names use standard PAX records."""
    with tarfile.open(path, "w", format=tarfile.PAX_FORMAT) as tf:
        for d in sorted(DIRS):
            ti = tarfile.TarInfo(d + "/")
            ti.type = tarfile.DIRTYPE
            ti.mode = 0o755
            ti.mtime = FIXED_MTIME_INT
            ti.uid = ti.gid = 0
            ti.uname = ti.gname = ""
            tf.addfile(ti)
        for name in sorted(FILES):
            data, mode = FILES[name]
            ti = tarfile.TarInfo(name)
            ti.type = tarfile.REGTYPE
            ti.mode = mode
            ti.size = len(data)
            ti.mtime = FIXED_MTIME_INT
            ti.uid = ti.gid = 0
            ti.uname = ti.gname = ""
            tf.addfile(ti, io.BytesIO(data))


def make_plain_zip(path: Path) -> None:
    """Deflate ZIP written by stdlib, with explicit Unix modes and directory entries."""
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED, allowZip64=True) as zf:
        for d in sorted(DIRS):
            zi = zipfile.ZipInfo(d + "/", date_time=FIXED_ZIP_DATE)
            zi.create_system = 3  # Unix
            zi.external_attr = ((0o040755) << 16) | 0x10
            zi.compress_type = zipfile.ZIP_DEFLATED
            zi.flag_bits |= 0x800
            zf.writestr(zi, b"")
        for name in sorted(FILES):
            data, mode = FILES[name]
            zi = zipfile.ZipInfo(name, date_time=FIXED_ZIP_DATE)
            zi.create_system = 3
            zi.external_attr = (0o100000 | mode) << 16
            zi.compress_type = zipfile.ZIP_DEFLATED
            zi.flag_bits |= 0x800
            zf.writestr(zi, data)


class Tools:
    def __init__(self, sevenzip: Path, rar: Path, winrar: Path, unrar: Path):
        self.sevenzip = Path(sevenzip)
        self.rar = Path(rar)
        self.winrar = Path(winrar)
        self.unrar = Path(unrar)
        self.log = []

    def run(self, label, argv, cwd=PAYLOAD, timeout=120, check=True):
        argv = [str(a) for a in argv]
        proc = subprocess.run(
            argv,
            cwd=str(cwd),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            timeout=timeout,
        )
        text = proc.stdout.decode("utf-8", errors="replace")
        self.log.append(
            {
                "label": label,
                "tool": Path(argv[0]).name,
                # Do not persist whole command lines: some contain the public test password.
                "argv_count": len(argv),
                "exit_code": proc.returncode,
                "output_tail": text[-3000:],
            }
        )
        if check and proc.returncode != 0:
            raise RuntimeError("%s failed (%s): %s" % (label, proc.returncode, text[-2000:]))
        return proc.returncode, text


def build_tool_archives(tools: Tools) -> None:
    seven = tools.sevenzip
    samples = str(SAMPLES)

    # --- 7z: LZMA2 plain, BCJ+LZMA2, AES-256 data-only, AES-256 with encrypted header.
    tools.run(
        "7z plain LZMA2",
        [seven, "a", "-t7z", "-m0=lzma2", "-mx=5", "-y", samples + "/plain_lzma2.7z", *TOP_ENTRIES],
    )
    tools.run(
        "7z BCJ + LZMA2",
        [seven, "a", "-t7z", "-m0=BCJ", "-m1=LZMA2", "-mx=5", "-y", samples + "/bcj_lzma2.7z", *TOP_ENTRIES],
    )
    tools.run(
        "7z AES-256 data only (header visible)",
        [seven, "a", "-t7z", "-m0=lzma2", "-mx=5", "-mhe=off", "-p" + BRIDGE_KEY, "-y",
         samples + "/aes256_lzma2_data_only.7z", *TOP_ENTRIES],
    )
    tools.run(
        "7z AES-256 with encrypted header",
        [seven, "a", "-t7z", "-m0=lzma2", "-mx=5", "-mhe=on", "-p" + BRIDGE_KEY, "-y",
         samples + "/aes256_lzma2_header_encrypted.7z", *TOP_ENTRIES],
    )

    # --- ZIP: 7-Zip AE-256 (AE-2 expected, verified independently) and ZipCrypto legacy.
    tools.run(
        "7z AES-256 ZIP",
        [seven, "a", "-tzip", "-mm=Deflate", "-mem=AES256", "-mcu=on", "-mx=5", "-p" + BRIDGE_KEY, "-y",
         samples + "/aes256_ae2_7zip.zip", *TOP_ENTRIES],
    )
    tools.run(
        "7z legacy ZipCrypto ZIP",
        [seven, "a", "-tzip", "-mm=Deflate", "-mem=ZipCrypto", "-mcu=on", "-mx=5", "-p" + ZIPCRYPTO_PASSWORD, "-y",
         samples + "/zipcrypto_legacy_7zip.zip", *TOP_ENTRIES],
    )

    # --- RAR5: created with the installed WinRAR 6.00 Rar.exe; the binary stays outside the repo.
    tools.run(
        "RAR5 plain",
        [tools.rar, "a", "-ma5", "-m5", "-idq", "-y", samples + "/plain_rar5.rar", *TOP_ENTRIES],
    )
    tools.run(
        "RAR5 AES-256 with encrypted names",
        [tools.rar, "a", "-ma5", "-m5", "-idq", "-y", "-p" + BRIDGE_KEY, "-hp" + BRIDGE_KEY,
         samples + "/aes256_rar5_header_encrypted.rar", *TOP_ENTRIES],
    )

    # --- Optional second writer: WinRAR.exe itself creates an AES-256 ZIP.
    # Rar.exe (console) only writes RAR, so WinRAR.exe is used with -ibck (background).
    # Kept best-effort: if it fails, fixture is simply absent and verify skips it.
    try:
        tools.run(
            "WinRAR AES-256 ZIP (optional cross-writer)",
            [tools.winrar, "a", "-afzip", "-ibck", "-p" + BRIDGE_KEY, "-y",
             samples + "/aes256_winrar.zip", *TOP_ENTRIES],
            timeout=90,
            check=False,
        )
    except Exception as exc:  # pragma: no cover - environment-dependent, recorded
        tools.log.append({"label": "WinRAR AES-256 ZIP (optional cross-writer)", "error": str(exc)})

    # WinRAR.exe GUI is a foreground application and the host's input-method
    # helper sometimes drops a Sogou debug.log into its current directory.
    # It is not fixture data; remove it before building the manifest and before
    # verification scans payload/.  (It is never added to an archive: archive
    # member lists are checked independently by verify_fixtures.py.)
    stray = PAYLOAD / "debug.log"
    if stray.exists():
        stray.unlink()


def describe_tools(tools: Tools) -> dict:
    def first_line(argv):
        try:
            p = subprocess.run(
                [str(a) for a in argv],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                timeout=20,
            )
            lines = [ln for ln in p.stdout.decode("utf-8", errors="replace").splitlines() if ln.strip()]
            return lines[0:3]
        except Exception as exc:
            return ["<error: %s>" % exc]

    info = {
        "python": sys.version.replace("\n", " "),
        "platform": platform.platform(),
        "tools": {},
    }
    for key, path, probe in [
        ("7zip", tools.sevenzip, [tools.sevenzip]),
        ("rar", tools.rar, [tools.rar]),
        ("winrar", tools.winrar, []),
        ("unrar", tools.unrar, []),
    ]:
        entry = {"path": str(path), "exists": path.exists()}
        if path.exists():
            entry["sha256"] = sha256_file(path)
            entry["bytes"] = path.stat().st_size
            if probe:
                entry["version_output_head"] = first_line(probe)
        info["tools"][key] = entry
    return info


def fixture_entry(name: str, fmt: str, encryption: str, password: str | None, **extra) -> dict:
    e = {
        "file": "samples/" + name,
        "format": fmt,
        "encryption": encryption,
        "password_kind": None if password is None else ("bridge_key" if password == BRIDGE_KEY else "zipcrypto"),
        "extra": extra,
    }
    return e


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--7z", dest="sevenzip", default=os.environ.get("CTZIP_7Z", r"C:\Program Files\7-Zip\7z.exe"))
    ap.add_argument("--rar", default=os.environ.get("CTZIP_RAR", r"C:\Program Files\WinRAR\Rar.exe"))
    ap.add_argument("--winrar", default=os.environ.get("CTZIP_WINRAR", r"C:\Program Files\WinRAR\WinRAR.exe"))
    ap.add_argument("--unrar", default=os.environ.get("CTZIP_UNRAR", r"C:\Program Files\WinRAR\UnRAR.exe"))
    args = ap.parse_args()

    for d in (SAMPLES, EXPECTED, RESULTS):
        d.mkdir(parents=True, exist_ok=True)

    write_payload()

    # Keep generator output deterministic for files that are fully under our control.
    for p in SAMPLES.glob("*"):
        if p.is_file():
            p.unlink()
    make_tar(SAMPLES / "plain_pax.tar")
    make_plain_zip(SAMPLES / "plain_deflate.zip")

    tools = Tools(args.sevenzip, args.rar, args.winrar, args.unrar)
    for required in (tools.sevenzip, tools.rar):
        if not required.exists():
            raise SystemExit("required archive tool missing: %s" % required)
    build_tool_archives(tools)

    payload_files = []
    for name in sorted(FILES):
        data, mode = FILES[name]
        payload_files.append(
            {"path": name, "size": len(data), "sha256": sha256_bytes(data), "mode": "0%o" % mode}
        )
    payload_dirs = sorted(DIRS)

    fixtures = [
        fixture_entry("plain_pax.tar", "tar", "none", None,
                      container="uncompressed tar (POSIX PAX; Unicode uses PAX path records)",
                      expected_tool="Python tarfile + 7z",
                      notes="8 files, 10 dirs incl. empty-dir; run.sh mode 0755"),
        fixture_entry("plain_deflate.zip", "zip", "none", None,
                      container="ZIP Deflate, Unicode flag, explicit directories",
                      expected_tool="Python zipfile + 7z",
                      notes="empty-dir explicit; Unix external_attr preserves run.sh 0755"),
        fixture_entry("plain_lzma2.7z", "7z", "none", None,
                      container="7z, LZMA2", expected_tool="7z 21.07",
                      notes="plain LZMA2; directory records"),
        fixture_entry("bcj_lzma2.7z", "7z", "none", None,
                      container="7z, BCJ + LZMA2", expected_tool="7z 21.07",
                      notes="BCJ x86 filter over synthetic code/demo_x86.bin"),
        fixture_entry("aes256_lzma2_data_only.7z", "7z", "aes256_data_only", BRIDGE_KEY,
                      container="7z, LZMA2 + AES-256, -mhe=off", expected_tool="7z 21.07",
                      notes="names remain visible; data encrypted; no header encryption"),
        fixture_entry("aes256_lzma2_header_encrypted.7z", "7z", "aes256_header_encrypted", BRIDGE_KEY,
                      container="7z, LZMA2 + AES-256, -mhe=on", expected_tool="7z 21.07",
                      notes="header and names encrypted; candidate fallback profile"),
        fixture_entry("aes256_ae2_7zip.zip", "zip", "aes256_ae2", BRIDGE_KEY,
                      container="ZIP Deflate + WinZip AES-256", expected_tool="7z 21.07 + pure-Python AE reader",
                      notes="main portable-bridge positive fixture"),
        fixture_entry("zipcrypto_legacy_7zip.zip", "zip", "zipcrypto_legacy", ZIPCRYPTO_PASSWORD,
                      container="ZIP Deflate + legacy ZipCrypto", expected_tool="7z 21.07 only",
                      notes="negative: MUST NOT classify as AES; legacy password different from bridge key"),
        fixture_entry("plain_rar5.rar", "rar", "none", None,
                      container="RAR5", expected_tool="7z 21.07 + UnRAR 6.00",
                      notes="RAR is read-only fixture; no RAR export recommendation"),
        fixture_entry("aes256_rar5_header_encrypted.rar", "rar", "rar5_aes256_header_encrypted", BRIDGE_KEY,
                      container="RAR5 AES-256 + encrypted names", expected_tool="7z 21.07 + UnRAR 6.00",
                      notes="optional encrypted RAR password fixture (not a portable bridge candidate)"),
    ]
    if (SAMPLES / "aes256_winrar.zip").exists():
        fixtures.append(
            fixture_entry("aes256_winrar.zip", "zip", "aes256_ae", BRIDGE_KEY,
                          container="ZIP + WinZip AES-256 created by WinRAR 6.00 CLI",
                          expected_tool="7z 21.07 + pure-Python AE reader",
                          notes="WinRAR may emit a mix of AE-1 and AE-2 per member; verifier accepts both")
        )

    # Archive hashes are of the exact delivered bytes.
    archive_hashes = []
    for p in sorted(SAMPLES.iterdir()):
        if p.is_file():
            archive_hashes.append({"path": "samples/" + p.name, "size": p.stat().st_size,
                                   "sha256": sha256_file(p)})

    manifest = {
        "schema": "ctzip-interop-fixtures/1",
        "public_only": True,
        "warning": "PUBLIC throw-away fixture passwords. Never reuse for real data.",
        "passwords": {
            "bridge_key": BRIDGE_KEY,
            "zipcrypto_legacy": ZIPCRYPTO_PASSWORD,
            "wrong_password_for_negative_tests": WRONG_PASSWORD,
        },
        "payload": {
            "root": "payload",
            "files": payload_files,
            "dirs": payload_dirs,
            "total_file_bytes": sum(len(v[0]) for v in FILES.values()),
        },
        "fixtures": fixtures,
        "archive_hashes": archive_hashes,
    }
    (EXPECTED / "manifest.json").write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    # Human-friendly hashes.
    lines = []
    for p in sorted(SAMPLES.iterdir()):
        if p.is_file():
            lines.append("%s  samples/%s" % (sha256_file(p), p.name))
    for entry in payload_files:
        lines.append("%s  payload/%s" % (entry["sha256"], entry["path"]))
    (EXPECTED / "SHA256SUMS.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")

    tool_info = describe_tools(tools)
    (RESULTS / "tool-versions.json").write_text(json.dumps(tool_info, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    (RESULTS / "prepare-log.json").write_text(
        json.dumps({"commands": tools.log, "note": "argv omitted because fixture passwords are public but still secrets-shaped; exit_code and output_tail retained"},
                   ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    print("payload files:", len(payload_files), "dirs:", len(payload_dirs))
    for a in archive_hashes:
        print("%9d  %s  %s" % (a["size"], a["sha256"][:16], a["path"]))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
