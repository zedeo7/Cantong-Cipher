#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""ArgoSeal 3.0.0 A2-S / A2-X / Vault / CLI black-box conformance tests.

Independent of the Go implementation: these tests only invoke the CLI
executable and inspect exit codes, diagnostics, JSON and files on disk.
The reference is the frozen docs/SPEC-A2.md.  Standard library only (no
pytest); written for CPython 3.12.

Usage:
    python argoseal/tests/test_a2_cli.py [--exe PATH] [--keep]
                                          [--timeout SECONDS] [--workdir DIR]

Default --exe is <argoseal repo>/dist/argoseal.exe.  Each case gets its own
fresh temporary directory below a fresh test root.  On Windows the root is
realized below the system temp directory when writable; otherwise it falls
back to <argoseal repo>/a2-testtmp-cli (--workdir lets the caller choose
another parent).  All directories created by this run are removed at the end
unless --keep.

Exit status: 0 when every executed check passed, 1 when the executable is
missing or any check failed.
"""

from __future__ import annotations

import argparse
import base64
import contextlib
import hashlib
import json
import os
import random
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
import traceback
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Sequence, Tuple


# ---------------------------------------------------------------------------
# Constants from the frozen SPEC-A2
# ---------------------------------------------------------------------------

CHUNK_SIZE = 1 << 20                 # A2ChunkSize, fixed 1 MiB
A2_SLOT_SIZE = 1208                  # hint 16 + nonce 24 + kem_ct 1120 + wrapped_ak 48
A2_HEADER_TAG_SIZE = 16
A2_CONST_OFFSET = 48                 # magic..reserved1 fixed prefix

PASSPHRASE = "ArgoSeal A2 CLI test passphrase 2026!"
PASSPHRASE_2 = "Second ArgoSeal A2 vault passphrase 2026!"
PASSPHRASE_3 = "Third ArgoSeal A2 vault passphrase 2026!"
WRONG_PASSPHRASE = "Definitely wrong A2 vault passphrase 9!"
DEMO_PASSPHRASE = "ArgoSeal-Demo-2026!"

A2_COMMANDS = ("vault-init", "vault-pub", "a2seal", "a2open", "a2pack",
               "a2unpack", "a2xseal", "a2xopen", "a2xpack", "a2xunpack")
A2X_COMMANDS = ("a2xseal", "a2xopen", "a2xpack", "a2xunpack")

SCRIPT_DIR = Path(__file__).resolve().parent
REPO_DIR = SCRIPT_DIR.parent
EXAMPLES_DIR = REPO_DIR / "examples"
SAMPLE_A1 = EXAMPLES_DIR / "sample.zip.aseal"
SAMPLE_T1 = EXAMPLES_DIR / "sample.zip.t1.aseal"
SAMPLE_PLAIN = EXAMPLES_DIR / "sample.zip"
FALLBACK_TMP_PARENT = REPO_DIR / "a2-testtmp-cli"

# Names produced by an interrupted/atomic commit, or generic staging leftovers.
STAGING_HINTS = ("argoseal-partial", ".partial", "staging", ".argoseal-tmp")


def a2_header_size(slots: int) -> int:
    """48 + 1208*slot_count + 16 (SPEC-A2 section 1)."""
    return A2_CONST_OFFSET + A2_SLOT_SIZE * slots + A2_HEADER_TAG_SIZE


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------

def brief(value: Any, limit: int = 500) -> str:
    if isinstance(value, bytes):
        text = value.decode("utf-8", "replace")
    else:
        text = "" if value is None else str(value)
    text = text.replace("\r", "\\r").replace("\n", "\\n")
    if len(text) > limit:
        text = text[:limit] + "...<truncated>"
    return text


def write_file(path: Path, data: bytes) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    return path


def write_pw(path: Path, text: str) -> Path:
    return write_file(path, text.encode("utf-8"))


def det_bytes(size: int, seed: int) -> bytes:
    """Deterministic incompressible bytes (Mersenne-Twister output)."""
    if size <= 0:
        return b""
    return random.Random(seed).randbytes(size)


def compressible_text(size: int) -> bytes:
    unit = (b"ArgoSeal A2 compressible text payload - the quick brown fox "
            b"jumps over the lazy dog - 0123456789 - "
            b"\xe5\x8e\x8b\xe7\xbc\xa9\xe6\xb5\x8b\xe8\xaf\x95\n")
    return (unit * (size // len(unit) + 1))[:size]


def flip_byte(data: bytes, offset: int, xor: int = 0x01) -> bytes:
    buf = bytearray(data)
    buf[offset] ^= xor
    return bytes(buf)


def replace_bytes(data: bytes, offset: int, value: bytes) -> bytes:
    buf = bytearray(data)
    buf[offset:offset + len(value)] = value
    return bytes(buf)


def first_difference(a: bytes, b: bytes) -> Optional[int]:
    if a == b:
        return None
    n = min(len(a), len(b))
    for i in range(n):
        if a[i] != b[i]:
            return i
    return n


def snapshot_tree(path: Path) -> Optional[Dict[str, Tuple[Any, ...]]]:
    """Recursive snapshot: relative path (with '/') -> type/size/content."""
    if not os.path.lexists(str(path)):
        return None
    if path.is_file():
        data = path.read_bytes()
        return {"": ("file", len(data), data)}
    out: Dict[str, Tuple[Any, ...]] = {}
    for base, dirs, files in os.walk(str(path)):
        for name in dirs:
            full = os.path.join(base, name)
            rel = os.path.relpath(full, str(path)).replace(os.sep, "/")
            out[rel] = ("dir",)
        for name in files:
            full = os.path.join(base, name)
            rel = os.path.relpath(full, str(path)).replace(os.sep, "/")
            try:
                data = Path(full).read_bytes()
            except OSError as exc:
                out[rel] = ("file", "unreadable", str(exc))
            else:
                out[rel] = ("file", len(data), data)
    return out


def diff_snapshots(expected: Dict[str, Tuple[Any, ...]],
                   actual: Dict[str, Tuple[Any, ...]]) -> str:
    missing = sorted(set(expected) - set(actual))
    extra = sorted(set(actual) - set(expected))
    differing = sorted(k for k in set(expected) & set(actual) if expected[k] != actual[k])
    return "missing=%r extra=%r content/type differs=%r" % (
        missing[:8], extra[:8], differing[:8])


def find_staging_files(root: Path) -> List[str]:
    hits: List[str] = []
    for base, dirs, files in os.walk(str(root)):
        for name in list(dirs) + list(files):
            low = name.lower()
            if any(hint in low for hint in STAGING_HINTS):
                hits.append(os.path.relpath(os.path.join(base, name), str(root)))
    return hits


def make_temp_dir(parent: Path, prefix: str) -> Path:
    """Create a unique temporary directory below *parent* (mkdtemp equivalent).

    On Windows this deliberately calls os.mkdir(path) without an explicit
    0o700 mode.  Explicit restrictive modes on Windows can create a DACL that
    lacks inherited sandbox ACEs, making the directory unusable by the same
    user.  Default-mode directories inherit the parent ACL.  On POSIX
    tempfile.mkdtemp is used unchanged.
    """
    if os.name != "nt":
        return Path(tempfile.mkdtemp(prefix=prefix, dir=str(parent)))
    for _ in range(100):
        candidate = parent / (prefix + secrets.token_hex(6))
        try:
            os.mkdir(str(candidate))
            return candidate
        except FileExistsError:
            continue
    raise OSError("could not create a unique temporary directory under %s" % parent)


def force_rmtree(path: Path) -> None:
    """Best-effort recursive removal that also clears read-only bits."""
    for base, dirs, files in os.walk(str(path)):
        for name in list(dirs) + list(files):
            try:
                os.chmod(os.path.join(base, name), 0o700)
            except OSError:
                pass
    try:
        shutil.rmtree(str(path))
    except OSError:
        shutil.rmtree(str(path), ignore_errors=True)


def has_experimental_warning(res: "Result") -> bool:
    text = res.stderr.decode("utf-8", "replace").lower()
    return ("experimental" in text) or ("实验" in text)


_MISSING = object()


def norm_key(key: Any) -> str:
    return re.sub(r"[^a-z0-9]+", "", str(key).lower())


def find_field(doc: Any, key: str) -> Any:
    """Find a field by exact (normalized) name; top-level keys win."""
    want = norm_key(key)
    if isinstance(doc, dict):
        for k, v in doc.items():
            if norm_key(k) == want:
                return v
        for v in doc.values():
            if isinstance(v, (dict, list)):
                found = find_field(v, key)
                if found is not _MISSING:
                    return found
    elif isinstance(doc, list):
        for v in doc:
            if isinstance(v, (dict, list)):
                found = find_field(v, key)
                if found is not _MISSING:
                    return found
    return _MISSING


def field_doc(doc: Any) -> str:
    if isinstance(doc, dict):
        return "top-level keys=%r" % (list(doc)[:30],)
    return "doc type=%s" % type(doc).__name__


def show(value: Any) -> str:
    return "<missing>" if value is _MISSING else repr(value)


# ---------------------------------------------------------------------------
# Test runner
# ---------------------------------------------------------------------------

class CheckFailed(Exception):
    """Raised to skip the remaining (dependent) checks of one subcase."""


@dataclass
class Result:
    argv: List[str]
    returncode: Optional[int]
    stdout: bytes
    stderr: bytes
    timed_out: bool
    timeout: float
    seconds: float


class Runner:
    def __init__(self, exe: Path, keep: bool, timeout: float, root: Path):
        self.exe = exe
        self.keep = keep
        self.timeout = timeout
        self.root = root
        # (status, case, check name, detail)
        self.results: List[Tuple[str, str, str, str]] = []
        self.current_case = ""
        self.current_dir: Optional[Path] = None
        self.timed_out = False

    # -- recording ---------------------------------------------------------

    def record(self, status: str, name: str, detail: str = "") -> None:
        self.results.append((status, self.current_case, name, detail))
        line = "%s [%s] %s" % (status, self.current_case, name)
        if status in ("FAIL", "SKIP") and detail:
            line += "  -- " + brief(detail, 600)
        print(line, flush=True)

    def check(self, name: str, condition: bool, detail: str = "") -> bool:
        if condition:
            self.record("PASS", name)
            return True
        self.record("FAIL", name, detail or "condition is false")
        return False

    def require(self, name: str, condition: bool, detail: str = "") -> bool:
        if not self.check(name, condition, detail):
            raise CheckFailed(name)
        return True

    @contextlib.contextmanager
    def case(self, name: str) -> Iterator[Path]:
        safe = re.sub(r"[^A-Za-z0-9_.-]+", "_", name).strip("_")[:60] or "case"
        directory = make_temp_dir(self.root, safe + "-")
        previous_case = self.current_case
        previous_dir = self.current_dir
        self.current_case = name
        self.current_dir = directory
        try:
            yield directory
        except CheckFailed:
            pass
        except Exception as exc:  # noqa: BLE001 - harness bug or unexpected output
            self.record("FAIL", "unexpected harness exception",
                        "%s: %s" % (type(exc).__name__, exc))
            traceback.print_exc(file=sys.stderr)
        finally:
            self.current_case = previous_case
            self.current_dir = previous_dir

    # -- subprocess --------------------------------------------------------

    def run(self, args: Sequence[Any], timeout: Optional[float] = None,
            cwd: Optional[Path] = None) -> Result:
        argv = [str(self.exe)] + [str(a) for a in args]
        limit = self.timeout if timeout is None else float(timeout)
        working = self.current_dir if cwd is None else cwd
        started = time.monotonic()
        try:
            completed = subprocess.run(
                argv,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=limit,
                cwd=str(working) if working is not None else None,
            )
            return Result(argv, completed.returncode, completed.stdout or b"",
                          completed.stderr or b"", False, limit,
                          time.monotonic() - started)
        except subprocess.TimeoutExpired as exc:
            self.timed_out = True
            return Result(argv, None,
                          exc.stdout if isinstance(exc.stdout, bytes) else b"",
                          exc.stderr if isinstance(exc.stderr, bytes) else b"",
                          True, limit, time.monotonic() - started)
        except OSError as exc:
            return Result(argv, None, b"", str(exc).encode("utf-8", "replace"),
                          False, limit, time.monotonic() - started)

    # -- assertions --------------------------------------------------------

    def rc(self, name: str, res: Result, expected: int, fatal: bool = True) -> bool:
        if res.timed_out:
            ok = False
            detail = "timed out after %gs (argv=%r)" % (res.timeout, res.argv[1:])
        elif res.returncode is None:
            ok = False
            detail = "could not launch executable: %s" % brief(res.stderr)
        else:
            ok = res.returncode == expected
            detail = ("" if ok else "expected exit code %d, got %d; stderr=%s"
                      % (expected, res.returncode, brief(res.stderr)))
        self.check("%s: exit code == %d" % (name, expected), ok, detail)
        if not ok and fatal:
            raise CheckFailed(name)
        return ok

    def rc_in(self, name: str, res: Result, expected: Sequence[int],
              fatal: bool = False) -> bool:
        allowed = sorted(set(int(x) for x in expected))
        if res.timed_out:
            ok = False
            detail = "timed out after %gs (argv=%r)" % (res.timeout, res.argv[1:])
        elif res.returncode is None:
            ok = False
            detail = "could not launch executable: %s" % brief(res.stderr)
        else:
            ok = res.returncode in allowed
            detail = ("" if ok else "expected one of %r, got %d; stderr=%s"
                      % (allowed, res.returncode, brief(res.stderr)))
        self.check("%s: exit code in %r" % (name, allowed), ok, detail)
        if not ok and fatal:
            raise CheckFailed(name)
        return ok

    def nonzero(self, name: str, res: Result) -> bool:
        if res.timed_out:
            ok = False
            detail = "timed out after %gs (argv=%r)" % (res.timeout, res.argv[1:])
        elif res.returncode is None:
            ok = False
            detail = "could not launch executable: %s" % brief(res.stderr)
        else:
            ok = res.returncode != 0
            detail = ("" if ok else "expected a non-zero exit code, got 0; stderr=%s"
                      % brief(res.stderr))
        return self.check("%s: exit code is non-zero" % name, ok, detail)

    def absent(self, name: str, path: Path) -> bool:
        return self.check("%s: target not created" % name,
                          not os.path.lexists(str(path)),
                          "unexpected output exists: %s" % path)

    def same(self, name: str, path: Path, expected: bytes) -> bool:
        if not path.is_file():
            return self.check(name, False, "missing file: %s" % path)
        actual = path.read_bytes()
        if actual == expected:
            return self.check(name, True)
        return self.check(
            name, False,
            "expected %d bytes, got %d bytes; first difference at offset %s"
            % (len(expected), len(actual), first_difference(actual, expected)))

    def json_doc(self, name: str, res: Result) -> Any:
        try:
            doc = json.loads(res.stdout.decode("utf-8-sig"))
        except Exception as exc:  # noqa: BLE001 - report any parse problem
            self.check(name, False, "invalid JSON (%s: %s); stdout=%s"
                       % (type(exc).__name__, exc, brief(res.stdout, 300)))
            return None
        self.check(name, True)
        return doc

    def entries_unchanged(self, name: str, before: Sequence[str],
                          after: Sequence[str]) -> bool:
        added = sorted(set(after) - set(before))
        removed = sorted(set(before) - set(after))
        return self.check(name, not added and not removed,
                          "new entries: %r; removed entries: %r" % (added[:10], removed[:10]))


# ---------------------------------------------------------------------------
# CLI helpers (only documented command-line forms)
# ---------------------------------------------------------------------------

def run_seal(r: Runner, inp: Path, out: Path, pubs: Sequence[Path],
             compress: Optional[str] = "none", experimental: bool = False) -> Result:
    args: List[Any] = ["a2xseal" if experimental else "a2seal"]
    if experimental:
        args.append("--experimental")
    args += ["-o", out]
    for pub in pubs:
        args += ["--to", pub]
    if compress is not None:
        args += ["--compress", compress]
    args.append(inp)
    return r.run(args)


def run_open(r: Runner, arc: Path, out: Path, vault: Path, pwf: Path,
             experimental: bool = False) -> Result:
    args: List[Any] = ["a2xopen" if experimental else "a2open"]
    if experimental:
        args.append("--experimental")
    args += ["-i", arc, "-o", out, "--vault", vault, "--passphrase-file", pwf]
    return r.run(args)


def run_pack(r: Runner, src: Path, out: Path, pubs: Sequence[Path],
             compress: Optional[str] = "none", experimental: bool = False) -> Result:
    args: List[Any] = ["a2xpack" if experimental else "a2pack"]
    if experimental:
        args.append("--experimental")
    args += ["-o", out]
    for pub in pubs:
        args += ["--to", pub]
    if compress is not None:
        args += ["--compress", compress]
    args.append(src)
    return r.run(args)


def run_unpack(r: Runner, arc: Path, outdir: Path, vault: Path, pwf: Path,
               experimental: bool = False) -> Result:
    args: List[Any] = ["a2xunpack" if experimental else "a2unpack"]
    if experimental:
        args.append("--experimental")
    args += ["-i", arc, "-o", outdir, "--vault", vault, "--passphrase-file", pwf]
    return r.run(args)


def make_vault(r: Runner, d: Path, label: str, pwf: Path,
               profile: str = "fast") -> Tuple[Path, Path]:
    """vault-init + vault-pub; environment failures abort the dependent case."""
    vault = d / ("vault-%s.bin" % label)
    pub = d / ("pub-%s.json" % label)
    res = r.run(["vault-init", "-o", vault, "--profile", profile,
                 "--passphrase-file", pwf])
    r.rc("setup: vault-init (%s)" % label, res, 0)
    res = r.run(["vault-pub", "-i", vault, "-o", pub, "--passphrase-file", pwf])
    r.rc("setup: vault-pub (%s)" % label, res, 0)
    return vault, pub


# ---------------------------------------------------------------------------
# Inspect JSON checks
# ---------------------------------------------------------------------------

def check_a2_inspect(r: Runner, label: str, doc: Any, *, suite: int,
                     transform: int, experimental: bool, slot_count: int,
                     payload_kind: int, version: int = 3) -> None:
    if doc is None:
        return

    def one(key: str, expected: Any, is_identity: bool = False) -> None:
        v = find_field(doc, key)
        if is_identity:
            ok = v is expected
        else:
            ok = v is not _MISSING and v == expected
        r.check("%s: %s == %r" % (label, key, expected), ok,
                "got %s; %s" % (show(v), field_doc(doc)))

    one("version", version)
    one("suite_id", suite)
    one("transform_id", transform)
    one("experimental", experimental, is_identity=True)
    one("authenticated", False, is_identity=True)
    one("slot_count", slot_count)
    one("payload_kind", payload_kind)

    fmt = find_field(doc, "format")
    r.check("%s: format is a non-empty string naming the A2 family" % label,
            isinstance(fmt, str) and bool(fmt.strip()) and ("a2" in fmt.lower()),
            "got %s; %s" % (show(fmt), field_doc(doc)))

    magic = find_field(doc, "magic")
    if magic is not _MISSING:
        r.check("%s: magic == 'ARGSEAL3'" % label, magic == "ARGSEAL3",
                "got %s; %s" % (show(magic), field_doc(doc)))

    warning = find_field(doc, "warning")
    r.check("%s: warning field is a non-empty string" % label,
            isinstance(warning, str) and bool(warning.strip()),
            "got %s; %s" % (show(warning), field_doc(doc)))

    r.check("%s: no identity_seed/seed/private key fields exposed" % label,
            find_field(doc, "identity_seed") is _MISSING
            and find_field(doc, "identitySeed") is _MISSING
            and find_field(doc, "seed") is _MISSING,
            field_doc(doc))


# ---------------------------------------------------------------------------
# 01-03: version, help, selftest
# ---------------------------------------------------------------------------

def case_meta_version(r: Runner, d: Path) -> None:
    res = r.run(["--version"])
    r.rc("--version", res, 0)
    out = res.stdout.decode("utf-8", "replace").strip()
    combined = (res.stdout + res.stderr).decode("utf-8", "replace").strip()
    r.check("--version reports exactly 'argoseal 3.0.0'",
            out == "argoseal 3.0.0" or combined == "argoseal 3.0.0",
            "stdout=%s stderr=%s" % (brief(res.stdout, 200), brief(res.stderr, 200)))
    r.check("--version no longer reports 2.0.0", "2.0.0" not in combined,
            "stdout+stderr=%s" % brief(combined, 200))


def case_meta_help(r: Runner, d: Path) -> None:
    res = r.run(["--help"])
    r.rc("--help", res, 0)
    text = (res.stdout + res.stderr).decode("utf-8", "replace")
    lowered = text.lower()
    missing = [w for w in A2_COMMANDS if w not in lowered]
    r.check("--help lists vault-init/vault-pub/a2seal/a2open/a2pack/a2unpack "
            "and a2xseal/a2xopen/a2xpack/a2xunpack",
            not missing, "missing command names: %r; help=%s"
            % (missing, brief(text, 1200)))
    r.check("--help carries an experimental / 实验 warning",
            ("experimental" in lowered) or ("实验" in text),
            "help=%s" % brief(text, 1200))


def case_meta_selftest(r: Runner, d: Path) -> None:
    res = r.run(["selftest"], timeout=max(r.timeout, 600.0))
    r.rc("selftest", res, 0)
    r.check("selftest prints a non-empty summary",
            bool((res.stdout + res.stderr).strip()),
            "selftest produced no output")


# ---------------------------------------------------------------------------
# 04-07: legacy A1 / T1 compatibility
# ---------------------------------------------------------------------------

def case_legacy_a1_sample(r: Runner, d: Path) -> None:
    if not (SAMPLE_A1.is_file() and SAMPLE_PLAIN.is_file()):
        r.check("legacy examples/sample.zip.aseal and sample.zip exist", False,
                "missing legacy example files")
        return
    pwf = write_pw(d / "pw.txt", DEMO_PASSPHRASE + "\n")
    out = d / "out.zip"
    res = r.run(["open", "--passphrase-file", pwf, SAMPLE_A1, "-o", out])
    if r.rc("A1 open legacy examples/sample.zip.aseal (demo passphrase)", res, 0):
        r.same("A1 legacy sample: plaintext equals examples/sample.zip",
               out, SAMPLE_PLAIN.read_bytes())


def case_legacy_t1_sample(r: Runner, d: Path) -> None:
    if not (SAMPLE_T1.is_file() and SAMPLE_PLAIN.is_file()):
        r.check("legacy examples/sample.zip.t1.aseal and sample.zip exist", False,
                "missing legacy example files")
        return
    pwf = write_pw(d / "pw.txt", DEMO_PASSPHRASE + "\n")
    out = d / "out.zip"
    res = r.run(["copen", "--passphrase-file", pwf, SAMPLE_T1, "-o", out])
    if r.rc("T1 copen legacy examples/sample.zip.t1.aseal (demo passphrase)", res, 0):
        r.same("T1 legacy sample: plaintext equals examples/sample.zip",
               out, SAMPLE_PLAIN.read_bytes())


def case_legacy_seal_open(r: Runner, d: Path) -> None:
    pwf = write_pw(d / "pw.txt", PASSPHRASE + "\n")
    data = det_bytes(4096, 4001)
    inp = write_file(d / "plain.bin", data)
    arc = d / "legacy-a1.aseal"
    res = r.run(["seal", "--profile", "fast", "--passphrase-file", pwf, inp, "-o", arc])
    if not r.rc("legacy seal (A1) small file", res, 0):
        return
    r.check("legacy seal keeps the A1 magic ARGSEAL1",
            arc.is_file() and arc.read_bytes()[:8] == b"ARGSEAL1",
            "missing archive or wrong magic")
    out = d / "opened.bin"
    res = r.run(["open", "--passphrase-file", pwf, arc, "-o", out])
    if r.rc("legacy open (A1) small file", res, 0):
        r.same("legacy seal/open roundtrip: plaintext identical", out, data)


def case_legacy_cseal_copen(r: Runner, d: Path) -> None:
    pwf = write_pw(d / "pw.txt", PASSPHRASE + "\n")
    data = compressible_text(65536)
    inp = write_file(d / "plain.bin", data)
    arc = d / "legacy-t1.aseal"
    res = r.run(["cseal", "--profile", "fast", "--passphrase-file", pwf, inp, "-o", arc])
    if not r.rc("legacy cseal (T1) small file", res, 0):
        return
    r.check("legacy cseal archive was written", arc.is_file() and arc.stat().st_size > 0,
            "missing archive")
    out = d / "opened.bin"
    res = r.run(["copen", "--passphrase-file", pwf, arc, "-o", out])
    if r.rc("legacy copen (T1) small file", res, 0):
        r.same("legacy cseal/copen roundtrip: plaintext identical", out, data)


# ---------------------------------------------------------------------------
# 08-13: Axiom Vault
# ---------------------------------------------------------------------------

def case_vault_init_basic(r: Runner, d: Path) -> None:
    pwf = write_pw(d / "pw.txt", PASSPHRASE + "\n")
    vault = d / "vault.bin"
    res = r.run(["vault-init", "-o", vault, "--profile", "fast", "--passphrase-file", pwf])
    if not r.rc("vault-init -o v --profile fast --passphrase-file pw", res, 0):
        return
    if not r.check("vault-init: vault file written", vault.is_file(),
                   "missing %s" % vault):
        return
    raw = vault.read_bytes()
    r.check("vault-init: file has the 68-byte header plus AEAD tag", len(raw) >= 68 + 16,
            "size=%d" % len(raw))
    if len(raw) >= 68:
        head = raw[:68]
        r.check("vault: magic == ARGVAULT", head[:8] == b"ARGVAULT", "magic=%r" % head[:8])
        r.check("vault: version == 1", int.from_bytes(head[8:10], "big") == 1,
                "version=%d" % int.from_bytes(head[8:10], "big"))
        r.check("vault: kdf_id == 1 (Argon2id)", int.from_bytes(head[10:12], "big") == 1,
                "kdf_id=%d" % int.from_bytes(head[10:12], "big"))
        r.check("vault: flags == 0", int.from_bytes(head[12:14], "big") == 0)
        r.check("vault: reserved0 == 0", int.from_bytes(head[14:16], "big") == 0)
        r.check("vault: memory_kib > 0", int.from_bytes(head[16:20], "big") > 0)
        t = int.from_bytes(head[20:24], "big")
        r.check("vault: time in 1..64", 1 <= t <= 64, "time=%d" % t)
        p = head[24]
        r.check("vault: threads in 1..16", 1 <= p <= 16, "threads=%d" % p)
        r.check("vault: reserved1 == 0", head[25:28] == b"\x00\x00\x00")
        r.check("vault: salt is non-zero", any(head[28:44]))
        r.check("vault: nonce is non-zero", any(head[44:68]))

    # vault-init must not overwrite an existing target.
    before = vault.read_bytes()
    res = r.run(["vault-init", "-o", vault, "--profile", "fast", "--passphrase-file", pwf])
    r.rc("vault-init with existing output", res, 6)
    r.check("vault-init existing output: vault bytes unchanged",
            vault.is_file() and vault.read_bytes() == before,
            "vault changed after refused overwrite")


def case_vault_pub_json(r: Runner, d: Path) -> None:
    pwf = write_pw(d / "pw.txt", PASSPHRASE + "\n")
    vault, pub = make_vault(r, d, "v", pwf)
    if not r.check("vault-pub: recipient bundle written", pub.is_file(), "missing %s" % pub):
        return
    raw = pub.read_bytes()
    r.check("vault-pub: bundle is at most 16 KiB", len(raw) <= 16 * 1024, "size=%d" % len(raw))
    try:
        doc = json.loads(raw.decode("utf-8"))
    except Exception as exc:  # noqa: BLE001
        r.check("vault-pub: valid UTF-8 JSON", False, "%s: %s; raw=%s"
                % (type(exc).__name__, exc, brief(raw, 200)))
        return
    r.check("vault-pub: valid UTF-8 JSON", True)
    r.check("vault-pub: exactly the schema/public_key/hint fields",
            isinstance(doc, dict) and set(doc.keys()) == {"schema", "public_key", "hint"},
            "keys=%r" % (list(doc.keys()) if isinstance(doc, dict) else type(doc).__name__))
    r.check("vault-pub: schema == argoseal-recipient-v1",
            doc.get("schema") == "argoseal-recipient-v1" if isinstance(doc, dict) else False,
            "schema=%r" % (doc.get("schema") if isinstance(doc, dict) else None))
    try:
        pk = base64.b64decode(doc["public_key"], validate=True)
    except Exception as exc:  # noqa: BLE001
        r.check("vault-pub: public_key is valid base64", False, str(exc))
        pk = b""
    else:
        r.check("vault-pub: public_key is valid base64", True)
    r.check("vault-pub: public_key decodes to the 1216-byte X-Wing public key",
            len(pk) == 1216, "decoded length=%d" % len(pk))
    hint = doc.get("hint")
    r.check("vault-pub: hint is 32 lowercase hex characters",
            isinstance(hint, str) and re.fullmatch(r"[0-9a-f]{32}", hint) is not None,
            "hint=%r" % (hint,))
    if len(pk) == 1216 and isinstance(hint, str):
        want = hashlib.sha256(b"ARGSEAL3/recipient-hint/v1\x00" + pk).digest()[:16].hex()
        r.check("vault-pub: hint == SHA-256('ARGSEAL3/recipient-hint/v1\\0' || public_key)[:16]",
                hint.lower() == want, "hint=%r expected=%r" % (hint, want))
    r.check("vault-pub: bundle does not leak the passphrase or a private seed",
            PASSPHRASE.encode() not in raw
            and b"identity_seed" not in raw
            and b"private" not in raw.lower(),
            "bundle contains sensitive-looking material")


def case_vault_wrong_passphrase(r: Runner, d: Path) -> None:
    pwf = write_pw(d / "pw.txt", PASSPHRASE + "\n")
    wrong = write_pw(d / "wrong.txt", WRONG_PASSPHRASE + "\n")
    vault, pub = make_vault(r, d, "v", pwf)

    out = d / "wrong-pub.json"
    res = r.run(["vault-pub", "-i", vault, "-o", out, "--passphrase-file", wrong])
    r.rc("vault-pub with wrong passphrase", res, 3)
    r.absent("vault-pub with wrong passphrase", out)

    data = compressible_text(500)
    inp = write_file(d / "plain.bin", data)
    arc = d / "sealed.aseal"
    r.rc("setup: a2seal to the vault recipient", run_seal(r, inp, arc, [pub]), 0)
    out = d / "opened.bin"
    res = run_open(r, arc, out, vault, wrong)
    r.rc("a2open with wrong passphrase", res, 3)
    r.absent("a2open with wrong passphrase", out)


def case_vault_tamper_bytes(r: Runner, d: Path) -> None:
    pwf = write_pw(d / "pw.txt", PASSPHRASE + "\n")
    vault, _pub = make_vault(r, d, "v", pwf)
    orig = vault.read_bytes()
    offsets = [
        ("magic[0]", 0, 0x01), ("version byte", 9, 0x01), ("kdf_id byte", 11, 0x01),
        ("flags byte", 13, 0x01), ("salt[0]", 28, 0x01), ("salt[7]", 35, 0x01),
        ("vault nonce[0]", 44, 0x01), ("vault nonce[15]", 59, 0x01),
        ("ciphertext[0]", 68, 0x01), ("ciphertext middle", len(orig) // 2, 0x01),
        ("tag last byte", len(orig) - 1, 0x01),
    ]
    for i, (label, off, mask) in enumerate(offsets):
        tampered = d / ("tampered-vault-%02d.bin" % i)
        write_file(tampered, flip_byte(orig, off, mask))
        out = d / ("tampered-pub-%02d.json" % i)
        res = r.run(["vault-pub", "-i", tampered, "-o", out, "--passphrase-file", pwf])
        r.rc_in("vault-pub with tampered vault (%s)" % label, res, (3, 4))
        r.absent("vault-pub with tampered vault (%s)" % label, out)


def case_vault_truncated(r: Runner, d: Path) -> None:
    pwf = write_pw(d / "pw.txt", PASSPHRASE + "\n")
    vault, _pub = make_vault(r, d, "v", pwf)
    orig = vault.read_bytes()
    cuts = [("60 bytes (partial header)", 60), ("68 bytes (header only)", 68),
            ("78 bytes (ciphertext shorter than tag)", 78),
            ("half the file", len(orig) // 2)]
    for i, (label, size) in enumerate(cuts):
        if size >= len(orig):
            r.check("setup: truncation size %d below original %d" % (size, len(orig)),
                    False, "cannot truncate")
            continue
        truncated = write_file(d / ("truncated-vault-%02d.bin" % i), orig[:size])
        out = d / ("truncated-pub-%02d.json" % i)
        res = r.run(["vault-pub", "-i", truncated, "-o", out, "--passphrase-file", pwf])
        r.rc("vault-pub with vault truncated to %s" % label, res, 4)
        r.absent("vault-pub with vault truncated to %s" % label, out)


def case_vault_passphrase_file_errors(r: Runner, d: Path) -> None:
    pwf = write_pw(d / "pw.txt", PASSPHRASE + "\n")
    vault, pub = make_vault(r, d, "v", pwf)
    empty = write_pw(d / "empty.txt", "")
    only_newline = write_pw(d / "newline-only.txt", "\n")
    missing = d / "missing-pw.txt"
    short = write_pw(d / "short.txt", "short-pass\n")  # 10 code points, below the 12 minimum

    out = d / "empty-pub.json"
    res = r.run(["vault-pub", "-i", vault, "-o", out, "--passphrase-file", empty])
    r.rc("vault-pub with empty passphrase file", res, 2)
    r.absent("vault-pub with empty passphrase file", out)

    out = d / "newline-pub.json"
    res = r.run(["vault-pub", "-i", vault, "-o", out, "--passphrase-file", only_newline])
    r.rc("vault-pub with newline-only passphrase file", res, 2)
    r.absent("vault-pub with newline-only passphrase file", out)

    out = d / "missing-pub.json"
    res = r.run(["vault-pub", "-i", vault, "-o", out, "--passphrase-file", missing])
    r.rc_in("vault-pub with a missing passphrase-file path (legacy I/O code)", res, (2, 5))
    r.absent("vault-pub with a missing passphrase-file path", out)

    out = d / "nodest-pub.json"
    res = r.run(["vault-pub", "-i", vault, "-o", out, "--passphrase-file"])
    r.rc("vault-pub with --passphrase-file lacking a value", res, 2)
    r.absent("vault-pub with --passphrase-file lacking a value", out)

    v2 = d / "vault-empty-pw.bin"
    res = r.run(["vault-init", "-o", v2, "--profile", "fast", "--passphrase-file", empty])
    r.rc("vault-init with empty passphrase file", res, 2)
    r.absent("vault-init with empty passphrase file", v2)

    v3 = d / "vault-short-pw.bin"
    res = r.run(["vault-init", "-o", v3, "--profile", "fast", "--passphrase-file", short])
    r.rc("vault-init with a 10-code-point passphrase (below the 12 minimum)", res, 2)
    r.absent("vault-init with a 10-code-point passphrase", v3)

    data = compressible_text(400)
    inp = write_file(d / "plain.bin", data)
    arc = d / "sealed.aseal"
    r.rc("setup: a2seal for empty-pw open probe", run_seal(r, inp, arc, [pub]), 0)
    out = d / "opened-empty-pw.bin"
    res = run_open(r, arc, out, vault, empty)
    r.rc("a2open with empty passphrase file", res, 2)
    r.absent("a2open with empty passphrase file", out)


# ---------------------------------------------------------------------------
# 14-18: A2-S roundtrip, inspect, compression
# ---------------------------------------------------------------------------

def case_a2s_roundtrip_sizes(r: Runner, d: Path) -> None:
    pwf = write_pw(d / "pw.txt", PASSPHRASE + "\n")
    vault, pub = make_vault(r, d, "v", pwf)
    variants = [("empty", 0, 5001), ("small-200B", 200, 5002),
                ("1MiB+123", CHUNK_SIZE + 123, 5003),
                ("2MiB+777", 2 * CHUNK_SIZE + 777, 5004)]
    for label, size, seed in variants:
        data = compressible_text(size) if size <= 4096 else det_bytes(size, seed)
        inp = write_file(d / ("plain-%d.bin" % seed), data)
        arc = d / ("arc-%d.aseal" % seed)
        res = run_seal(r, inp, arc, [pub], compress="none")
        if not r.rc("a2seal --to pub INPUT -o OUT --compress none [%s]" % label, res, 0):
            continue
        r.check("a2seal %s: archive magic is ARGSEAL3" % label,
                arc.is_file() and arc.read_bytes()[:8] == b"ARGSEAL3",
                "missing archive or wrong magic")
        if size >= 64 and data:
            marker = data[:64]
            r.check("a2seal %s: plaintext marker not verbatim in ciphertext" % label,
                    arc.is_file() and marker not in arc.read_bytes(),
                    "plaintext marker found in archive")
        out = d / ("opened-%d.bin" % seed)
        res = run_open(r, arc, out, vault, pwf)
        if r.rc("a2open with vault+passphrase [%s]" % label, res, 0):
            r.same("a2open %s: plaintext byte-for-byte identical" % label, out, data)


def case_a2s_inspect(r: Runner, d: Path) -> None:
    pwf = write_pw(d / "pw.txt", PASSPHRASE + "\n")
    _vault, pub = make_vault(r, d, "v", pwf)
    data = b"ArgoSeal A2-S inspect payload 0123456789\n" * 20
    inp = write_file(d / "plain.bin", data)
    arc = d / "inspect.aseal"
    r.rc("setup: a2seal for inspect", run_seal(r, inp, arc, [pub]), 0)
    res = r.run(["inspect", "--json", arc])
    if not r.rc("inspect --json on an A2-S archive (no vault/passphrase needed)", res, 0):
        return
    doc = r.json_doc("inspect --json A2-S: stdout is valid JSON", res)
    check_a2_inspect(r, "A2-S inspect", doc, suite=4, transform=0,
                     experimental=False, slot_count=1, payload_kind=1)
    r.check("A2-S inspect: does not leak the passphrase or plaintext",
            PASSPHRASE.encode() not in res.stdout
            and data[:32] not in res.stdout,
            "stdout contains passphrase or plaintext marker")


def case_a2s_compress_auto(r: Runner, d: Path) -> None:
    pwf = write_pw(d / "pw.txt", PASSPHRASE + "\n")
    vault, pub = make_vault(r, d, "v", pwf)
    data = compressible_text(CHUNK_SIZE + CHUNK_SIZE // 2)  # 1.5 MiB
    inp = write_file(d / "text.bin", data)
    none_arc = d / "none.aseal"
    auto_arc = d / "auto.aseal"
    default_arc = d / "default.aseal"
    if not r.rc("a2seal --compress none on 1.5MiB compressible text",
                run_seal(r, inp, none_arc, [pub], compress="none"), 0):
        return
    if not r.rc("a2seal --compress auto on 1.5MiB compressible text",
                run_seal(r, inp, auto_arc, [pub], compress="auto"), 0):
        return
    res = r.run(["a2seal", "-o", default_arc, "--to", pub, inp])
    if not r.rc("a2seal with --compress omitted (defaults to auto)", res, 0):
        return
    none_sz = none_arc.stat().st_size
    auto_sz = auto_arc.stat().st_size
    default_sz = default_arc.stat().st_size
    r.check("compressible: auto archive is < 60% of the --compress none archive",
            auto_sz * 100 < none_sz * 60,
            "none=%d auto=%d (%.1f%%)" % (none_sz, auto_sz, 100.0 * auto_sz / max(1, none_sz)))
    r.check("compressible: default-compression archive is < 60% of none",
            default_sz * 100 < none_sz * 60,
            "none=%d default=%d (%.1f%%)"
            % (none_sz, default_sz, 100.0 * default_sz / max(1, none_sz)))
    out = d / "auto-open.bin"
    res = run_open(r, auto_arc, out, vault, pwf)
    if r.rc("a2open --compress auto archive", res, 0):
        r.same("compressible auto roundtrip: plaintext identical", out, data)
    out = d / "default-open.bin"
    res = run_open(r, default_arc, out, vault, pwf)
    if r.rc("a2open default-compression archive", res, 0):
        r.same("compressible default roundtrip: plaintext identical", out, data)


def case_a2s_compress_random(r: Runner, d: Path) -> None:
    pwf = write_pw(d / "pw.txt", PASSPHRASE + "\n")
    vault, pub = make_vault(r, d, "v", pwf)
    data = det_bytes(2 * CHUNK_SIZE + 777, 5101)
    inp = write_file(d / "random.bin", data)
    none_arc = d / "none.aseal"
    auto_arc = d / "auto.aseal"
    if not r.rc("a2seal --compress none on 2MiB+777 random data",
                run_seal(r, inp, none_arc, [pub], compress="none"), 0):
        return
    if not r.rc("a2seal --compress auto on 2MiB+777 random data",
                run_seal(r, inp, auto_arc, [pub], compress="auto"), 0):
        return
    none_sz = none_arc.stat().st_size
    auto_sz = auto_arc.stat().st_size
    r.check("random 2MiB+777: auto archive does not exceed none by more than 256 bytes "
            "(raw fallback, no inflation)",
            auto_sz <= none_sz + 256,
            "none=%d auto=%d delta=%d" % (none_sz, auto_sz, auto_sz - none_sz))
    out = d / "auto-open.bin"
    res = run_open(r, auto_arc, out, vault, pwf)
    if r.rc("a2open random auto archive", res, 0):
        r.same("random auto roundtrip: plaintext identical", out, data)


def case_a2s_compress_codecs(r: Runner, d: Path) -> None:
    pwf = write_pw(d / "pw.txt", PASSPHRASE + "\n")
    vault, pub = make_vault(r, d, "v", pwf)
    data = compressible_text(CHUNK_SIZE + 123)
    inp = write_file(d / "text.bin", data)
    sizes: Dict[str, int] = {}
    for codec in ("none", "deflate", "zstd"):
        arc = d / ("codec-%s.aseal" % codec)
        out = d / ("codec-%s.bin" % codec)
        if not r.rc("a2seal --compress %s" % codec,
                    run_seal(r, inp, arc, [pub], compress=codec), 0):
            continue
        if not r.rc("a2open archive sealed with --compress %s" % codec,
                    run_open(r, arc, out, vault, pwf), 0):
            continue
        r.same("--compress %s roundtrip: plaintext identical" % codec, out, data)
        sizes[codec] = arc.stat().st_size
    if "none" in sizes and "deflate" in sizes:
        r.check("deflate archive is smaller than the none archive on compressible text",
                sizes["deflate"] < sizes["none"],
                "none=%d deflate=%d" % (sizes["none"], sizes["deflate"]))
    if "none" in sizes and "zstd" in sizes:
        r.check("zstd archive is smaller than the none archive on compressible text",
                sizes["zstd"] < sizes["none"],
                "none=%d zstd=%d" % (sizes["none"], sizes["zstd"]))


# ---------------------------------------------------------------------------
# 19-21: multiple recipients and the wrong vault
# ---------------------------------------------------------------------------

def case_multi_recipient(r: Runner, d: Path) -> None:
    pw1 = write_pw(d / "pw1.txt", PASSPHRASE + "\n")
    pw2 = write_pw(d / "pw2.txt", PASSPHRASE_2 + "\n")
    pw3 = write_pw(d / "pw3.txt", PASSPHRASE_3 + "\n")
    v1, pub1 = make_vault(r, d, "1", pw1)
    v2, pub2 = make_vault(r, d, "2", pw2)
    v3, _pub3 = make_vault(r, d, "3", pw3)
    data = compressible_text(3000)
    inp = write_file(d / "plain.bin", data)
    H2 = a2_header_size(2)

    arc12 = d / "to-1-2.aseal"
    res = run_seal(r, inp, arc12, [pub1, pub2], compress="none")
    if r.rc("a2seal --to pub1 --to pub2", res, 0):
        r.check("two-recipient archive: magic ARGSEAL3",
                arc12.read_bytes()[:8] == b"ARGSEAL3")
        r.check("two-recipient archive: header length matches two 1208-byte slots",
                len(arc12.read_bytes()) >= H2)
        for label, vault, pwf in (("vault1", v1, pw1), ("vault2", v2, pw2)):
            out = d / ("open12-%s.bin" % label)
            res = run_open(r, arc12, out, vault, pwf)
            if r.rc("a2open two-recipient archive with %s" % label, res, 0):
                r.same("two-recipient archive opened by %s: plaintext identical"
                       % label, out, data)
        res = r.run(["inspect", "--json", arc12])
        if r.rc("inspect --json two-recipient archive", res, 0):
            doc = r.json_doc("inspect --json two-recipient: valid JSON", res)
            check_a2_inspect(r, "two-recipient inspect", doc, suite=4, transform=0,
                             experimental=False, slot_count=2, payload_kind=1)
        out = d / "open12-vault3.bin"
        res = run_open(r, arc12, out, v3, pw3)
        r.rc("a2open two-recipient archive with a third (wrong) vault", res, 3)
        r.absent("a2open two-recipient archive with a third (wrong) vault", out)

    arc21 = d / "to-2-1.aseal"
    res = run_seal(r, inp, arc21, [pub2, pub1], compress="none")
    if r.rc("a2seal --to pub2 --to pub1 (reversed recipient order)", res, 0):
        for label, vault, pwf in (("vault1", v1, pw1), ("vault2", v2, pw2)):
            out = d / ("open21-%s.bin" % label)
            res = run_open(r, arc21, out, vault, pwf)
            if r.rc("a2open reversed two-recipient archive with %s" % label, res, 0):
                r.same("reversed two-recipient archive opened by %s: plaintext identical"
                       % label, out, data)
        res = r.run(["inspect", "--json", arc21])
        if r.rc("inspect --json reversed two-recipient archive", res, 0):
            doc = r.json_doc("inspect --json reversed two-recipient: valid JSON", res)
            check_a2_inspect(r, "reversed two-recipient inspect", doc, suite=4,
                             transform=0, experimental=False, slot_count=2,
                             payload_kind=1)


def case_wrong_vault(r: Runner, d: Path) -> None:
    pwf = write_pw(d / "pw.txt", PASSPHRASE + "\n")
    va, puba = make_vault(r, d, "a", pwf)
    vb, _pubb = make_vault(r, d, "b", pwf)
    data = det_bytes(4096, 6001)
    inp = write_file(d / "plain.bin", data)
    arc = d / "for-a.aseal"
    if not r.rc("setup: a2seal to recipient A", run_seal(r, inp, arc, [puba]), 0):
        return
    out = d / "wrong-vault.bin"
    res = run_open(r, arc, out, vb, pwf)
    r.rc("a2open archive for A with the unrelated vault B", res, 3)
    r.absent("a2open archive for A with the unrelated vault B", out)
    r.check("wrong-vault a2open: stdout is empty", res.stdout == b"",
            "stdout=%s" % brief(res.stdout))
    out = d / "right-vault.bin"
    res = run_open(r, arc, out, va, pwf)
    if r.rc("a2open archive for A with vault A", res, 0):
        r.same("wrong-vault control: plaintext identical", out, data)


# ---------------------------------------------------------------------------
# 22-26: A2-S authentication and format errors
# ---------------------------------------------------------------------------

def _seal_probe(r: Runner, d: Path) -> Tuple[Path, Path, Path, bytes]:
    """Create a fast vault, recipient bundle, and a non-empty A2-S archive."""
    pwf = write_pw(d / "pw.txt", PASSPHRASE + "\n")
    vault, pub = make_vault(r, d, "v", pwf)
    data = compressible_text(200_000) + b"ArgoSeal A2 tamper probe\n"
    inp = write_file(d / "plain.bin", data)
    arc = d / "probe.aseal"
    r.rc("setup: a2seal tamper-probe archive", run_seal(r, inp, arc, [pub]), 0)
    return vault, pwf, arc, data


def case_auth_tamper_data(r: Runner, d: Path) -> None:
    vault, pwf, arc, _data = _seal_probe(r, d)
    orig = arc.read_bytes()
    H = a2_header_size(1)
    tampered = write_file(d / "tampered-data.aseal", flip_byte(orig, H + 8 + 8 + 13, 0x01))
    out = d / "opened.bin"
    res = run_open(r, tampered, out, vault, pwf)
    r.rc("a2open with one flipped A2 data-ciphertext byte", res, 3)
    r.absent("a2open with flipped data ciphertext", out)


def case_auth_tamper_header_tag(r: Runner, d: Path) -> None:
    vault, pwf, arc, _data = _seal_probe(r, d)
    orig = arc.read_bytes()
    H = a2_header_size(1)
    for label, off in (("header_tag first byte", H - 16), ("header_tag last byte", H - 1)):
        tampered = write_file(d / ("tampered-%s.aseal" % label.replace(" ", "-")),
                              flip_byte(orig, off, 0x01))
        out = d / ("opened-%s.bin" % label.replace(" ", "-"))
        res = run_open(r, tampered, out, vault, pwf)
        r.rc("a2open with tampered %s" % label, res, 3)
        r.absent("a2open with tampered %s" % label, out)


def case_auth_tamper_slots(r: Runner, d: Path) -> None:
    vault, pwf, arc, _data = _seal_probe(r, d)
    orig = arc.read_bytes()
    fields = [("recipient_hint", 48 + 2), ("slot_nonce", 48 + 16 + 5),
              ("kem_ct", 48 + 40 + 333), ("wrapped_ak", 48 + 1160 + 10)]
    for label, off in fields:
        tampered = write_file(d / ("tampered-%s.aseal" % label),
                              flip_byte(orig, off, 0x01))
        out = d / ("opened-%s.bin" % label)
        res = run_open(r, tampered, out, vault, pwf)
        r.rc_in("a2open with tampered slot field %s" % label, res, (3, 4))
        r.absent("a2open with tampered slot field %s" % label, out)


def case_format_truncate_trailing_magic(r: Runner, d: Path) -> None:
    vault, pwf, arc, _data = _seal_probe(r, d)
    orig = arc.read_bytes()
    H = a2_header_size(1)
    cases = [
        ("truncated by 1 byte", orig[:-1], 4),
        ("truncated inside the payload", orig[:H + 20], 4),
        ("truncated inside header_tag", orig[:H - 1], 4),
        ("one trailing NUL byte", orig + b"\x00", 4),
        ("trailing junk bytes", orig + b"ARGOSEA", 4),
        ("bad magic (first byte flipped)", flip_byte(orig, 0, 0x01), 4),
        ("bad magic (ARGSEAL2)", b"ARGSEAL2" + orig[8:], 4),
    ]
    for i, (label, data, expected) in enumerate(cases):
        bad = write_file(d / ("format-%02d.aseal" % i), data)
        out = d / ("format-%02d.bin" % i)
        res = run_open(r, bad, out, vault, pwf)
        r.rc("a2open %s" % label, res, expected, fatal=False)
        r.absent("a2open %s" % label, out)


def case_format_header_fields(r: Runner, d: Path) -> None:
    vault, pwf, arc, _data = _seal_probe(r, d)
    orig = arc.read_bytes()
    H = a2_header_size(1)
    mutations = [
        ("suite 4->5 (transform still 0)", 10, b"\x00\x05"),
        ("suite 4->9", 10, b"\x00\x09"),
        ("transform 0->2", 15, b"\x02"),
        ("transform 0->1", 15, b"\x01"),
        ("flags non-zero", 12, b"\x00\x01"),
        ("slot_count 1->2", 40, b"\x00\x02"),
        ("slot_count 1->0", 40, b"\x00\x00"),
        ("reserved0 non-zero", 43, b"\x01"),
        ("reserved1 non-zero", 47, b"\x01"),
        ("chunk_size 0", 20, b"\x00\x00\x00\x00"),
        ("header_len +1", 16, (H + 1).to_bytes(4, "big")),
        ("payload_kind 0", 14, b"\x00"),
        ("payload_kind 3", 14, b"\x03"),
        ("version 3->2", 8, b"\x00\x02"),
    ]
    for i, (label, off, value) in enumerate(mutations):
        bad = write_file(d / ("header-%02d.aseal" % i),
                         replace_bytes(orig, off, value))
        out = d / ("header-%02d.bin" % i)
        res = run_open(r, bad, out, vault, pwf)
        r.rc("a2open header mutated: %s" % label, res, 4, fatal=False)
        r.absent("a2open header mutated: %s" % label, out)


# ---------------------------------------------------------------------------
# 27-30: output policy and CLI usage errors
# ---------------------------------------------------------------------------

def case_policy_output_exists(r: Runner, d: Path) -> None:
    pwf = write_pw(d / "pw.txt", PASSPHRASE + "\n")
    vault, pub = make_vault(r, d, "v", pwf)
    data = compressible_text(600)
    inp = write_file(d / "plain.bin", data)
    arc = d / "probe.aseal"
    r.rc("setup: a2seal probe archive", run_seal(r, inp, arc, [pub]), 0)

    sentinel = b"KEEP-OPEN-TARGET-UNCHANGED"
    out = write_file(d / "existing-open.bin", sentinel)
    res = run_open(r, arc, out, vault, pwf)
    r.rc("a2open with existing output", res, 6)
    r.same("a2open existing output: file bytes unchanged", out, sentinel)

    out = write_file(d / "existing-seal.aseal", sentinel)
    res = run_seal(r, inp, out, [pub])
    r.rc("a2seal with existing output", res, 6)
    r.same("a2seal existing output: file bytes unchanged", out, sentinel)

    src = d / "src"
    write_file(src / "a.txt", b"alpha\n")
    out = write_file(d / "existing-pack.aseal", sentinel)
    res = run_pack(r, src, out, [pub])
    r.rc("a2pack with existing output", res, 6)
    r.same("a2pack existing output: file bytes unchanged", out, sentinel)

    packarc = d / "pack.aseal"
    r.rc("setup: a2pack archive for unpack output-exists probe",
         run_pack(r, src, packarc, [pub]), 0)
    existing_dir = d / "existing-unpack-dir"
    write_file(existing_dir / "keep.txt", b"keep me\n")
    before = snapshot_tree(existing_dir)
    res = run_unpack(r, packarc, existing_dir, vault, pwf)
    r.rc("a2unpack with existing target directory", res, 6)
    r.check("a2unpack existing target: directory tree unchanged",
            snapshot_tree(existing_dir) == before,
            "existing directory was modified")

    xout = write_file(d / "existing-xseal.aseal", sentinel)
    res = run_seal(r, inp, xout, [pub], experimental=True)
    r.rc("a2xseal --experimental with existing output", res, 6)
    r.same("a2xseal existing output: file bytes unchanged", xout, sentinel)


def case_usage_missing_input(r: Runner, d: Path) -> None:
    pwf = write_pw(d / "pw.txt", PASSPHRASE + "\n")
    vault, pub = make_vault(r, d, "v", pwf)
    missing = d / "does-not-exist.bin"

    out = d / "missing-seal.aseal"
    res = run_seal(r, missing, out, [pub])
    r.rc("a2seal with nonexistent INPUT", res, 5)
    r.absent("a2seal with nonexistent INPUT", out)

    out = d / "missing-open.bin"
    res = run_open(r, missing, out, vault, pwf)
    r.rc("a2open with nonexistent archive", res, 5)
    r.absent("a2open with nonexistent archive", out)

    out = d / "missing-pack.aseal"
    res = run_pack(r, d / "does-not-exist-dir", out, [pub])
    r.rc("a2pack with nonexistent source directory", res, 5)
    r.absent("a2pack with nonexistent source directory", out)

    outdir = d / "missing-unpack"
    res = run_unpack(r, missing, outdir, vault, pwf)
    r.rc("a2unpack with nonexistent archive", res, 5)
    r.absent("a2unpack with nonexistent archive", outdir)


def case_usage_to_required(r: Runner, d: Path) -> None:
    pwf = write_pw(d / "pw.txt", PASSPHRASE + "\n")
    _vault, pub = make_vault(r, d, "v", pwf)
    inp = write_file(d / "plain.bin", b"small usage probe\n" * 8)
    src = d / "src"
    write_file(src / "a.txt", b"alpha\n")

    out = d / "no-to-seal.aseal"
    res = r.run(["a2seal", "-o", out, inp])
    r.rc("a2seal without any --to (empty recipient list)", res, 2)
    r.absent("a2seal without any --to", out)

    out = d / "no-to-pack.aseal"
    res = r.run(["a2pack", "-o", out, src])
    r.rc("a2pack without any --to (empty recipient list)", res, 2)
    r.absent("a2pack without any --to", out)

    out = d / "no-to-xseal.aseal"
    res = r.run(["a2xseal", "--experimental", "-o", out, inp])
    r.rc("a2xseal --experimental without any --to", res, 2)
    r.absent("a2xseal --experimental without any --to", out)

    out = d / "empty-to.aseal"
    res = r.run(["a2seal", "-o", out, "--to=", inp])
    r.rc_in("a2seal with an empty --to= value", res, (2, 4, 5))
    r.absent("a2seal with an empty --to= value", out)

    out = d / "dangling-to.aseal"
    res = r.run(["a2seal", "-o", out, inp, "--to"])
    r.rc("a2seal with a dangling --to without value", res, 2)
    r.absent("a2seal with a dangling --to without value", out)


def case_usage_bad_recipient(r: Runner, d: Path) -> None:
    pwf = write_pw(d / "pw.txt", PASSPHRASE + "\n")
    _vault, pub = make_vault(r, d, "v", pwf)
    inp = write_file(d / "plain.bin", b"bad recipient probe\n" * 8)
    doc = json.loads(pub.read_text(encoding="utf-8"))
    good = json.dumps(doc, separators=(",", ":")).encode("utf-8")

    def variant(**changes: Any) -> bytes:
        out = dict(doc)
        out.update(changes)
        return json.dumps(out, separators=(",", ":")).encode("utf-8")

    bads = [
        ("not JSON", b"{not json"),
        ("empty file", b""),
        ("wrong schema", variant(schema="argoseal-recipient-v0")),
        ("short public_key", variant(public_key=base64.b64encode(b"\x01" * 32).decode())),
        ("invalid base64", variant(public_key="!!!!not-base64!!!!")),
        ("wrong hint", variant(hint="00" * 16)),
        ("short hint", variant(hint="00" * 8)),
        ("unknown field", variant(extra="x")),
        ("trailing JSON", good + b" {}"),
        ("truncated JSON", good[:-5]),
    ]
    for i, (label, blob) in enumerate(bads):
        bad = write_file(d / ("bad-recipient-%02d.json" % i), blob)
        out = d / ("bad-recipient-%02d.aseal" % i)
        res = run_seal(r, inp, out, [bad])
        r.rc_in("a2seal with bad recipient JSON (%s)" % label, res, (2, 4))
        r.absent("a2seal with bad recipient JSON (%s)" % label, out)

    out = d / "missing-recipient.aseal"
    res = run_seal(r, inp, out, [d / "no-such-recipient.json"])
    r.rc("a2seal with a nonexistent recipient bundle path", res, 5)
    r.absent("a2seal with a nonexistent recipient bundle path", out)


# ---------------------------------------------------------------------------
# 31: cross-suite rejection
# ---------------------------------------------------------------------------

def case_cross_suite(r: Runner, d: Path) -> None:
    pwf = write_pw(d / "pw.txt", PASSPHRASE + "\n")
    vault, pub = make_vault(r, d, "v", pwf)
    data = compressible_text(900)
    inp = write_file(d / "plain.bin", data)
    s_arc = d / "stable.aseal"
    x_arc = d / "experimental.aseal"
    r.rc("setup: a2seal stable archive", run_seal(r, inp, s_arc, [pub]), 0)
    r.rc("setup: a2xseal --experimental archive",
         run_seal(r, inp, x_arc, [pub], experimental=True), 0)

    checks = [
        ("a2open refuses the legacy A1 sample", ["a2open"], SAMPLE_A1, "bin"),
        ("a2open refuses the legacy T1 sample", ["a2open"], SAMPLE_T1, "bin"),
        ("a2open refuses an A2-X (suite 5) archive", ["a2open"], x_arc, "bin"),
        ("a2xopen refuses the legacy T1 sample",
         ["a2xopen", "--experimental"], SAMPLE_T1, "bin"),
        ("a2xopen refuses an A2-S (suite 4) archive",
         ["a2xopen", "--experimental"], s_arc, "bin"),
        ("a2unpack refuses the legacy T1 sample", ["a2unpack"], SAMPLE_T1, "dir"),
        ("a2xunpack refuses an A2-S (suite 4) archive",
         ["a2xunpack", "--experimental"], s_arc, "dir"),
    ]
    for i, (label, base, input_arc, kind) in enumerate(checks):
        out = d / ("cross-%02d.%s" % (i, kind))
        args = list(base) + ["-i", input_arc, "-o", out, "--vault", vault,
                             "--passphrase-file", pwf]
        res = r.run(args)
        r.nonzero(label, res)
        r.absent(label, out)
        if res.returncode is not None:
            r.check("%s: rejection is a policy/format usage error (not a crash code)"
                    % label, res.returncode in (2, 4, 6),
                    "exit code=%d; stderr=%s" % (res.returncode, brief(res.stderr)))

    # The legacy readers must refuse the new format as well.
    for label, base, input_arc in (
            ("legacy copen refuses an A2-S archive", ["copen"], s_arc),
            ("legacy A1 open refuses an A2-S archive", ["open"], s_arc),
            ("legacy copen refuses an A2-X archive", ["copen"], x_arc),
            ("legacy A1 open refuses an A2-X archive", ["open"], x_arc)):
        out = d / (label.replace(" ", "-") + ".bin")
        res = r.run(list(base) + ["--passphrase-file", pwf, input_arc, "-o", out])
        r.nonzero(label, res)
        r.absent(label, out)


# ---------------------------------------------------------------------------
# 32-36: A2 pack / unpack
# ---------------------------------------------------------------------------

def _pack_tree(src: Path) -> None:
    write_file(src / "alpha.txt", b"alpha line\n" * 10)
    write_file(src / "sub" / "deep" / "beta.bin", det_bytes(7000, 9101))
    (src / "empty-dir").mkdir(parents=True)
    write_file(src / "空目录-🌸" / "inner.txt", b"unicode inner\n")
    write_file(src / "文件-测试-é.txt", b"unicode file\n")
    write_file(src / "empty.txt", b"")
    write_file(src / "exact-1MiB.bin", det_bytes(CHUNK_SIZE, 9102))
    # Long, but keep the absolute path below the classic Windows MAX_PATH limit
    # even when the test root sits in a deep --workdir or the repo fallback.
    long_len = max(40, min(120, 250 - len(str(src)) - len(".txt")))
    write_file(src / ("L" * long_len + ".txt"), b"long name\n")


def case_pack_tree(r: Runner, d: Path) -> None:
    pwf = write_pw(d / "pw.txt", PASSPHRASE + "\n")
    vault, pub = make_vault(r, d, "v", pwf)
    src = d / "src"
    _pack_tree(src)
    expected = snapshot_tree(src)
    arc = d / "tree.aseal"
    res = run_pack(r, src, arc, [pub], compress="none")
    if not r.rc("a2pack nested/Unicode/long-name/empty-file/1MiB tree", res, 0):
        return
    r.check("a2pack: archive magic is ARGSEAL3",
            arc.is_file() and arc.read_bytes()[:8] == b"ARGSEAL3",
            "missing archive or wrong magic")
    res = r.run(["inspect", "--json", arc])
    if r.rc("inspect --json on an a2pack archive", res, 0):
        doc = r.json_doc("inspect --json a2pack: valid JSON", res)
        check_a2_inspect(r, "a2pack inspect", doc, suite=4, transform=0,
                         experimental=False, slot_count=1, payload_kind=2)
    out = d / "unpacked"
    res = run_unpack(r, arc, out, vault, pwf)
    if not r.rc("a2unpack archive with vault+passphrase", res, 0):
        return
    actual = snapshot_tree(out)
    if actual is None:
        r.check("a2unpack: output directory exists", False, "missing %s" % out)
        return
    r.check("a2unpack: tree identical (bytes, nested dirs, empty dirs, Unicode, long names)",
            actual == expected, diff_snapshots(expected, actual))
    r.check("a2unpack: empty directory restored",
            (out / "empty-dir").is_dir(), "missing empty-dir")
    r.check("a2unpack: exactly-1MiB file is byte-identical",
            (out / "exact-1MiB.bin").is_file()
            and (out / "exact-1MiB.bin").read_bytes() == expected["exact-1MiB.bin"][2],
            "1MiB file differs or is missing")


def case_pack_deterministic(r: Runner, d: Path) -> None:
    pwf = write_pw(d / "pw.txt", PASSPHRASE + "\n")
    vault, pub = make_vault(r, d, "v", pwf)
    src = d / "src"
    write_file(src / "a.txt", b"deterministic tar a\n" * 30)
    write_file(src / "sub" / "b.bin", det_bytes(5000, 9201))
    (src / "empty-dir").mkdir(parents=True)
    pack1 = d / "pack1.aseal"
    pack2 = d / "pack2.aseal"
    if not r.rc("a2pack (first run)", run_pack(r, src, pack1, [pub]), 0):
        return
    if not r.rc("a2pack (second run, same source tree)", run_pack(r, src, pack2, [pub]), 0):
        return
    tar1 = d / "tar1.tar"
    tar2 = d / "tar2.tar"
    if not r.rc("a2open a2pack archive (first run) to a tar payload",
                run_open(r, pack1, tar1, vault, pwf), 0):
        return
    if not r.rc("a2open a2pack archive (second run) to a tar payload",
                run_open(r, pack2, tar2, vault, pwf), 0):
        return
    b1 = tar1.read_bytes()
    b2 = tar2.read_bytes()
    r.check("two a2pack runs: a2open yields the same tar bytes",
            b1 == b2, "tar sizes %d vs %d; first difference %s"
            % (len(b1), len(b2), first_difference(b1, b2)))
    r.check("a2open on a kind=2 archive yields a non-empty tar payload", len(b1) > 0,
            "empty tar payload")


def case_pack_policy(r: Runner, d: Path) -> None:
    pwf = write_pw(d / "pw.txt", PASSPHRASE + "\n")
    vault, pub = make_vault(r, d, "v", pwf)
    src = d / "src"
    write_file(src / "alpha.txt", b"alpha\n")
    write_file(src / "sub" / "beta.txt", b"beta\n")
    before_src = snapshot_tree(src)

    sentinel = b"KEEP-PACK-TARGET"
    out = write_file(d / "existing.aseal", sentinel)
    res = run_pack(r, src, out, [pub])
    r.rc("a2pack with existing output file", res, 6)
    r.same("a2pack existing output: bytes unchanged", out, sentinel)

    inside = src / "inner-output.aseal"
    res = run_pack(r, src, inside, [pub])
    r.rc("a2pack output inside the source tree", res, 6)
    r.check("a2pack output inside source tree: no output created",
            not os.path.lexists(str(inside)), "unexpected %s" % inside)
    r.check("a2pack output inside source tree: source tree unchanged",
            snapshot_tree(src) == before_src, "source tree was modified")

    nested = src / "sub" / "inner.aseal"
    res = run_pack(r, src, nested, [pub])
    r.rc("a2pack output inside a nested source subdirectory", res, 6)
    r.check("a2pack nested output inside source tree: no output created",
            not os.path.lexists(str(nested)), "unexpected %s" % nested)

    existing_source_file = src / "alpha.txt"
    res = run_pack(r, src, existing_source_file, [pub])
    r.rc("a2pack output path equals an existing source file", res, 6)
    r.same("a2pack output == source file: source bytes unchanged",
           existing_source_file, b"alpha\n")


def case_pack_reject_kind1(r: Runner, d: Path) -> None:
    pwf = write_pw(d / "pw.txt", PASSPHRASE + "\n")
    vault, pub = make_vault(r, d, "v", pwf)
    inp = write_file(d / "plain.bin", b"kind=1 a2seal payload\n" * 30)
    arc = d / "opaque-kind1.aseal"
    if not r.rc("setup: a2seal kind=1 opaque archive", run_seal(r, inp, arc, [pub]), 0):
        return
    outdir = d / "unpacked"
    res = run_unpack(r, arc, outdir, vault, pwf)
    r.nonzero("a2unpack refuses a payload_kind=1 (a2seal) archive", res)
    r.absent("a2unpack refuses a payload_kind=1 archive", outdir)


def case_pack_corrupt(r: Runner, d: Path) -> None:
    pwf = write_pw(d / "pw.txt", PASSPHRASE + "\n")
    vault, pub = make_vault(r, d, "v", pwf)
    src = d / "src"
    write_file(src / "a.txt", b"corrupt-pack probe\n" * 100)
    write_file(src / "sub" / "b.txt", b"nested\n" * 100)
    arc = d / "pack.aseal"
    if not r.rc("setup: a2pack archive for corruption probes",
                run_pack(r, src, arc, [pub], compress="none"), 0):
        return
    orig = arc.read_bytes()
    H = a2_header_size(1)
    variants = [
        ("data ciphertext flipped", flip_byte(orig, H + 8 + 8 + 12, 0x01), 3),
        ("header_tag flipped", flip_byte(orig, H - 1, 0x01), 3),
        ("archive truncated", orig[:-10], 4),
    ]
    for i, (label, blob, expected) in enumerate(variants):
        bad = write_file(d / ("corrupt-%02d.aseal" % i), blob)
        outdir = d / ("unpacked-%02d" % i)
        before = sorted(os.listdir(str(d)))
        res = run_unpack(r, bad, outdir, vault, pwf)
        r.rc("a2unpack from corrupted archive (%s)" % label, res, expected, fatal=False)
        r.absent("a2unpack from corrupted archive (%s)" % label, outdir)
        after = sorted(os.listdir(str(d)))
        r.entries_unchanged("a2unpack from corrupted archive (%s): no staging leftovers"
                            % label, before, after)


# ---------------------------------------------------------------------------
# 37-42: A2-X (experimental suite 5)
# ---------------------------------------------------------------------------

def case_a2x_gate(r: Runner, d: Path) -> None:
    pwf = write_pw(d / "pw.txt", PASSPHRASE + "\n")
    vault, pub = make_vault(r, d, "v", pwf)
    inp = write_file(d / "plain.bin", b"A2-X gate probe\n" * 20)
    src = d / "src"
    write_file(src / "a.txt", b"a2xpack gate probe\n")
    xarc = d / "x-setup.aseal"
    xpack = d / "x-setup-pack.aseal"
    r.rc("setup: a2xseal --experimental for open-gate probe",
         run_seal(r, inp, xarc, [pub], experimental=True), 0)
    r.rc("setup: a2xpack --experimental for unpack-gate probe",
         run_pack(r, src, xpack, [pub], experimental=True), 0)

    out = d / "gate-seal.aseal"
    res = r.run(["a2xseal", "-o", out, "--to", pub, inp])
    r.rc("a2xseal without --experimental", res, 2)
    r.absent("a2xseal without --experimental", out)
    r.check("a2xseal without --experimental: stderr warns about the experiment",
            has_experimental_warning(res), "stderr=%s" % brief(res.stderr))

    out = d / "gate-pack.aseal"
    res = r.run(["a2xpack", "-o", out, "--to", pub, src])
    r.rc("a2xpack without --experimental", res, 2)
    r.absent("a2xpack without --experimental", out)
    r.check("a2xpack without --experimental: stderr warns about the experiment",
            has_experimental_warning(res), "stderr=%s" % brief(res.stderr))

    out = d / "gate-open.bin"
    res = r.run(["a2xopen", "-i", xarc, "-o", out, "--vault", vault,
                 "--passphrase-file", pwf])
    r.rc("a2xopen without --experimental", res, 2)
    r.absent("a2xopen without --experimental", out)
    r.check("a2xopen without --experimental: stderr warns about the experiment",
            has_experimental_warning(res), "stderr=%s" % brief(res.stderr))

    outdir = d / "gate-unpack"
    res = r.run(["a2xunpack", "-i", xpack, "-o", outdir, "--vault", vault,
                 "--passphrase-file", pwf])
    r.rc("a2xunpack without --experimental", res, 2)
    r.absent("a2xunpack without --experimental", outdir)
    r.check("a2xunpack without --experimental: stderr warns about the experiment",
            has_experimental_warning(res), "stderr=%s" % brief(res.stderr))


def case_a2x_roundtrip_sizes(r: Runner, d: Path) -> None:
    pwf = write_pw(d / "pw.txt", PASSPHRASE + "\n")
    vault, pub = make_vault(r, d, "v", pwf)
    variants = [("empty", 0, 9301), ("small-300B", 300, 9302),
                ("1MiB+123", CHUNK_SIZE + 123, 9303)]
    for label, size, seed in variants:
        data = compressible_text(size) if size <= 8192 else det_bytes(size, seed)
        inp = write_file(d / ("x-plain-%d.bin" % seed), data)
        arc = d / ("x-%d.aseal" % seed)
        res = run_seal(r, inp, arc, [pub], compress="none", experimental=True)
        if not r.rc("a2xseal --experimental [%s]" % label, res, 0):
            continue
        r.check("a2xseal %s: success stderr carries an experimental warning" % label,
                has_experimental_warning(res), "stderr=%s" % brief(res.stderr))
        r.check("a2xseal %s: archive magic is ARGSEAL3" % label,
                arc.is_file() and arc.read_bytes()[:8] == b"ARGSEAL3",
                "missing archive or wrong magic")
        if size >= 64 and data:
            r.check("a2xseal %s: plaintext marker not verbatim in ciphertext" % label,
                    data[:64] not in arc.read_bytes(),
                    "plaintext marker found in archive")
        out = d / ("x-open-%d.bin" % seed)
        res = run_open(r, arc, out, vault, pwf, experimental=True)
        if r.rc("a2xopen --experimental [%s]" % label, res, 0):
            r.check("a2xopen %s: success stderr carries an experimental warning" % label,
                    has_experimental_warning(res), "stderr=%s" % brief(res.stderr))
            r.same("a2xopen %s: plaintext byte-for-byte identical" % label, out, data)


def case_a2x_inspect(r: Runner, d: Path) -> None:
    pwf = write_pw(d / "pw.txt", PASSPHRASE + "\n")
    _vault, pub = make_vault(r, d, "v", pwf)
    data = b"ArgoSeal A2-X inspect payload 0123456789\n" * 20
    inp = write_file(d / "plain.bin", data)
    arc = d / "x-inspect.aseal"
    r.rc("setup: a2xseal --experimental for inspect",
         run_seal(r, inp, arc, [pub], experimental=True), 0)
    res = r.run(["inspect", "--json", arc])
    if not r.rc("inspect --json on an A2-X archive (no --experimental needed)", res, 0):
        return
    doc = r.json_doc("inspect --json A2-X: stdout is valid JSON", res)
    check_a2_inspect(r, "A2-X inspect", doc, suite=5, transform=2,
                     experimental=True, slot_count=1, payload_kind=1)
    r.check("A2-X inspect: does not leak the passphrase or plaintext",
            PASSPHRASE.encode() not in res.stdout and data[:32] not in res.stdout,
            "stdout contains passphrase or plaintext marker")
    # The JSON warning field is the generic "inspect is unauthenticated" text;
    # the structured experimental field (checked above) carries the status.
    # The human-readable inspect output should flag the experiment explicitly.
    res = r.run(["inspect", arc])
    if r.rc("inspect (plain text) on an A2-X archive", res, 0):
        text = (res.stdout + res.stderr).decode("utf-8", "replace")
        r.check("A2-X plain-text inspect flags the experimental status",
                ("experimental" in text.lower()) or ("实验" in text),
                "output=%s" % brief(text, 500))


def case_a2x_cross_suite(r: Runner, d: Path) -> None:
    pwf = write_pw(d / "pw.txt", PASSPHRASE + "\n")
    vault, pub = make_vault(r, d, "v", pwf)
    data = compressible_text(900)
    inp = write_file(d / "plain.bin", data)
    s_arc = d / "stable.aseal"
    x_arc = d / "experimental.aseal"
    r.rc("setup: a2seal stable archive", run_seal(r, inp, s_arc, [pub]), 0)
    r.rc("setup: a2xseal --experimental archive",
         run_seal(r, inp, x_arc, [pub], experimental=True), 0)

    checks = [
        ("a2open refuses an A2-X archive", ["a2open"], x_arc, "i"),
        ("a2xopen --experimental refuses an A2-S archive",
         ["a2xopen", "--experimental"], s_arc, "i"),
        ("a2xopen --experimental refuses the legacy A1 sample",
         ["a2xopen", "--experimental"], SAMPLE_A1, "i"),
        ("a2unpack refuses an A2-X archive", ["a2unpack"], x_arc, "o"),
        ("a2xunpack --experimental refuses an A2-S archive",
         ["a2xunpack", "--experimental"], s_arc, "o"),
    ]
    for i, (label, base, input_arc, mode) in enumerate(checks):
        if mode == "i":
            out = d / ("x-cross-open-%02d.bin" % i)
            args = list(base) + ["-i", input_arc, "-o", out]
        else:
            out = d / ("x-cross-unpack-%02d" % i)
            args = list(base) + ["-i", input_arc, "-o", out]
        args += ["--vault", vault, "--passphrase-file", pwf]
        res = r.run(args)
        r.nonzero(label, res)
        r.absent(label, out)


def case_a2x_pack_unpack(r: Runner, d: Path) -> None:
    pwf = write_pw(d / "pw.txt", PASSPHRASE + "\n")
    vault, pub = make_vault(r, d, "v", pwf)
    src = d / "src"
    write_file(src / "a.txt", b"a2xpack a\n" * 30)
    write_file(src / "sub" / "deep" / "b.bin", det_bytes(3000, 9401))
    (src / "empty-dir").mkdir(parents=True)
    write_file(src / "目录-é.txt", b"unicode a2xpack\n")
    expected = snapshot_tree(src)
    arc = d / "x-tree.aseal"
    res = run_pack(r, src, arc, [pub], compress="none", experimental=True)
    if not r.rc("a2xpack --experimental nested tree", res, 0):
        return
    r.check("a2xpack: success stderr carries an experimental warning",
            has_experimental_warning(res), "stderr=%s" % brief(res.stderr))
    r.check("a2xpack: archive magic is ARGSEAL3",
            arc.is_file() and arc.read_bytes()[:8] == b"ARGSEAL3")
    res = r.run(["inspect", "--json", arc])
    if r.rc("inspect --json on an a2xpack archive", res, 0):
        doc = r.json_doc("inspect --json a2xpack: valid JSON", res)
        check_a2_inspect(r, "a2xpack inspect", doc, suite=5, transform=2,
                         experimental=True, slot_count=1, payload_kind=2)
    out = d / "unpacked"
    res = run_unpack(r, arc, out, vault, pwf, experimental=True)
    if not r.rc("a2xunpack --experimental archive", res, 0):
        return
    r.check("a2xunpack: success stderr carries an experimental warning",
            has_experimental_warning(res), "stderr=%s" % brief(res.stderr))
    actual = snapshot_tree(out)
    if actual is None:
        r.check("a2xunpack: output directory exists", False, "missing %s" % out)
        return
    r.check("a2xunpack: tree identical (bytes, nested and empty dirs, Unicode names)",
            actual == expected, diff_snapshots(expected, actual))


def case_a2x_tamper(r: Runner, d: Path) -> None:
    pwf = write_pw(d / "pw.txt", PASSPHRASE + "\n")
    vault, pub = make_vault(r, d, "v", pwf)
    data = det_bytes(50_000, 9501)
    inp = write_file(d / "plain.bin", data)
    arc = d / "x-tamper.aseal"
    if not r.rc("setup: a2xseal --experimental tamper-probe archive",
                run_seal(r, inp, arc, [pub], compress="none", experimental=True), 0):
        return
    orig = arc.read_bytes()
    H = a2_header_size(1)
    cases = [
        ("flipped A2-X data ciphertext", flip_byte(orig, H + 8 + 8 + 7, 0x01), 3),
        ("flipped A2-X header_tag", flip_byte(orig, H - 1, 0x01), 3),
        ("truncated A2-X archive", orig[:-1], 4),
    ]
    for i, (label, blob, expected) in enumerate(cases):
        bad = write_file(d / ("x-bad-%02d.aseal" % i), blob)
        out = d / ("x-open-%02d.bin" % i)
        res = run_open(r, bad, out, vault, pwf, experimental=True)
        r.rc("a2xopen --experimental with %s" % label, res, expected, fatal=False)
        r.absent("a2xopen --experimental with %s" % label, out)


# ---------------------------------------------------------------------------
# 43-47: argument order, newline handling, overlap, public-key-only sealing
# ---------------------------------------------------------------------------

def case_args_order(r: Runner, d: Path) -> None:
    pwf = write_pw(d / "pw.txt", PASSPHRASE + "\n")
    vault, pub = make_vault(r, d, "v", pwf)
    data = compressible_text(65536 + 17)
    inp = write_file(d / "plain.bin", data)

    # extra vault-init / vault-pub with --flag=value and reordered flags
    v2 = d / "order-vault.bin"
    res = r.run(["vault-init", "--passphrase-file=" + str(pwf), "-o", v2,
                 "--profile=fast"])
    if r.rc("vault-init with --flag=value and reordered flags", res, 0):
        p2 = d / "order-pub.json"
        res = r.run(["vault-pub", "--passphrase-file=" + str(pwf), "-o", p2,
                     "-i", v2])
        r.rc("vault-pub with --flag=value and reordered flags", res, 0)

    variants = [
        ("positional INPUT before flags, --compress=none",
         ["a2seal", str(inp), "-o", str(d / "o1.aseal"), "--to", str(pub),
          "--compress=none"]),
        ("flags before positional, --to=value",
         ["a2seal", "--compress", "none", "--to=" + str(pub), "-o",
          str(d / "o2.aseal"), str(inp)]),
        ("interleaved flags after positional, --compress=zstd",
         ["a2seal", "-o", str(d / "o3.aseal"), str(inp), "--to", str(pub),
          "--compress=zstd"]),
    ]
    for i, (label, args) in enumerate(variants, start=1):
        res = r.run(args)
        arc = d / ("o%d.aseal" % i)
        if not r.rc("a2seal argument-order variant %d: %s" % (i, label), res, 0):
            continue
        r.check("a2seal argument-order variant %d: archive exists" % i,
                arc.is_file(), "missing %s" % arc)
        opens = [
            ["a2open", "-i", str(arc), "-o", str(d / ("p%d-a.bin" % i)),
             "--vault", str(vault), "--passphrase-file", str(pwf)],
            ["a2open", "--passphrase-file=" + str(pwf), "--vault=" + str(vault),
             "-o", str(d / ("p%d-b.bin" % i)), "-i", str(arc)],
            ["a2open", "-o", str(d / ("p%d-c.bin" % i)), "--vault", str(vault),
             "-i", str(arc), "--passphrase-file", str(pwf)],
        ]
        for j, oargs in enumerate(opens):
            out = d / ("p%d-%s.bin" % (i, "abc"[j]))
            res = r.run(oargs)
            if r.rc("a2open argument-order variant %d.%s" % (i, "abc"[j]), res, 0):
                r.same("a2open argument-order variant %d.%s: plaintext identical"
                       % (i, "abc"[j]), out, data)

    src = d / "src"
    write_file(src / "a.txt", b"order pack\n" * 10)
    write_file(src / "sub" / "b.txt", b"nested\n" * 10)
    expected = snapshot_tree(src)
    pack = d / "pack-order.aseal"
    res = r.run(["a2pack", str(src), "-o", str(pack), "--to=" + str(pub),
                 "--compress=none"])
    if r.rc("a2pack DIR before flags with --to=value", res, 0):
        out = d / "unpack-order"
        res = r.run(["a2unpack", "--vault", str(vault), "-o", str(out), "-i",
                     str(pack), "--passphrase-file", str(pwf)])
        if r.rc("a2unpack with reordered flags", res, 0):
            r.check("a2pack/a2unpack reordered-flags roundtrip: tree identical",
                    snapshot_tree(out) == expected, "unpacked tree differs")


def case_passphrase_newline_matrix(r: Runner, d: Path) -> None:
    base = "ArgoSeal A2 passphrase with spaces 42"
    pw_lf = write_pw(d / "pw-lf.txt", base + "\n")
    pw_crlf = write_pw(d / "pw-crlf.txt", base + "\r\n")
    pw_none = write_pw(d / "pw-none.txt", base)
    pw_two = write_pw(d / "pw-two-lf.txt", base + "\n\n")
    vaults: List[Tuple[str, Path, str]] = []
    for label, pwf in (("lf", pw_lf), ("crlf", pw_crlf)):
        vault = d / ("vault-%s.bin" % label)
        pub = d / ("pub-%s.json" % label)
        res = r.run(["vault-init", "-o", vault, "--profile", "fast",
                     "--passphrase-file", pwf])
        if not r.rc("vault-init with %s passphrase file" % label.upper(), res, 0):
            continue
        res = r.run(["vault-pub", "-i", vault, "-o", pub, "--passphrase-file", pwf])
        if not r.rc("vault-pub with %s passphrase file" % label.upper(), res, 0):
            continue
        vaults.append((label, vault, pub))

    res = r.run(["vault-pub", "-i", d / "vault-lf.bin", "-o", d / "pub-none.json",
                 "--passphrase-file", pw_none])
    r.rc("vault-pub with no trailing newline (same passphrase)", res, 0)

    if not vaults:
        r.check("setup: at least one vault for the newline matrix", False,
                "no vault could be created")
        return
    data = compressible_text(2000)
    inp = write_file(d / "plain.bin", data)
    # Each vault is a distinct identity: seal one archive per recipient bundle
    # and open each archive only with the vault that owns that identity.
    archives: Dict[str, Path] = {}
    for vlabel, _vault, pub in vaults:
        arc = d / ("matrix-%s.aseal" % vlabel)
        if r.rc("setup: a2seal for newline matrix with the %s vault's recipient bundle"
                % vlabel.upper(), run_seal(r, inp, arc, [pub], compress="none"), 0):
            archives[vlabel] = arc
    for vlabel, vault, _pub in vaults:
        arc = archives.get(vlabel)
        if arc is None:
            continue
        for pwlabel, pwf in (("LF", pw_lf), ("CRLF", pw_crlf), ("no-newline", pw_none)):
            out = d / ("opened-%s-%s.bin" % (vlabel, pwlabel.replace(" ", "-")))
            res = run_open(r, arc, out, vault, pwf)
            if r.rc("a2open vault<%s> with passphrase-file %s (one trailing EOL stripped)"
                    % (vlabel, pwlabel), res, 0):
                r.same("newline matrix vault<%s> passphrase<%s>: plaintext identical"
                       % (vlabel, pwlabel), out, data)
    out = d / "opened-two-lf.bin"
    res = run_open(r, archives.get("lf", d / "matrix-lf.aseal"), out,
                   d / "vault-lf.bin", pw_two)
    r.rc("a2open with a two-LF passphrase file (exactly one LF stripped)", res, 3)
    r.absent("a2open with a two-LF passphrase file", out)


def case_vault_pub_output_exists(r: Runner, d: Path) -> None:
    pwf = write_pw(d / "pw.txt", PASSPHRASE + "\n")
    vault, pub = make_vault(r, d, "v", pwf)
    sentinel = b"KEEP-RECIPIENT-BUNDLE"
    target = write_file(d / "existing-pub.json", sentinel)
    res = r.run(["vault-pub", "-i", vault, "-o", target, "--passphrase-file", pwf])
    r.rc("vault-pub with existing output", res, 6)
    r.same("vault-pub existing output: bytes unchanged", target, sentinel)

    before = vault.read_bytes()
    res = r.run(["vault-pub", "-i", vault, "-o", vault, "--passphrase-file", pwf])
    r.rc("vault-pub with -o equal to the input vault", res, 6)
    r.check("vault-pub output == input vault: vault bytes unchanged",
            vault.read_bytes() == before, "vault changed")


def case_overlap(r: Runner, d: Path) -> None:
    pwf = write_pw(d / "pw.txt", PASSPHRASE + "\n")
    vault, pub = make_vault(r, d, "v", pwf)
    data = b"input and output overlap probe\n" * 20
    f = write_file(d / "same-path.bin", data)
    res = run_seal(r, f, f, [pub])
    r.rc("a2seal where INPUT and -o are the same existing file", res, 6)
    r.same("a2seal input==output: file bytes unchanged", f, data)

    arc = d / "overlap-open.aseal"
    r.rc("setup: a2seal archive for overlap probes", run_seal(r, f, arc, [pub]), 0)
    before = arc.read_bytes()
    res = run_open(r, arc, arc, vault, pwf)
    r.rc("a2open where -i archive and -o are the same existing file", res, 6)
    r.check("a2open input==output: archive bytes unchanged",
            arc.read_bytes() == before, "archive changed")

    src = d / "src"
    write_file(src / "alpha.txt", b"alpha\n")
    before_src = snapshot_tree(src)
    res = run_pack(r, src, src, [pub])
    r.rc("a2pack where the existing output equals the source directory", res, 6)
    r.check("a2pack output==source dir: source tree unchanged",
            snapshot_tree(src) == before_src, "source tree changed")

    pack_arc = d / "overlap-unpack.aseal"
    r.rc("setup: a2pack archive for unpack overlap probe",
         run_pack(r, src, pack_arc, [pub]), 0)
    before_pack = pack_arc.read_bytes()
    res = run_unpack(r, pack_arc, pack_arc, vault, pwf)
    r.rc("a2unpack where the existing output is the archive file itself", res, 6)
    r.check("a2unpack output==archive: archive bytes unchanged",
            pack_arc.read_bytes() == before_pack, "archive changed")


def case_seal_only_public_key(r: Runner, d: Path) -> None:
    pwf = write_pw(d / "pw.txt", PASSPHRASE + "\n")
    vault, pub = make_vault(r, d, "v", pwf)
    data = compressible_text(1500)
    sender = d / "sender-only-public"
    sender.mkdir()
    send_in = write_file(sender / "input.bin", data)
    send_pub = write_file(sender / "recipient.json", pub.read_bytes())
    send_out = sender / "output.aseal"
    # The sender directory holds only the input and the public recipient bundle:
    # no vault, no passphrase file, stdin is DEVNULL.
    res = r.run(["a2seal", "-o", "output.aseal", "--to", "recipient.json",
                 "input.bin"], cwd=sender)
    if r.rc("a2seal in a directory containing only INPUT + public recipient bundle "
            "(no vault/passphrase, stdin=DEVNULL)", res, 0):
        r.check("a2seal public-key-only: sender directory had no vault/passphrase file",
                sorted(p.name for p in sender.iterdir())
                == ["input.bin", "output.aseal", "recipient.json"],
                "sender dir entries=%r" % sorted(p.name for p in sender.iterdir()))
        r.check("a2seal public-key-only: archive written",
                send_out.is_file() and send_out.stat().st_size > 0, "missing output")
    out = d / "opened.bin"
    res = run_open(r, send_out, out, vault, pwf)
    if r.rc("a2open archive produced using only the public recipient bundle", res, 0):
        r.same("public-key-only seal: plaintext identical", out, data)
    r.check("setup files were not removed or rewritten by a2seal",
            send_in.is_file() and send_in.read_bytes() == data
            and send_pub.is_file() and send_pub.read_bytes() == pub.read_bytes(),
            "sender input or recipient bundle changed")


# ---------------------------------------------------------------------------
# Final global leftover scan
# ---------------------------------------------------------------------------

def case_global_scan(r: Runner, d: Path) -> None:
    leftovers = find_staging_files(r.root)
    r.check("global: no *.argoseal-partial-* / staging / temp leftovers anywhere "
            "in the test temp tree",
            not leftovers, "leftovers: %r" % leftovers[:20])
    partials: List[str] = []
    for base, dirs, files in os.walk(str(r.root)):
        for name in list(dirs) + list(files):
            if "argoseal-partial" in name.lower():
                partials.append(os.path.relpath(os.path.join(base, name), str(r.root)))
    r.check("global: explicitly no *.argoseal-partial-* entries (archives/payloads "
            "themselves not counted)",
            not partials, "partial entries: %r" % partials[:20])


CASES = [
    ("01-meta-version", case_meta_version),
    ("02-meta-help", case_meta_help),
    ("03-meta-selftest", case_meta_selftest),
    ("04-legacy-a1-sample", case_legacy_a1_sample),
    ("05-legacy-t1-sample", case_legacy_t1_sample),
    ("06-legacy-seal-open", case_legacy_seal_open),
    ("07-legacy-cseal-copen", case_legacy_cseal_copen),
    ("08-vault-init-basic", case_vault_init_basic),
    ("09-vault-pub-json", case_vault_pub_json),
    ("10-vault-wrong-pass", case_vault_wrong_passphrase),
    ("11-vault-tamper-bytes", case_vault_tamper_bytes),
    ("12-vault-truncated", case_vault_truncated),
    ("13-vault-passfile-errors", case_vault_passphrase_file_errors),
    ("14-a2s-roundtrip-sizes", case_a2s_roundtrip_sizes),
    ("15-a2s-inspect", case_a2s_inspect),
    ("16-a2s-compress-auto", case_a2s_compress_auto),
    ("17-a2s-compress-random", case_a2s_compress_random),
    ("18-a2s-compress-codecs", case_a2s_compress_codecs),
    ("19-multi-recipient", case_multi_recipient),
    ("20-wrong-vault", case_wrong_vault),
    ("21-auth-tamper-data", case_auth_tamper_data),
    ("22-auth-tamper-htag", case_auth_tamper_header_tag),
    ("23-auth-tamper-slots", case_auth_tamper_slots),
    ("24-format-trunc-trail", case_format_truncate_trailing_magic),
    ("25-format-header-fields", case_format_header_fields),
    ("26-policy-output-exists", case_policy_output_exists),
    ("27-usage-missing-input", case_usage_missing_input),
    ("28-usage-to-required", case_usage_to_required),
    ("29-usage-bad-recipient", case_usage_bad_recipient),
    ("30-cross-suite", case_cross_suite),
    ("31-pack-tree", case_pack_tree),
    ("32-pack-deterministic", case_pack_deterministic),
    ("33-pack-policy", case_pack_policy),
    ("34-pack-reject-kind1", case_pack_reject_kind1),
    ("35-pack-corrupt", case_pack_corrupt),
    ("36-a2x-gate", case_a2x_gate),
    ("37-a2x-roundtrip-sizes", case_a2x_roundtrip_sizes),
    ("38-a2x-inspect", case_a2x_inspect),
    ("39-a2x-cross-suite", case_a2x_cross_suite),
    ("40-a2x-pack-unpack", case_a2x_pack_unpack),
    ("41-a2x-tamper", case_a2x_tamper),
    ("42-args-order", case_args_order),
    ("43-passphrase-newlines", case_passphrase_newline_matrix),
    ("44-vault-pub-exists", case_vault_pub_output_exists),
    ("45-overlap-same-path", case_overlap),
    ("46-seal-only-public", case_seal_only_public_key),
]
GLOBAL_CASE = "99-global-leftover-scan"


# ---------------------------------------------------------------------------
# Temp root selection
# ---------------------------------------------------------------------------

def prepare_root(workdir: Optional[str], fallback_parent: Path) -> Tuple[Path, List[Path]]:
    """Return (root, extra_dirs_we_created) for later best-effort cleanup."""
    if workdir:
        wd = Path(workdir).expanduser().resolve()
        created_wd = not wd.exists()
        wd.mkdir(parents=True, exist_ok=True)
        return (make_temp_dir(wd, "argoseal-a2-cli-").resolve(),
                [wd] if created_wd else [])

    root: Optional[Path] = None
    try:
        sys_tmp = Path(tempfile.gettempdir())
        root = make_temp_dir(sys_tmp, "argoseal-a2-cli-")
        probe = root / "probe.tmp"
        probe.write_bytes(b"probe")
        probe.unlink()
        return root, []
    except OSError:
        if root is not None:
            try:
                os.rmdir(str(root))
            except OSError:
                pass

    existed = fallback_parent.exists()
    fallback_parent.mkdir(parents=True, exist_ok=True)
    return (make_temp_dir(fallback_parent, "argoseal-a2-cli-"),
            [] if existed else [fallback_parent])


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    default_exe = REPO_DIR / "dist" / "argoseal.exe"
    parser = argparse.ArgumentParser(
        description="Independent black-box CLI tests for ArgoSeal 3.0.0 "
                    "A2-S/A2-X/Vault (docs/SPEC-A2.md).",
    )
    parser.add_argument("--exe", default=str(default_exe),
                        help="path to the argoseal executable (default: %(default)s)")
    parser.add_argument("--keep", action="store_true",
                        help="keep the temporary test directory tree for inspection")
    parser.add_argument("--timeout", type=float, default=120.0,
                        help="per-subprocess timeout in seconds (default: %(default)s)")
    parser.add_argument("--workdir", default=None,
                        help="directory under which to create the temporary test root "
                             "(default: system temp, or <repo>/a2-testtmp-cli when "
                             "that is not writable)")
    return parser


def print_summary(r: Runner, elapsed: float) -> None:
    passes = [x for x in r.results if x[0] == "PASS"]
    fails = [x for x in r.results if x[0] == "FAIL"]
    skips = [x for x in r.results if x[0] == "SKIP"]
    print()
    print("=" * 78)
    print("SUMMARY: %d PASS, %d FAIL, %d SKIP   (%.1fs)"
          % (len(passes), len(fails), len(skips), elapsed))
    if skips:
        print("SKIPPED:")
        for _, case, name, detail in skips:
            print("  - [%s] %s: %s" % (case, name, brief(detail)))
    if fails:
        print("FAILURES:")
        for _, case, name, detail in fails:
            print("  - [%s] %s: %s" % (case, name, brief(detail, 800)))
    print("RESULT: %s" % ("FAIL" if fails else "PASS"))
    print("=" * 78)


def main(argv: Optional[Sequence[str]] = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="backslashreplace")
        except Exception:  # noqa: BLE001 - not a TextIOWrapper (e.g. tests capture)
            pass

    args = build_parser().parse_args(argv)
    exe = Path(args.exe).expanduser()
    try:
        exe = exe.resolve()
    except OSError:
        exe = exe.absolute()
    if not exe.is_file():
        print("ERROR: argoseal executable not found: %s" % exe, file=sys.stderr)
        print("Build the CLI or pass its location with --exe PATH.", file=sys.stderr)
        return 1

    try:
        root, created_parents = prepare_root(args.workdir, FALLBACK_TMP_PARENT)
        root = root.resolve()
    except OSError as exc:
        print("ERROR: cannot create a writable temporary test root: %s" % exc,
              file=sys.stderr)
        print("Pass a writable directory with --workdir DIR.", file=sys.stderr)
        return 1

    runner = Runner(exe, bool(args.keep), args.timeout, root)
    print("ArgoSeal 3.0.0 A2-S/A2-X/Vault/CLI black-box tests (SPEC-A2.md)")
    print("executable: %s" % exe)
    print("temp root : %s" % root)
    print()
    started = time.monotonic()
    exit_code = 1
    try:
        for case_name, func in CASES:
            with runner.case(case_name) as case_dir:
                func(runner, case_dir)
            if runner.timed_out:
                print("ABORT: a subprocess timed out; remaining cases are not run")
                break
        else:
            with runner.case(GLOBAL_CASE) as case_dir:
                case_global_scan(runner, case_dir)
        exit_code = 1 if any(status == "FAIL" for status, _, _, _ in runner.results) else 0
    finally:
        elapsed = time.monotonic() - started
        print_summary(runner, elapsed)
        if runner.keep:
            print("Kept temporary test directory: %s" % root)
        else:
            force_rmtree(root)
            for created_dir in created_parents:
                try:
                    created_dir.rmdir()
                except OSError:
                    pass
    return exit_code


if __name__ == "__main__":
    sys.exit(main())
