#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""ArgoSeal 2.0.0 T1/T1X CLI black-box conformance tests (docs/SPEC-T1.md).

Independent of the Go implementation: these tests only invoke the CLI
executable and inspect exit codes, diagnostics, JSON and files on disk.
Standard library only (no pytest); written for CPython 3.12.

Usage:
    python argoseal/tests/test_t1_cli.py [--exe PATH] [--keep]
                                         [--timeout SECONDS] [--workdir DIR]

Default --exe is <argoseal repo>/dist/argoseal.exe.  Each case/subcase gets
its own fresh temporary directory below a fresh test root (tempfile.mkdtemp,
with a sandbox-safe os.mkdir equivalent on Windows; see make_temp_dir).  When
the system temp directory is not writable (sandbox), the root falls back to
<argoseal repo>/t1-testtmp-cli; --workdir lets the caller choose another root.
All directories created by this run are removed at the end unless --keep.

Exit status: 0 when every executed check passed, 1 when the executable is
missing or any check failed.
"""

from __future__ import annotations

import argparse
import contextlib
import json
import os
import random
import re
import secrets
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
import traceback
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Sequence, Tuple


# ---------------------------------------------------------------------------
# Constants taken from the frozen SPEC-T1 (docs/SPEC-T1.md)
# ---------------------------------------------------------------------------

HEADER_SIZE = 134                     # T1 Header length
CHUNK_SIZE = 1 << 20                  # 1 MiB fixed chunk size
# One raw data record on disk: 8-byte record header + 8-byte Frame header
# + plaintext + 16-byte tag = plaintext + 32.
RAW_DATA_RECORD_OVERHEAD = 32
# Footer record: 8-byte record header + 48-byte body (32-byte plaintext + tag).
FOOTER_RECORD_SIZE = 56
# "one record's frame/ciphertext overhead + 100 bytes" upper bound for the
# auto-vs-none difference on incompressible data.
AUTO_DIFF_LIMIT = RAW_DATA_RECORD_OVERHEAD + 100

PASSPHRASE = "ArgoSeal-T1-CLI-test-passphrase-2026"
WRONG_PASSPHRASE = "Definitely-wrong-T1-passphrase-9"
SAMPLE_PASSPHRASE = "ArgoSeal-Demo-2026!"
PLAINTEXT_MARKER = b"ARGOSEAL_T1_CLI_PLAINTEXT_MARKER_7c41e2"

NEW_COMMANDS = ("cseal", "copen", "cpack", "cunpack",
                "xseal", "xopen", "xpack", "xunpack")

SCRIPT_DIR = Path(__file__).resolve().parent
REPO_DIR = SCRIPT_DIR.parent
SAMPLE_ARCHIVE = REPO_DIR / "examples" / "sample.zip.aseal"
SAMPLE_PLAINTEXT = REPO_DIR / "examples" / "sample.zip"
FALLBACK_TMP_PARENT = REPO_DIR / "t1-testtmp-cli"

STAGING_HINTS = ("partial", "staging", ".tmp", ".argoseal-")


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
    unit = (b"ArgoSeal T1 compressible text payload - the quick brown fox jumps "
            b"over the lazy dog - 0123456789 - \xe5\x8e\x8b\xe7\xbc\xa9\xe6\xb5\x8b\xe8\xaf\x95\n")
    return (unit * (size // len(unit) + 1))[:size]


def t1_raw_archive_size(plaintext_size: int) -> int:
    """Exact size of a T1 archive whose frames are all raw (codec 0)."""
    records = 0 if plaintext_size <= 0 else (plaintext_size + CHUNK_SIZE - 1) // CHUNK_SIZE
    return (HEADER_SIZE + plaintext_size
            + records * RAW_DATA_RECORD_OVERHEAD + FOOTER_RECORD_SIZE)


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


def temp_entries(directory: Path) -> List[str]:
    try:
        return sorted(os.listdir(str(directory)))
    except OSError:
        return []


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

    On Windows this deliberately calls ``os.mkdir(path)`` without an explicit
    ``0o700`` mode.  In the DSH Windows sandbox ``tempfile.mkdtemp`` /
    ``os.mkdir(path, 0o700)`` produce a directory whose DACL lacks the inherited
    sandbox ACEs: the directory can be created but not written to or removed by
    the same sandboxed user.  Default-mode directories inherit the parent ACL
    and behave normally.  On POSIX tempfile.mkdtemp is used unchanged.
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

    def run(self, args: Sequence[Any], timeout: Optional[float] = None) -> Result:
        argv = [str(self.exe)] + [str(a) for a in args]
        limit = self.timeout if timeout is None else float(timeout)
        started = time.monotonic()
        try:
            completed = subprocess.run(
                argv,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=limit,
                cwd=str(self.current_dir) if self.current_dir is not None else None,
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

    def entries_unchanged(self, name: str, before: Sequence[str], after: Sequence[str]) -> bool:
        added = sorted(set(after) - set(before))
        removed = sorted(set(before) - set(after))
        return self.check(name, not added and not removed,
                          "new entries: %r; removed entries: %r" % (added[:10], removed[:10]))

    def expect_entries(self, name: str, directory: Path, before: Sequence[str]) -> bool:
        return self.entries_unchanged(name + ": no staging leftovers / new entries",
                                      before, temp_entries(directory))


# ---------------------------------------------------------------------------
# Inspect JSON field checks
# ---------------------------------------------------------------------------

def check_t1_inspect(r: Runner, label: str, doc: Any, suite: int, transform: int,
                     experimental: bool, payload_kind: int) -> None:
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

    one("version", 2)
    one("suite_id", suite)
    one("kdf_id", 2)
    one("transform_id", transform)
    one("experimental", experimental, is_identity=True)
    one("authenticated", False, is_identity=True)
    one("payload_kind", payload_kind)

    fmt = find_field(doc, "format")
    r.check("%s: format is a non-empty string" % label,
            isinstance(fmt, str) and bool(fmt.strip()),
            "got %s; %s" % (show(fmt), field_doc(doc)))

    warning = find_field(doc, "warning")
    r.check("%s: warning field is a non-empty string" % label,
            isinstance(warning, str) and bool(warning.strip()),
            "got %s; %s" % (show(warning), field_doc(doc)))


def check_a1_inspect(r: Runner, label: str, doc: Any) -> None:
    if doc is None:
        return
    v = find_field(doc, "version")
    r.check("%s: version == 1 (A1 semantic kept)" % label, v == 1,
            "got %s; %s" % (show(v), field_doc(doc)))
    v = find_field(doc, "authenticated")
    r.check("%s: authenticated is boolean false" % label, v is False,
            "got %s; %s" % (show(v), field_doc(doc)))
    fmt = find_field(doc, "format")
    r.check("%s: format is a non-empty string" % label,
            isinstance(fmt, str) and bool(fmt.strip()),
            "got %s; %s" % (show(fmt), field_doc(doc)))


# ---------------------------------------------------------------------------
# Case 01: version / help / selftest
# ---------------------------------------------------------------------------

def case_meta(r: Runner, d: Path) -> None:
    res = r.run(["--version"])
    r.rc("--version", res, 0)
    text = (res.stdout + res.stderr).decode("utf-8", "replace")
    r.check("--version reports 3.0.0", "3.0.0" in text,
            "stdout+stderr=%s" % brief(text))

    res = r.run(["--help"])
    r.rc("--help", res, 0)
    help_text = (res.stdout + res.stderr).decode("utf-8", "replace")
    lowered = help_text.lower()
    missing = [w for w in NEW_COMMANDS if w not in lowered]
    r.check("--help lists cseal/copen/cpack/cunpack and xseal/xopen/xpack/xunpack",
            not missing, "missing command names: %r; help=%s" % (missing, brief(help_text, 900)))
    r.check("--help carries an experimental / 实验 warning",
            ("experimental" in lowered) or ("实验" in help_text),
            "help=%s" % brief(help_text, 900))

    res = r.run(["selftest"], timeout=max(r.timeout, 300.0))
    r.rc("selftest", res, 0)
    r.check("selftest prints a non-empty summary",
            bool((res.stdout + res.stderr).strip()),
            "selftest produced no output")


# ---------------------------------------------------------------------------
# Case 02: A1 legacy commands, inspect and sample archive
# ---------------------------------------------------------------------------

def case_a1_regression(r: Runner, d: Path) -> None:
    pwf = write_pw(d / "pw.txt", PASSPHRASE)
    sizes = [("empty", 0, 1101),
             ("1MiB+1", CHUNK_SIZE + 1, 1102),
             ("2MiB+777", 2 * CHUNK_SIZE + 777, 1103)]
    for label, size, seed in sizes:
        data = det_bytes(size, seed)
        inp = write_file(d / ("a1-plain-%d.bin" % seed), data)
        arc = d / ("a1-%d.aseal" % seed)
        res = r.run(["seal", "--profile", "fast", "--passphrase-file", pwf,
                     inp, "-o", arc])
        if not r.rc("A1 seal %s" % label, res, 0):
            continue
        if r.check("A1 seal %s: archive written" % label, arc.is_file(),
                   "missing archive: %s" % arc):
            r.check("A1 seal %s: keeps the A1 magic ARGSEAL1" % label,
                    arc.read_bytes()[:8] == b"ARGSEAL1",
                    "first 8 bytes=%r" % arc.read_bytes()[:8])
        out = d / ("a1-opened-%d.bin" % seed)
        res = r.run(["open", "--passphrase-file", pwf, arc, "-o", out])
        if r.rc("A1 open %s" % label, res, 0):
            r.same("A1 open %s: plaintext byte-for-byte identical" % label, out, data)

    arc = d / "a1-1102.aseal"
    if arc.is_file():
        res = r.run(["inspect", "--json", arc])
        if r.rc("A1 inspect --json", res, 0):
            doc = r.json_doc("A1 inspect --json: stdout is valid JSON", res)
            check_a1_inspect(r, "A1 inspect", doc)
            r.check("A1 inspect: does not leak passphrase or plaintext",
                    PASSPHRASE.encode() not in res.stdout and PLAINTEXT_MARKER not in res.stdout,
                    "stdout contains passphrase or plaintext marker")
    else:
        r.check("A1 inspect --json (setup archive missing)", False, "missing %s" % arc)

    # Old sample archive with its public demo passphrase.
    if SAMPLE_ARCHIVE.is_file() and SAMPLE_PLAINTEXT.is_file():
        sample_pw = write_pw(d / "sample-pw.txt", SAMPLE_PASSPHRASE + "\n")
        out = d / "sample-opened.zip"
        res = r.run(["open", "--passphrase-file", sample_pw, SAMPLE_ARCHIVE, "-o", out])
        if r.rc("A1 open legacy examples/sample.zip.aseal", res, 0):
            r.same("A1 open legacy sample: plaintext equals examples/sample.zip",
                   out, SAMPLE_PLAINTEXT.read_bytes())
    else:
        r.check("legacy examples/sample.zip.aseal and sample.zip exist", False,
                "missing sample files under %s" % (REPO_DIR / "examples"))


# ---------------------------------------------------------------------------
# Case 03: T1 round trips at every chunk boundary + raw framing + inspect
# ---------------------------------------------------------------------------

def case_t1_roundtrip_sizes(r: Runner, d: Path) -> None:
    pwf = write_pw(d / "pw.txt", PASSPHRASE)
    sizes = [("empty", 0, 2101),
             ("1B", 1, 2102),
             ("1MiB-1", CHUNK_SIZE - 1, 2103),
             ("1MiB", CHUNK_SIZE, 2104),
             ("1MiB+1", CHUNK_SIZE + 1, 2105),
             ("2MiB+777", 2 * CHUNK_SIZE + 777, 2106)]
    auto_arcs: Dict[str, Path] = {}
    none_arcs: Dict[str, Path] = {}

    for label, size, seed in sizes:
        data = det_bytes(size, seed)
        inp = write_file(d / ("t1-plain-%d.bin" % seed), data)

        arc_auto = d / ("t1-auto-%d.aseal" % seed)
        auto_arcs[label] = arc_auto
        res = r.run(["cseal", "--profile", "fast", "--passphrase-file", pwf,
                     inp, "-o", arc_auto])
        if r.rc("T1 cseal auto %s" % label, res, 0):
            out = d / ("t1-auto-open-%d.bin" % seed)
            res = r.run(["copen", "--passphrase-file", pwf, arc_auto, "-o", out])
            if r.rc("T1 copen auto %s" % label, res, 0):
                r.same("T1 copen auto %s: plaintext byte-for-byte identical" % label,
                       out, data)

        arc_none = d / ("t1-none-%d.aseal" % seed)
        none_arcs[label] = arc_none
        res = r.run(["cseal", "--profile", "fast", "--compress", "none",
                     "--passphrase-file", pwf, inp, "-o", arc_none])
        if r.rc("T1 cseal --compress none %s" % label, res, 0):
            expected = t1_raw_archive_size(size)
            actual = arc_none.stat().st_size
            r.check("T1 --compress none %s: raw framing size == %d bytes (Header+raw records+Footer)"
                    % (label, expected), actual == expected,
                    "expected %d bytes, got %d bytes" % (expected, actual))
            out = d / ("t1-none-open-%d.bin" % seed)
            res = r.run(["copen", "--passphrase-file", pwf, arc_none, "-o", out])
            if r.rc("T1 copen --compress none %s" % label, res, 0):
                r.same("T1 copen none %s: plaintext byte-for-byte identical" % label,
                       out, data)

        if arc_auto.is_file() and arc_none.is_file():
            diff = arc_auto.stat().st_size - arc_none.stat().st_size
            r.check("T1 random %s: auto does not inflate vs none (auto-none=%d)" % (label, diff),
                    diff <= 0, "auto is %d bytes larger than none" % diff)
            r.check("T1 random %s: auto vs none differs by at most %d bytes"
                    % (label, AUTO_DIFF_LIMIT),
                    abs(diff) <= AUTO_DIFF_LIMIT,
                    "auto=%d bytes, none=%d bytes, diff=%d"
                    % (arc_auto.stat().st_size, arc_none.stat().st_size, diff))

    arc = auto_arcs.get("1MiB+1")
    if arc is not None and arc.is_file():
        res = r.run(["inspect", "--json", arc])
        if r.rc("T1 inspect --json (1MiB+1 auto)", res, 0):
            doc = r.json_doc("T1 inspect --json: stdout is valid JSON", res)
            check_t1_inspect(r, "T1 inspect", doc, suite=2, transform=0,
                             experimental=False, payload_kind=1)
            r.check("T1 inspect: stdout does not leak passphrase or plaintext",
                    PASSPHRASE.encode() not in res.stdout and PLAINTEXT_MARKER not in res.stdout,
                    "stdout contains passphrase or plaintext marker")
    else:
        r.check("T1 inspect --json (setup archive missing)", False, "missing 1MiB+1 auto archive")


# ---------------------------------------------------------------------------
# Case 04: T1 compressed vs raw output sizes and codec round trips
# ---------------------------------------------------------------------------

def case_t1_compression(r: Runner, d: Path) -> None:
    pwf = write_pw(d / "pw.txt", PASSPHRASE)
    text = compressible_text(1_572_864)  # ~1.5 MiB
    text_in = write_file(d / "text-plain.bin", text)

    none = d / "text-none.aseal"
    auto = d / "text-auto.aseal"
    res_none = r.run(["cseal", "--profile", "fast", "--compress", "none",
                      "--passphrase-file", pwf, text_in, "-o", none])
    res_auto = r.run(["cseal", "--profile", "fast", "--compress", "auto",
                      "--passphrase-file", pwf, text_in, "-o", auto])
    ok_none = r.rc("T1 cseal text --compress none", res_none, 0)
    ok_auto = r.rc("T1 cseal text --compress auto", res_auto, 0)
    none_size: Optional[int] = None
    if ok_none and none.is_file():
        none_size = none.stat().st_size
        r.check("T1 text none archive has raw framing size",
                none_size == t1_raw_archive_size(len(text)),
                "none=%d, expected %d" % (none_size, t1_raw_archive_size(len(text))))
    if ok_auto and ok_none and auto.is_file() and none_size:
        auto_size = auto.stat().st_size
        r.check("T1 compressible text: auto output is < 60%% of none (%d vs %d bytes, %.1f%%)"
                % (auto_size, none_size, 100.0 * auto_size / none_size),
                auto_size < none_size * 0.60,
                "auto=%d, none=%d, ratio=%.3f" % (auto_size, none_size,
                                                  auto_size / float(none_size)))
        r.check("T1 compressible text: auto output is smaller than the plaintext",
                auto_size < len(text), "auto=%d, plaintext=%d" % (auto_size, len(text)))
        out = d / "text-auto-open.bin"
        res = r.run(["copen", "--passphrase-file", pwf, auto, "-o", out])
        if r.rc("T1 copen auto-compressed text", res, 0):
            r.same("T1 copen auto-compressed text: plaintext identical", out, text)

    # Explicit deflate / zstd candidate policies are part of the CLI contract.
    for codec in ("deflate", "zstd"):
        arc = d / ("text-%s.aseal" % codec)
        res = r.run(["cseal", "--profile", "fast", "--compress", codec,
                     "--passphrase-file", pwf, text_in, "-o", arc])
        if not r.rc("T1 cseal text --compress %s" % codec, res, 0):
            continue
        if none_size:
            r.check("T1 text --compress %s: output smaller than none" % codec,
                    arc.stat().st_size < none_size,
                    "%s=%d, none=%d" % (codec, arc.stat().st_size, none_size))
        out = d / ("text-%s-open.bin" % codec)
        res = r.run(["copen", "--passphrase-file", pwf, arc, "-o", out])
        if r.rc("T1 copen %s-compressed text" % codec, res, 0):
            r.same("T1 copen %s-compressed text: plaintext identical" % codec, out, text)

    # Incompressible random data: auto must fall back to raw (tiny difference).
    rand = det_bytes(CHUNK_SIZE, 2201)
    rnd_in = write_file(d / "random-plain.bin", rand)
    r_none = d / "random-none.aseal"
    r_auto = d / "random-auto.aseal"
    ok_rn = r.rc("T1 cseal random --compress none",
                 r.run(["cseal", "--profile", "fast", "--compress", "none",
                        "--passphrase-file", pwf, rnd_in, "-o", r_none]), 0)
    ok_ra = r.rc("T1 cseal random --compress auto",
                 r.run(["cseal", "--profile", "fast", "--compress", "auto",
                        "--passphrase-file", pwf, rnd_in, "-o", r_auto]), 0)
    if ok_rn and r_none.is_file():
        r.check("T1 random none archive has raw framing size",
                r_none.stat().st_size == t1_raw_archive_size(CHUNK_SIZE),
                "none=%d, expected %d" % (r_none.stat().st_size,
                                          t1_raw_archive_size(CHUNK_SIZE)))
    if ok_rn and ok_ra and r_none.is_file() and r_auto.is_file():
        n = r_none.stat().st_size
        a = r_auto.stat().st_size
        r.check("T1 random 1MiB: auto does not inflate vs none", a <= n,
                "auto=%d, none=%d" % (a, n))
        r.check("T1 random 1MiB: auto vs none differs by at most %d bytes (raw fallback)"
                % AUTO_DIFF_LIMIT, abs(a - n) <= AUTO_DIFF_LIMIT,
                "auto=%d, none=%d, diff=%d" % (a, n, a - n))
        out_a = d / "random-auto-open.bin"
        res = r.run(["copen", "--passphrase-file", pwf, r_auto, "-o", out_a])
        if r.rc("T1 copen auto random 1MiB", res, 0):
            r.same("T1 copen auto random 1MiB: plaintext identical", out_a, rand)
        out_n = d / "random-none-open.bin"
        res = r.run(["copen", "--passphrase-file", pwf, r_none, "-o", out_n])
        if r.rc("T1 copen none random 1MiB", res, 0):
            r.same("T1 copen none random 1MiB: plaintext identical", out_n, rand)


# ---------------------------------------------------------------------------
# Case 05: T1 authentication / format / header rejection
# ---------------------------------------------------------------------------

def case_t1_error_auth_and_headers(r: Runner, d: Path) -> None:
    pwf = write_pw(d / "pw.txt", PASSPHRASE)
    wrongf = write_pw(d / "wrong-pw.txt", WRONG_PASSPHRASE)
    data = det_bytes(CHUNK_SIZE + 4096, 3101)
    inp = write_file(d / "plain.bin", data)
    arc = d / "base.aseal"
    res = r.run(["cseal", "--profile", "fast", "--passphrase-file", pwf, inp, "-o", arc])
    if not r.rc("setup: T1 cseal 1MiB+4096", res, 0):
        return
    if not r.require("setup: T1 archive exists", arc.is_file(), "missing %s" % arc):
        return
    original = arc.read_bytes()

    # wrong passphrase -> 3, no output, no plaintext on stdout
    out = d / "wrong-pw.bin"
    res = r.run(["copen", "--passphrase-file", wrongf, arc, "-o", out])
    r.rc("copen with wrong passphrase", res, 3)
    r.absent("copen with wrong passphrase", out)
    r.check("copen wrong passphrase: stdout is empty", res.stdout == b"",
            "stdout=%s" % brief(res.stdout))

    # tamper one byte inside the first data record ciphertext -> 3
    tampered = bytearray(original)
    tampered[HEADER_SIZE + 8 + 10] ^= 0x01
    tamper_arc = write_file(d / "tampered-data.aseal", bytes(tampered))
    out = d / "tampered-data.bin"
    res = r.run(["copen", "--passphrase-file", pwf, tamper_arc, "-o", out])
    r.rc("copen with tampered T1 data ciphertext", res, 3)
    r.absent("copen with tampered T1 data ciphertext", out)

    # tamper the Header tag (offset 118..133) -> authentication failure 3
    header_tag = bytearray(original)
    header_tag[HEADER_SIZE - 2] ^= 0x01
    htag_arc = write_file(d / "tampered-header-tag.aseal", bytes(header_tag))
    out = d / "tampered-header-tag.bin"
    res = r.run(["copen", "--passphrase-file", pwf, htag_arc, "-o", out])
    r.rc("copen with tampered T1 Header tag", res, 3)
    r.absent("copen with tampered T1 Header tag", out)

    # truncated ciphertext (drop the final byte) -> 4
    trunc_arc = write_file(d / "truncated.aseal", original[:-1])
    out = d / "truncated.bin"
    res = r.run(["copen", "--passphrase-file", pwf, trunc_arc, "-o", out])
    r.rc("copen T1 ciphertext truncated by one byte", res, 4)
    r.absent("copen T1 ciphertext truncated by one byte", out)

    # one trailing byte after the Footer -> 4
    trail_arc = write_file(d / "trailing.aseal", original + b"\x00")
    out = d / "trailing.bin"
    res = r.run(["copen", "--passphrase-file", pwf, trail_arc, "-o", out])
    r.rc("copen T1 ciphertext with one trailing byte", res, 4)
    r.absent("copen T1 ciphertext with one trailing byte", out)

    # bad magic -> 4
    bad_magic = bytearray(original)
    bad_magic[0:1] = b"X"
    magic_arc = write_file(d / "bad-magic.aseal", bytes(bad_magic))
    out = d / "bad-magic.bin"
    res = r.run(["copen", "--passphrase-file", pwf, magic_arc, "-o", out])
    r.rc("copen T1 archive with bad magic", res, 4)
    r.absent("copen T1 archive with bad magic", out)

    # unknown / unsupported suite_id at offset 10..11 -> non-zero, no output
    unknown_suite = bytearray(original)
    unknown_suite[10:12] = (9).to_bytes(2, "big")
    us_arc = write_file(d / "unknown-suite.aseal", bytes(unknown_suite))
    out = d / "unknown-suite.bin"
    res = r.run(["copen", "--passphrase-file", pwf, us_arc, "-o", out])
    r.nonzero("copen T1 archive with unknown suite_id=9", res)
    r.absent("copen T1 archive with unknown suite_id=9", out)

    # unsupported transform_id: 2 (unknown) and 1 (T1X transform under suite 2)
    for transform in (2, 1):
        bad_tr = bytearray(original)
        bad_tr[17] = transform
        tr_arc = write_file(d / ("bad-transform-%d.aseal" % transform), bytes(bad_tr))
        out = d / ("bad-transform-%d.bin" % transform)
        res = r.run(["copen", "--passphrase-file", pwf, tr_arc, "-o", out])
        r.nonzero("copen T1 archive with unsupported transform_id=%d" % transform, res)
        r.absent("copen T1 archive with unsupported transform_id=%d" % transform, out)

    # A1 kdf_id (1) under T1 magic/version is also an unsupported combination.
    bad_kdf = bytearray(original)
    bad_kdf[12:14] = (1).to_bytes(2, "big")
    kdf_arc = write_file(d / "bad-kdf.aseal", bytes(bad_kdf))
    out = d / "bad-kdf.bin"
    res = r.run(["copen", "--passphrase-file", pwf, kdf_arc, "-o", out])
    r.nonzero("copen T1 archive with kdf_id=1", res)
    r.absent("copen T1 archive with kdf_id=1", out)


# ---------------------------------------------------------------------------
# Case 06: T1 existing output, missing input, bad --compress value
# ---------------------------------------------------------------------------

def case_t1_output_policy(r: Runner, d: Path) -> None:
    pwf = write_pw(d / "pw.txt", PASSPHRASE)
    data = det_bytes(4096, 3201)
    inp = write_file(d / "plain.bin", data)

    arc = d / "base.aseal"
    res = r.run(["cseal", "--profile", "fast", "--passphrase-file", pwf, inp, "-o", arc])
    if not r.rc("setup: T1 cseal", res, 0):
        return
    if not r.require("setup: T1 archive exists", arc.is_file(), "missing %s" % arc):
        return
    out = d / "base-open.bin"
    res = r.run(["copen", "--passphrase-file", pwf, arc, "-o", out])
    if r.rc("setup: T1 copen", res, 0):
        r.same("setup: T1 copen plaintext identical", out, data)

    # cseal must refuse an existing output and leave it unchanged.
    existing = write_file(d / "existing-seal.out", b"EXISTING-T1-SEAL-SENTINEL\n")
    before = temp_entries(d)
    res = r.run(["cseal", "--profile", "fast", "--passphrase-file", pwf, inp, "-o", existing])
    r.rc("T1 cseal refuses existing output", res, 6)
    r.same("T1 cseal existing output: original bytes unchanged", existing,
           b"EXISTING-T1-SEAL-SENTINEL\n")
    r.expect_entries("T1 cseal existing output", d, before)

    # copen must refuse an existing output and leave it unchanged.
    existing_open = write_file(d / "existing-open.out", b"EXISTING-T1-OPEN-SENTINEL\n")
    before = temp_entries(d)
    res = r.run(["copen", "--passphrase-file", pwf, arc, "-o", existing_open])
    r.rc("T1 copen refuses existing output", res, 6)
    r.same("T1 copen existing output: original bytes unchanged", existing_open,
           b"EXISTING-T1-OPEN-SENTINEL\n")
    r.expect_entries("T1 copen existing output", d, before)

    # missing input -> 5, no output, no staging
    missing = d / "no-such-input.bin"
    before = temp_entries(d)
    miss_out = d / "missing-out.aseal"
    res = r.run(["cseal", "--profile", "fast", "--passphrase-file", pwf, missing, "-o", miss_out])
    r.rc("T1 cseal with missing input", res, 5)
    r.absent("T1 cseal with missing input", miss_out)
    r.expect_entries("T1 cseal with missing input", d, before)

    before = temp_entries(d)
    miss_out2 = d / "missing-open.bin"
    res = r.run(["copen", "--passphrase-file", pwf, d / "no-such-input.aseal", "-o", miss_out2])
    r.rc("T1 copen with missing input", res, 5)
    r.absent("T1 copen with missing input", miss_out2)
    r.expect_entries("T1 copen with missing input", d, before)

    # invalid --compress value -> usage error 2, no output
    bogus = d / "bogus.aseal"
    before = temp_entries(d)
    res = r.run(["cseal", "--profile", "fast", "--compress", "bogus",
                 "--passphrase-file", pwf, inp, "-o", bogus])
    r.rc("T1 cseal --compress bogus", res, 2)
    r.absent("T1 cseal --compress bogus", bogus)
    r.expect_entries("T1 cseal --compress bogus", d, before)


# ---------------------------------------------------------------------------
# Case 07: T1 keyfile handling
# ---------------------------------------------------------------------------

def case_t1_keyfile(r: Runner, d: Path) -> None:
    key1 = b"t1-key-one\n\r\n\x00-" + det_bytes(32, 3301)
    key2 = b"t1-key-two\n\r\n\x00-" + det_bytes(32, 3302)
    k1 = write_file(d / "key1.bin", key1)
    k2 = write_file(d / "key2.bin", key2)
    empty = write_file(d / "empty.key", b"")
    missing = d / "missing.key"
    pwf = write_pw(d / "pw.txt", PASSPHRASE)
    wrongf = write_pw(d / "wrong-pw.txt", WRONG_PASSPHRASE)

    data = det_bytes(5000, 3303)
    inp = write_file(d / "plain.bin", data)
    arc = d / "keyed.aseal"
    res = r.run(["cseal", "--profile", "fast", "--passphrase-file", pwf,
                 "--keyfile", k1, inp, "-o", arc])
    if not r.rc("T1 cseal with passphrase + keyfile", res, 0):
        return
    if not r.require("T1 cseal with keyfile: archive exists", arc.is_file(), "missing %s" % arc):
        return

    out = d / "opened.bin"
    res = r.run(["copen", "--passphrase-file", pwf, "--keyfile", k1, arc, "-o", out])
    if r.rc("T1 copen with correct passphrase + keyfile", res, 0):
        r.same("T1 copen with correct keyfile: plaintext identical", out, data)

    out = d / "wrong-key.bin"
    res = r.run(["copen", "--passphrase-file", pwf, "--keyfile", k2, arc, "-o", out])
    r.rc("T1 copen with wrong keyfile", res, 3)
    r.absent("T1 copen with wrong keyfile", out)

    out = d / "no-key.bin"
    res = r.run(["copen", "--passphrase-file", pwf, arc, "-o", out])
    r.rc("T1 copen without the required keyfile", res, 3)
    r.absent("T1 copen without the required keyfile", out)

    out = d / "missing-key.bin"
    res = r.run(["copen", "--passphrase-file", pwf, "--keyfile", missing, arc, "-o", out])
    rejected = (not res.timed_out) and res.returncode in (3, 5)
    r.check("T1 copen with nonexistent keyfile path: exit 3 or 5", rejected,
            "exit=%r; stderr=%s" % (res.returncode, brief(res.stderr)))
    r.absent("T1 copen with nonexistent keyfile path", out)

    out = d / "wrong-pw-key.bin"
    res = r.run(["copen", "--passphrase-file", wrongf, "--keyfile", k1, arc, "-o", out])
    r.rc("T1 copen with correct keyfile but wrong passphrase", res, 3)
    r.absent("T1 copen with correct keyfile but wrong passphrase", out)

    out = d / "empty-key-seal.aseal"
    res = r.run(["cseal", "--profile", "fast", "--passphrase-file", pwf,
                 "--keyfile", empty, inp, "-o", out])
    r.nonzero("T1 cseal with empty keyfile", res)
    r.absent("T1 cseal with empty keyfile", out)

    out = d / "empty-key-open.bin"
    res = r.run(["copen", "--passphrase-file", pwf, "--keyfile", empty, arc, "-o", out])
    r.nonzero("T1 copen with empty keyfile", res)
    r.absent("T1 copen with empty keyfile", out)

    out = d / "missing-key-seal.aseal"
    res = r.run(["cseal", "--profile", "fast", "--passphrase-file", pwf,
                 "--keyfile", missing, inp, "-o", out])
    rejected = (not res.timed_out) and res.returncode in (3, 5)
    r.check("T1 cseal with nonexistent keyfile path: exit 3 or 5", rejected,
            "exit=%r; stderr=%s" % (res.returncode, brief(res.stderr)))
    r.absent("T1 cseal with nonexistent keyfile path", out)


# ---------------------------------------------------------------------------
# Case 08: T1 pack / unpack round trip, deterministic tar, inspect kind=2
# ---------------------------------------------------------------------------

def build_pack_tree(src: Path) -> Tuple[Dict[str, bytes], List[str]]:
    long_name = "L" * 120 + ".bin"       # > 100 bytes: needs a PAX path entry
    files: Dict[str, bytes] = {
        "alpha.txt": b"hello alpha\n" * 3,
        "empty.txt": b"",
        "nested/level2/deep.dat": det_bytes(300_000, 3401),
        "unicode/\u6587\u4ef6-\u00e9-\U0001f600.txt": "Unicode T1 content\n".encode("utf-8"),
        "long/" + long_name: b"long name content",
        "exactly_1mib.bin": det_bytes(CHUNK_SIZE, 3402),
    }
    dirs = ["emptydir", "nested", "nested/level2", "unicode", "long"]
    for rel, content in files.items():
        write_file(src / rel, content)
    for rel in dirs:
        (src / rel).mkdir(parents=True, exist_ok=True)
    return files, dirs


def case_t1_pack_roundtrip(r: Runner, d: Path) -> None:
    pwf = write_pw(d / "pw.txt", PASSPHRASE)
    src = d / "source"
    src.mkdir()
    files, dirs = build_pack_tree(src)
    expected_names = set(files) | set(dirs)

    arc1 = d / "pack1.aseal"
    arc2 = d / "pack2.aseal"
    res = r.run(["cpack", "--profile", "fast", "--passphrase-file", pwf, src, "-o", arc1])
    r.rc("T1 cpack nested/empty/unicode/long-name/1MiB tree (1st)", res, 0)
    res = r.run(["cpack", "--profile", "fast", "--passphrase-file", pwf, src, "-o", arc2])
    r.rc("T1 cpack the same tree again (2nd)", res, 0)
    if not r.require("T1 cpack: both archives exist",
                     arc1.is_file() and arc2.is_file(), "missing pack archive"):
        return
    r.check("T1 cpack: two archives differ (fresh salt/nonce per archive)",
            arc1.read_bytes() != arc2.read_bytes(), "ciphertexts are identical")

    tar1 = d / "tar1.tar"
    tar2 = d / "tar2.tar"
    ok1 = r.rc("T1 copen kind=2 pack archive (1st)",
               r.run(["copen", "--passphrase-file", pwf, arc1, "-o", tar1]), 0)
    ok2 = r.rc("T1 copen kind=2 pack archive (2nd)",
               r.run(["copen", "--passphrase-file", pwf, arc2, "-o", tar2]), 0)
    members: Optional[List[tarfile.TarInfo]] = None
    if ok1 and ok2 and tar1.is_file() and tar2.is_file():
        t1 = tar1.read_bytes()
        t2 = tar2.read_bytes()
        r.check("T1 cpack->copen twice yields byte-identical tar plaintext (deterministic)",
                t1 == t2, "tar lengths %d/%d; first difference at offset %s"
                % (len(t1), len(t2), first_difference(t1, t2)))
        try:
            with tarfile.open(str(tar1), "r:") as tf:
                members = tf.getmembers()
        except Exception as exc:  # noqa: BLE001
            r.check("decrypted T1 pack payload is a readable tar archive", False,
                    "%s: %s" % (type(exc).__name__, exc))
        else:
            r.check("decrypted T1 pack payload is a readable tar archive", True)
    else:
        r.check("T1 copen kind=2 pack archive: tar files exist",
                tar1.is_file() and tar2.is_file(), "missing decrypted tar output")

    if members is not None:
        actual_names = set()
        unsafe_names = []
        for member in members:
            name = member.name[:-1] if (member.isdir() and member.name.endswith("/")) else member.name
            actual_names.add(name)
            if name.startswith("/") or ".." in name.split("/") or "\\" in name:
                unsafe_names.append(name)
        r.check("T1 tar contains exactly the expected relative names "
                "(long PAX name, Unicode, empty dir/file, 1MiB file)",
                actual_names == expected_names,
                "missing=%r; unexpected=%r"
                % (sorted(expected_names - actual_names)[:8],
                   sorted(actual_names - expected_names)[:8]))
        r.check("T1 tar member names are relative and contain no traversal components",
                not unsafe_names, "unsafe names: %r" % unsafe_names[:8])

    dst = d / "unpacked"
    res = r.run(["cunpack", "--passphrase-file", pwf, arc1, "-o", dst])
    if r.rc("T1 cunpack kind=2 archive into a new directory", res, 0):
        r.check("T1 cunpack: target is a directory", dst.is_dir(), "missing %s" % dst)
        for rel, content in files.items():
            r.same("T1 cunpack file bytes identical: %s" % rel, dst / rel, content)
        missing_dirs = [rel for rel in dirs if not (dst / rel).is_dir()]
        r.check("T1 cunpack: all directories (including the empty one) are recreated",
                not missing_dirs, "missing directories: %r" % missing_dirs)
        r.check("T1 cunpack: exact expected entry set with no extras",
                set(snapshot_tree(dst) or {}) == expected_names,
                "actual=%r" % sorted((snapshot_tree(dst) or {}).keys())[:40])

    res = r.run(["inspect", "--json", arc1])
    if r.rc("T1 inspect --json on pack archive", res, 0):
        doc = r.json_doc("T1 inspect pack archive: stdout is valid JSON", res)
        check_t1_inspect(r, "T1 inspect pack archive", doc, suite=2, transform=0,
                         experimental=False, payload_kind=2)


# ---------------------------------------------------------------------------
# Case 09: T1 pack / unpack rejections and failure cleanup
# ---------------------------------------------------------------------------

def case_t1_pack_rejections(r: Runner, d: Path) -> None:
    pwf = write_pw(d / "pw.txt", PASSPHRASE)
    src = d / "source"
    write_file(src / "a.txt", b"pack rejection source\n")
    write_file(src / "sub" / "b.bin", det_bytes(1000, 3501))

    arc = d / "pack.aseal"
    res = r.run(["cpack", "--profile", "fast", "--passphrase-file", pwf, src, "-o", arc])
    if not r.rc("setup: T1 cpack", res, 0):
        return
    if not r.require("setup: T1 pack archive exists", arc.is_file(), "missing %s" % arc):
        return
    original = arc.read_bytes()

    opaque_in = write_file(d / "opaque-plain.bin", b"opaque T1 kind=1 payload\n" * 10)
    opaque = d / "opaque.aseal"
    res = r.run(["cseal", "--profile", "fast", "--passphrase-file", pwf,
                 opaque_in, "-o", opaque])
    if not r.rc("setup: T1 cseal kind=1 archive", res, 0):
        return
    if not r.require("setup: T1 kind=1 archive exists", opaque.is_file(), "missing %s" % opaque):
        return

    # cunpack refuses an existing target directory and leaves it untouched.
    target = d / "existing-dir"
    write_file(target / "keep.txt", b"KEEP-T1-DIR-SENTINEL\n")
    write_file(target / "sub" / "nested.txt", b"nested sentinel\n")
    snap = snapshot_tree(target)
    before = temp_entries(d)
    res = r.run(["cunpack", "--passphrase-file", pwf, arc, "-o", target])
    r.rc("T1 cunpack refuses existing target directory", res, 6)
    r.check("T1 cunpack existing target: contents unchanged",
            snapshot_tree(target) == snap, "directory tree changed")
    r.expect_entries("T1 cunpack existing target", d, before)

    # cunpack refuses a cseal (kind=1) archive: non-zero, no output, no staging.
    target = d / "unpack-opaque"
    before = temp_entries(d)
    res = r.run(["cunpack", "--passphrase-file", pwf, opaque, "-o", target])
    r.nonzero("T1 cunpack rejects a cseal (kind=1) archive", res)
    r.absent("T1 cunpack rejects a cseal (kind=1) archive", target)
    r.expect_entries("T1 cunpack rejects a cseal (kind=1) archive", d, before)

    # cpack with -o inside the source tree is a policy error (6).
    src_snap = snapshot_tree(src)
    inside = src / "inside.aseal"
    res = r.run(["cpack", "--profile", "fast", "--passphrase-file", pwf, src, "-o", inside])
    r.rc("T1 cpack with -o inside the source tree", res, 6)
    r.absent("T1 cpack with -o inside the source tree", inside)
    r.check("T1 cpack with -o inside the source tree: source tree unchanged",
            snapshot_tree(src) == src_snap, "source tree changed")

    # cunpack with tampered data ciphertext -> authentication failure 3.
    tampered = bytearray(original)
    tampered[HEADER_SIZE + 8 + 10] ^= 0x01
    tamper_arc = write_file(d / "tampered-pack.aseal", bytes(tampered))
    target = d / "unpack-tampered"
    before = temp_entries(d)
    res = r.run(["cunpack", "--passphrase-file", pwf, tamper_arc, "-o", target])
    r.rc("T1 cunpack with tampered data ciphertext", res, 3)
    r.absent("T1 cunpack with tampered data ciphertext", target)
    r.expect_entries("T1 cunpack with tampered data ciphertext", d, before)

    # cunpack with a truncated archive -> 4, no target, no staging.
    trunc_arc = write_file(d / "truncated-pack.aseal", original[:-1])
    target = d / "unpack-truncated"
    before = temp_entries(d)
    res = r.run(["cunpack", "--passphrase-file", pwf, trunc_arc, "-o", target])
    r.rc("T1 cunpack with truncated input", res, 4)
    r.absent("T1 cunpack with truncated input", target)
    r.expect_entries("T1 cunpack with truncated input", d, before)


# ---------------------------------------------------------------------------
# Case 10: T1X experimental gate (missing --experimental on every x* command)
# ---------------------------------------------------------------------------

def case_t1x_gate(r: Runner, d: Path) -> None:
    pwf = write_pw(d / "pw.txt", PASSPHRASE)
    small = write_file(d / "small.txt", b"small T1X gate input\n" * 10)

    t1arc = d / "t1.aseal"
    r.rc("setup: T1 cseal for xopen gate probe",
         r.run(["cseal", "--profile", "fast", "--passphrase-file", pwf, small, "-o", t1arc]), 0)
    src = d / "src"
    write_file(src / "a.txt", b"x" * 100)
    t1pack = d / "t1pack.aseal"
    r.rc("setup: T1 cpack for xunpack gate probe",
         r.run(["cpack", "--profile", "fast", "--passphrase-file", pwf, src, "-o", t1pack]), 0)

    out = d / "xseal-gate.aseal"
    res = r.run(["xseal", "--profile", "fast", "--passphrase-file", pwf, small, "-o", out])
    r.rc("xseal without --experimental", res, 2)
    r.absent("xseal without --experimental", out)
    r.check("xseal without --experimental: stderr warns about the experiment",
            has_experimental_warning(res), "stderr=%s" % brief(res.stderr))

    out = d / "xopen-gate.bin"
    res = r.run(["xopen", "--passphrase-file", pwf, t1arc, "-o", out])
    r.rc("xopen without --experimental", res, 2)
    r.absent("xopen without --experimental", out)
    r.check("xopen without --experimental: stderr warns about the experiment",
            has_experimental_warning(res), "stderr=%s" % brief(res.stderr))

    out = d / "xpack-gate.aseal"
    res = r.run(["xpack", "--profile", "fast", "--passphrase-file", pwf, src, "-o", out])
    r.rc("xpack without --experimental", res, 2)
    r.absent("xpack without --experimental", out)
    r.check("xpack without --experimental: stderr warns about the experiment",
            has_experimental_warning(res), "stderr=%s" % brief(res.stderr))

    out = d / "xunpack-gate"
    res = r.run(["xunpack", "--passphrase-file", pwf, t1pack, "-o", out])
    r.rc("xunpack without --experimental", res, 2)
    r.absent("xunpack without --experimental", out)
    r.check("xunpack without --experimental: stderr warns about the experiment",
            has_experimental_warning(res), "stderr=%s" % brief(res.stderr))


# ---------------------------------------------------------------------------
# Case 11: T1X round trips and mutual suite rejection
# ---------------------------------------------------------------------------

def case_t1x_roundtrip(r: Runner, d: Path) -> None:
    pwf = write_pw(d / "pw.txt", PASSPHRASE)
    variants = [("empty", 0, 3601),
                ("small", 777, 3602),
                ("1MiB+123", CHUNK_SIZE + 123, 3603)]
    xarcs: Dict[str, Path] = {}
    plains: Dict[str, bytes] = {}

    for label, size, seed in variants:
        data = det_bytes(size, seed)
        plains[label] = data
        inp = write_file(d / ("x-plain-%d.bin" % seed), data)
        arc = d / ("x-%d.aseal" % seed)
        xarcs[label] = arc
        res = r.run(["xseal", "--experimental", "--profile", "fast",
                     "--passphrase-file", pwf, inp, "-o", arc])
        if not r.rc("T1X xseal --experimental %s" % label, res, 0):
            continue
        r.check("T1X xseal %s: success stderr carries an experimental warning" % label,
                has_experimental_warning(res), "stderr=%s" % brief(res.stderr))
        if arc.is_file() and len(data) >= len(PLAINTEXT_MARKER):
            r.check("T1X xseal %s: ciphertext does not contain the plaintext marker" % label,
                    plt_marker_absent(arc, data), "plaintext bytes found in ciphertext")
        out = d / ("x-open-%d.bin" % seed)
        res = r.run(["xopen", "--experimental", "--passphrase-file", pwf, arc, "-o", out])
        if r.rc("T1X xopen --experimental %s" % label, res, 0):
            r.check("T1X xopen %s: success stderr carries an experimental warning" % label,
                    has_experimental_warning(res), "stderr=%s" % brief(res.stderr))
            r.same("T1X xopen %s: plaintext byte-for-byte identical" % label, out, data)

    # cross-suite: xopen must reject a cseal archive, copen must reject an xseal archive.
    small_arc = xarcs.get("small")
    if small_arc is not None and small_arc.is_file():
        t1arc = d / "cross-cseal.aseal"
        inp = d / "x-plain-3602.bin"
        res = r.run(["cseal", "--profile", "fast", "--passphrase-file", pwf, inp, "-o", t1arc])
        if r.rc("setup: cseal archive for xopen cross-suite probe", res, 0):
            out = d / "xopen-on-cseal.bin"
            res = r.run(["xopen", "--experimental", "--passphrase-file", pwf, t1arc, "-o", out])
            r.nonzero("T1X xopen refuses a cseal (suite 2) archive", res)
            r.absent("T1X xopen refuses a cseal (suite 2) archive", out)
            r.check("T1X xopen vs cseal rejection: stdout is empty", res.stdout == b"",
                    "stdout=%s" % brief(res.stdout))

        out = d / "copen-on-xseal.bin"
        res = r.run(["copen", "--passphrase-file", pwf, small_arc, "-o", out])
        r.nonzero("T1 copen refuses an xseal (suite 3) archive", res)
        r.absent("T1 copen refuses an xseal (suite 3) archive", out)
        r.check("T1 copen vs xseal rejection: stdout is empty", res.stdout == b"",
                "stdout=%s" % brief(res.stdout))
    else:
        r.check("T1X cross-suite probe setup (xseal small archive missing)", False,
                "missing xseal small archive")


def plt_marker_absent(arc: Path, data: bytes) -> bool:
    """The first 32 plaintext bytes must not appear verbatim in the archive."""
    marker = data[:32]
    return (not marker) or (marker not in arc.read_bytes())


# ---------------------------------------------------------------------------
# Case 12: T1X pack/unpack, inspect JSON, tampered T1X data ciphertext
# ---------------------------------------------------------------------------

def case_t1x_pack_inspect_tamper(r: Runner, d: Path) -> None:
    pwf = write_pw(d / "pw.txt", PASSPHRASE)
    data = b"T1X inspect and tamper payload\n" * 40
    inp = write_file(d / "x-inspect-plain.bin", data)
    xarc = d / "x-inspect.aseal"
    res = r.run(["xseal", "--experimental", "--profile", "fast",
                 "--passphrase-file", pwf, inp, "-o", xarc])
    if r.rc("T1X xseal for inspect/tamper", res, 0) and xarc.is_file():
        res = r.run(["inspect", "--json", xarc])
        if r.rc("T1X inspect --json on xseal archive", res, 0):
            doc = r.json_doc("T1X inspect --json: stdout is valid JSON", res)
            check_t1_inspect(r, "T1X inspect xseal", doc, suite=3, transform=1,
                             experimental=True, payload_kind=1)

        tampered = bytearray(xarc.read_bytes())
        tampered[HEADER_SIZE + 8 + 10] ^= 0x01
        tam_arc = write_file(d / "x-tampered.aseal", bytes(tampered))
        out = d / "x-tampered.bin"
        res = r.run(["xopen", "--experimental", "--passphrase-file", pwf, tam_arc, "-o", out])
        r.rc("T1X xopen with tampered data ciphertext", res, 3)
        r.absent("T1X xopen with tampered data ciphertext", out)

    # xpack / xunpack basic round trip.
    src = d / "xsrc"
    write_file(src / "a.txt", b"T1X xpack file a\n" * 5)
    write_file(src / "sub" / "b.bin", det_bytes(2000, 3702))
    xpack = d / "xpack.aseal"
    res = r.run(["xpack", "--experimental", "--profile", "fast",
                 "--passphrase-file", pwf, src, "-o", xpack])
    if r.rc("T1X xpack --experimental basic tree", res, 0):
        r.check("T1X xpack: success stderr carries an experimental warning",
                has_experimental_warning(res), "stderr=%s" % brief(res.stderr))
        if xpack.is_file():
            res = r.run(["inspect", "--json", xpack])
            if r.rc("T1X inspect --json on xpack archive", res, 0):
                doc = r.json_doc("T1X inspect xpack: stdout is valid JSON", res)
                check_t1_inspect(r, "T1X inspect xpack", doc, suite=3, transform=1,
                                 experimental=True, payload_kind=2)
            dst = d / "xunpacked"
            res = r.run(["xunpack", "--experimental", "--passphrase-file", pwf, xpack, "-o", dst])
            if r.rc("T1X xunpack --experimental basic tree", res, 0):
                r.check("T1X xunpack: success stderr carries an experimental warning",
                        has_experimental_warning(res), "stderr=%s" % brief(res.stderr))
                r.check("T1X xunpack: tree identical to source (files and dirs)",
                        snapshot_tree(dst) == snapshot_tree(src),
                        "source entries=%r; unpacked entries=%r"
                        % (sorted((snapshot_tree(src) or {}).keys()),
                           sorted((snapshot_tree(dst) or {}).keys())))
                r.same("T1X xunpack: a.txt content identical", dst / "a.txt",
                       (src / "a.txt").read_bytes())
                r.same("T1X xunpack: sub/b.bin content identical", dst / "sub" / "b.bin",
                       (src / "sub" / "b.bin").read_bytes())


# ---------------------------------------------------------------------------
# Case 13: argument order and --flag=value for T1 commands
# ---------------------------------------------------------------------------

def case_argument_order_flagvalue(r: Runner, d: Path) -> None:
    pwf = write_pw(d / "pw.txt", PASSPHRASE)
    data = det_bytes(4096, 3801)
    inp = write_file(d / "plain.bin", data)

    out1 = d / "order1.aseal"
    res = r.run(["cseal", "--profile", "fast", "--passphrase-file", pwf, inp, "-o", out1])
    if r.rc("T1 cseal INPUT -o OUTPUT (positional before -o)", res, 0):
        r.check("T1 cseal INPUT -o OUTPUT: archive exists", out1.is_file(), "missing %s" % out1)

    out2 = d / "order2.aseal"
    res = r.run(["cseal", "-o", out2, "--profile=fast",
                 "--passphrase-file=" + str(pwf), inp])
    if r.rc("T1 cseal -o OUTPUT --profile=fast --passphrase-file=PATH INPUT "
            "(options before positional, --flag=value)", res, 0):
        r.check("T1 cseal options-first: archive exists", out2.is_file(), "missing %s" % out2)

    out3 = d / "order3.aseal"
    res = r.run(["cseal", "--compress=none", "-o", out3, "--profile=fast", inp,
                 "--passphrase-file=" + str(pwf)])
    if r.rc("T1 cseal --compress=none mixed order with --flag=value", res, 0):
        r.check("T1 cseal --compress=none: raw framing size",
                out3.is_file() and out3.stat().st_size == t1_raw_archive_size(len(data)),
                "missing or wrong size for %s" % out3)

    for index, arc in enumerate((out1, out2, out3), start=1):
        if not arc.is_file():
            r.check("T1 argument-order variant %d archive exists" % index, False,
                    "missing %s" % arc)
            continue
        opened = d / ("order-open-%d.bin" % index)
        res = r.run(["copen", "--passphrase-file", pwf, arc, "-o", opened])
        if r.rc("T1 copen archive from order variant %d" % index, res, 0):
            r.same("T1 copen order variant %d: plaintext identical" % index, opened, data)

    # copen with options before the positional and --flag=value forms.
    opened2 = d / "order-open-flagvalue.bin"
    res = r.run(["copen", "-o", opened2, "--passphrase-file=" + str(pwf), out1])
    if r.rc("T1 copen -o OUTPUT --passphrase-file=PATH INPUT", res, 0):
        r.same("T1 copen --flag=value order: plaintext identical", opened2, data)


# ---------------------------------------------------------------------------
# Case 14: passphrase-file trailing LF / CRLF / no-newline matrix
# ---------------------------------------------------------------------------

def case_passphrase_newlines(r: Runner, d: Path) -> None:
    base = "ArgoSeal T1 passphrase with spaces 42"
    contents = [("LF", base + "\n"), ("CRLF", base + "\r\n"), ("none", base)]
    pwfiles = {label: write_pw(d / ("pw-%s.txt" % label), content)
               for label, content in contents}
    data = det_bytes(2000, 3901)
    inp = write_file(d / "plain.bin", data)

    archives: Dict[str, Path] = {}
    for label, _ in contents:
        arc = d / ("archive-%s.aseal" % label)
        archives[label] = arc
        res = r.run(["cseal", "--profile", "fast", "--passphrase-file", pwfiles[label],
                     inp, "-o", arc])
        r.rc("T1 cseal with %s passphrase file" % label, res, 0)

    for arc_label, _ in contents:
        for pw_label, _ in contents:
            if not archives[arc_label].is_file():
                r.check("T1 copen archive<%s> with %s passphrase file (archive missing)"
                        % (arc_label, pw_label), False, "missing %s" % archives[arc_label])
                continue
            out = d / ("opened-%s-%s.bin" % (arc_label, pw_label))
            res = r.run(["copen", "--passphrase-file", pwfiles[pw_label],
                         archives[arc_label], "-o", out])
            if r.rc("T1 copen archive<%s> with %s passphrase file" % (arc_label, pw_label),
                    res, 0):
                r.same("T1 copen archive<%s> with %s passphrase file: plaintext identical"
                       % (arc_label, pw_label), out, data)

    # Leading/trailing whitespace in the passphrase is preserved, not trimmed.
    spaced = "  spaced T1 passphrase with edge blanks  "
    spaced_file = write_pw(d / "pw-spaced-lf.txt", spaced + "\n")
    stripped_file = write_pw(d / "pw-stripped-lf.txt", spaced.strip() + "\n")
    spaced_arc = d / "spaced.aseal"
    res = r.run(["cseal", "--profile", "fast", "--passphrase-file", spaced_file,
                 inp, "-o", spaced_arc])
    if r.rc("T1 cseal with leading/trailing spaces in passphrase", res, 0):
        out = d / "spaced-open.bin"
        res = r.run(["copen", "--passphrase-file", spaced_file, spaced_arc, "-o", out])
        if r.rc("T1 copen with the same spaced passphrase", res, 0):
            r.same("T1 spaced passphrase round trip: plaintext identical", out, data)
        out = d / "stripped-open.bin"
        res = r.run(["copen", "--passphrase-file", stripped_file, spaced_arc, "-o", out])
        r.rc("T1 copen with whitespace-stripped passphrase fails (whitespace preserved)", res, 3)
        r.absent("T1 copen with whitespace-stripped passphrase fails (whitespace preserved)", out)


# ---------------------------------------------------------------------------
# Final global staging scan
# ---------------------------------------------------------------------------

def case_global_staging(r: Runner, d: Path) -> None:
    leftovers = find_staging_files(r.root)
    r.check("global: no staging/partial/tmp leftovers anywhere in the test temp tree",
            not leftovers, "leftovers: %r" % leftovers[:10])


CASES = [
    ("01-meta-version-help-selftest", case_meta),
    ("02-a1-legacy-regression", case_a1_regression),
    ("03-t1-roundtrip-sizes-and-inspect", case_t1_roundtrip_sizes),
    ("04-t1-compression-and-raw-fallback", case_t1_compression),
    ("05-t1-auth-format-header-errors", case_t1_error_auth_and_headers),
    ("06-t1-output-policy-missing-input", case_t1_output_policy),
    ("07-t1-keyfile", case_t1_keyfile),
    ("08-t1-pack-unpack-determinism", case_t1_pack_roundtrip),
    ("09-t1-pack-unpack-rejections", case_t1_pack_rejections),
    ("10-t1x-experimental-gate", case_t1x_gate),
    ("11-t1x-roundtrip-and-cross-suite", case_t1x_roundtrip),
    ("12-t1x-pack-inspect-tamper", case_t1x_pack_inspect_tamper),
    ("13-t1-argument-order-flagvalue", case_argument_order_flagvalue),
    ("14-t1-passphrase-newlines", case_passphrase_newlines),
]
GLOBAL_CASE = "99-global-leftover-scan"


# ---------------------------------------------------------------------------
# Temp root selection
# ---------------------------------------------------------------------------

def prepare_root(workdir: Optional[str], fallback_parent: Path) -> Tuple[Path, List[Path]]:
    """Return (root, extra_dirs_we_created) for later best-effort cleanup."""
    if workdir:
        # Resolve to an absolute path: subprocesses run with cwd=case_dir, so
        # relative paths computed from the root would otherwise be re-based.
        wd = Path(workdir).expanduser().resolve()
        created_wd = not wd.exists()
        wd.mkdir(parents=True, exist_ok=True)
        return (make_temp_dir(wd, "argoseal-t1-cli-").resolve(),
                [wd] if created_wd else [])

    root: Optional[Path] = None
    try:
        sys_tmp = Path(tempfile.gettempdir())
        root = make_temp_dir(sys_tmp, "argoseal-t1-cli-")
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
    return (make_temp_dir(fallback_parent, "argoseal-t1-cli-"),
            [] if existed else [fallback_parent])


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    default_exe = REPO_DIR / "dist" / "argoseal.exe"
    parser = argparse.ArgumentParser(
        description="Independent black-box CLI tests for ArgoSeal 2.0.0 T1/T1X (docs/SPEC-T1.md).",
    )
    parser.add_argument("--exe", default=str(default_exe),
                        help="path to the argoseal executable (default: %(default)s)")
    parser.add_argument("--keep", action="store_true",
                        help="keep the temporary test directory tree for inspection")
    parser.add_argument("--timeout", type=float, default=120.0,
                        help="per-subprocess timeout in seconds (default: %(default)s)")
    parser.add_argument("--workdir", default=None,
                        help="directory under which to create the temporary test root "
                             "(default: system temp, or <repo>/t1-testtmp-cli when that is not writable)")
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
    print("ArgoSeal 2.0.0 T1/T1X CLI black-box tests (SPEC-T1.md)")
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
                case_global_staging(runner, case_dir)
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
