#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""ArgoSeal v1.0 CLI black-box conformance tests (SPEC.md is the baseline).

The tests are independent of the Go implementation: they only invoke the CLI
executable and inspect exit codes, diagnostics and files.  Standard library
only (no pytest); written for CPython 3.9.

Usage:
    python argoseal/tests/test_cli.py [--exe PATH] [--keep] [--timeout SECONDS]

Default --exe is <argoseal repo>/dist/argoseal.exe, i.e. the dist directory
next to this tests directory.

Exit status: 0 when every executed check passed (SKIP is allowed), 1 when the
executable is missing or any check failed.
"""

from __future__ import annotations

import argparse
import contextlib
import fnmatch
import hashlib
import json
import os
import re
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
# Constants taken from the frozen SPEC (docs/SPEC.md)
# ---------------------------------------------------------------------------

HEADER_SIZE = 134
CHUNK_SIZE = 1 << 20
DATA_RECORD_OVERHEAD = 24          # 8-byte record header + 16-byte tag
FOOTER_RECORD_SIZE = 8 + 48        # record header + 32-byte plaintext + tag
PASSPHRASE = "ArgoSeal-CLI-test-passphrase-2026"
WRONG_PASSPHRASE = "Definitely-the-wrong-passphrase-9"
PLAINTEXT_MARKER = b"ARGOSEAL_CLI_PLAINTEXT_MARKER_5f2a91c3"
STAGING_PATTERN = "*.argoseal-partial-*"

FAST_PARAMS = {
    "memory_kib": 64 * 1024,
    "time": 2,
    "threads": 1,
    "rom_rounds": 32,
}


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------

def as_text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, bytes):
        return value.decode("utf-8", "replace")
    return str(value)


def brief(value: Any, limit: int = 420) -> str:
    text = as_text(value).strip()
    text = text.replace("\r", "\\r").replace("\n", "\\n")
    if len(text) > limit:
        text = text[:limit] + "...<truncated>"
    return text


def as_bytes(value: Any) -> bytes:
    if value is None:
        return b""
    if isinstance(value, bytes):
        return value
    return str(value).encode("utf-8", "replace")


def write_pw(path: Path, text: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(text.encode("utf-8"))
    return path


def build_plaintext(size: int) -> bytes:
    if size <= 0:
        return b""
    if size <= len(PLAINTEXT_MARKER):
        return PLAINTEXT_MARKER[:size]
    return PLAINTEXT_MARKER + os.urandom(size - len(PLAINTEXT_MARKER))


def expected_ciphertext_size(plaintext_size: int) -> int:
    """Header + data records (8-byte header + ciphertext + 16-byte tag) + Footer."""
    if plaintext_size <= 0:
        records = 0
    else:
        records = (plaintext_size + CHUNK_SIZE - 1) // CHUNK_SIZE
    return (HEADER_SIZE + plaintext_size + records * DATA_RECORD_OVERHEAD
            + FOOTER_RECORD_SIZE)


def first_difference(a: bytes, b: bytes) -> Optional[int]:
    if a == b:
        return None
    n = min(len(a), len(b))
    for i in range(n):
        if a[i] != b[i]:
            return i
    return n


def snapshot_tree(path: Path) -> Optional[Dict[str, Tuple[Any, ...]]]:
    """Recursive snapshot: relative path (with '/') -> type/size/sha256."""
    if not os.path.lexists(str(path)):
        return None
    if path.is_file():
        data = path.read_bytes()
        return {"": ("file", len(data), hashlib.sha256(data).hexdigest())}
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
                out[rel] = ("file", len(data), hashlib.sha256(data).hexdigest())
    return out


def find_staging_files(root: Path) -> List[str]:
    hits: List[str] = []
    for base, dirs, files in os.walk(str(root)):
        for name in list(dirs) + list(files):
            if fnmatch.fnmatch(name, STAGING_PATTERN):
                hits.append(os.path.relpath(os.path.join(base, name), str(root)))
    return hits


def _norm_key(key: Any) -> str:
    return re.sub(r"[^a-z0-9]+", "", str(key).lower())


def _iter_kv(obj: Any) -> Iterator[Tuple[str, Any]]:
    if isinstance(obj, dict):
        for key, value in obj.items():
            yield str(key), value
            yield from _iter_kv(value)
    elif isinstance(obj, list):
        for value in obj:
            if isinstance(value, (dict, list)):
                yield from _iter_kv(value)
            else:
                yield "", value


def authenticated_is_false(doc: Any) -> Tuple[bool, str]:
    values = [v for k, v in _iter_kv(doc) if _norm_key(k) == "authenticated"]
    if not values:
        return False, "no 'authenticated' key found in inspect JSON"
    if any(v is False for v in values):
        return True, ""
    return False, "'authenticated' values are %r, expected boolean false" % (values,)


def has_unauthenticated_warning(doc: Any) -> bool:
    warning_key_words = ("warn", "notice", "disclaimer", "caution", "caveat")
    warning_texts = (
        "unauthenticated", "not authenticated", "not been authenticated",
        "not verified", "unverified", "no authentication", "未认证", "不认证",
        "未经认证", "未验证",
    )
    for key, value in _iter_kv(doc):
        nk = _norm_key(key)
        if any(word in nk for word in warning_key_words) and value:
            return True
        if isinstance(value, str):
            lowered = value.lower()
            if any(text in lowered for text in warning_texts):
                return True
        if isinstance(value, list):
            for item in value:
                if isinstance(item, str) and any(t in item.lower() for t in warning_texts):
                    return True
    return False


def fast_params_match(doc: Any) -> Tuple[bool, str]:
    """Look for the fast profile values 64 MiB / 2 passes / 1 thread / 32 ROM rounds.

    Field names are not fixed by the SPEC, so prefer named fields and fall back
    to a strict multiset check over all integers in the JSON document.
    """
    found: Dict[str, List[Tuple[str, Any]]] = {
        "memory": [], "time": [], "threads": [], "rom_rounds": [],
    }
    ints: List[int] = []

    for key, value in _iter_kv(doc):
        nk = _norm_key(key)
        if isinstance(value, bool):
            continue
        if isinstance(value, int):
            ints.append(value)
            if "memory" in nk and value in (64, 64 * 1024):
                found["memory"].append((key, value))
            if nk in ("time", "t", "passes", "iterations", "pass") and value == 2:
                found["time"].append((key, value))
            if ("thread" in nk or nk in ("p", "parallelism", "lanes")) and value == 1:
                found["threads"].append((key, value))
            if "rom" in nk and value == 32:
                found["rom_rounds"].append((key, value))
        elif isinstance(value, str):
            compact = value.strip().lower().replace(" ", "")
            if "memory" in nk and compact in ("64mib", "64mb", "65536kib", "65536kibib"):
                found["memory"].append((key, value))
            if nk in ("time", "t", "passes", "iterations", "pass") and compact == "2":
                found["time"].append((key, value))
            if ("thread" in nk or nk in ("p", "parallelism", "lanes")) and compact == "1":
                found["threads"].append((key, value))
            if "rom" in nk and compact == "32":
                found["rom_rounds"].append((key, value))

    if all(found[name] for name in found):
        return True, ""

    # Fallback: the JSON schema is implementation-defined.  Require that the
    # fast-profile numbers occur somewhere; balanced (256 MiB/3/2/64) and
    # paranoid (1 GiB/4/4/128) do not satisfy this.
    have_memory = 64 in ints or 64 * 1024 in ints
    have_time = 2 in ints
    have_threads = 1 in ints
    have_rom = 32 in ints
    ok = have_memory and have_time and have_threads and have_rom
    detail = (
        "named fast parameter fields not all found (%s); integers present: %s"
        % (found, sorted(set(ints))[:60])
    )
    return ok, "" if ok else detail


def parse_json_doc(stdout: bytes) -> Tuple[Optional[Any], str]:
    text = as_text(stdout)
    try:
        return json.loads(text), ""
    except Exception as exc:  # noqa: BLE001 - report any parse problem
        return None, "%s: %s; stdout=%r" % (type(exc).__name__, exc, brief(stdout, 300))


# ---------------------------------------------------------------------------
# Test runner
# ---------------------------------------------------------------------------

class CheckFailed(Exception):
    """Raised to skip the remaining (dependent) checks of one case."""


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
    def __init__(self, exe: Path, keep: bool, timeout: float):
        self.exe = exe
        self.keep = keep
        self.timeout = timeout
        self.root = Path(tempfile.mkdtemp(prefix="argoseal-cli-tests-"))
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

    def check(self, name: str, condition: bool, detail: str = "", fatal: bool = True) -> bool:
        if condition:
            self.record("PASS", name)
            return True
        self.record("FAIL", name, detail or "condition is false")
        if fatal:
            raise CheckFailed(name)
        return False

    def skip(self, name: str, reason: str) -> None:
        self.record("SKIP", name, reason)

    # -- cases -------------------------------------------------------------

    @contextlib.contextmanager
    def case(self, name: str) -> Iterator[Path]:
        safe = re.sub(r"[^A-Za-z0-9_.-]+", "_", name).strip("_")[:60] or "case"
        directory = Path(tempfile.mkdtemp(prefix=safe + "-", dir=str(self.root)))
        previous = self.current_case
        previous_dir = self.current_dir
        self.current_case = name
        self.current_dir = directory
        try:
            yield directory
        except CheckFailed:
            pass
        except Exception as exc:  # noqa: BLE001 - harness bug or unexpected output
            self.record("FAIL", "unexpected harness exception", "%s: %s" % (type(exc).__name__, exc))
            traceback.print_exc(file=sys.stderr)
        finally:
            self.current_case = previous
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
            return Result(argv, None, as_bytes(exc.stdout), as_bytes(exc.stderr), True,
                          limit, time.monotonic() - started)
        except OSError as exc:
            return Result(argv, None, b"", str(exc).encode("utf-8", "replace"), False,
                          limit, time.monotonic() - started)

    # -- assertions --------------------------------------------------------

    def expect_rc(self, name: str, res: Result, expected: int, fatal: bool = True) -> bool:
        if res.timed_out:
            detail = "timed out after %gs (argv=%r)" % (res.timeout, res.argv[1:])
        elif res.returncode is None:
            detail = "could not launch executable: %s" % brief(res.stderr)
        elif res.returncode != expected:
            detail = ("expected exit code %d, got %d; stderr=%r"
                      % (expected, res.returncode, brief(res.stderr)))
        else:
            detail = ""
        return self.check("%s: exit code == %d" % (name, expected),
                          (not res.timed_out) and res.returncode == expected,
                          detail, fatal=fatal)

    def expect_ok(self, name: str, res: Result, fatal: bool = True) -> bool:
        return self.expect_rc(name, res, 0, fatal=fatal)

    def expect_diag(self, name: str, res: Result,
                    require_stdout_empty: bool = False, fatal: bool = True) -> bool:
        err = as_text(res.stderr).strip()
        ok = err.startswith("argoseal:")
        detail = "stderr does not start with 'argoseal:': %r" % brief(res.stderr)
        if require_stdout_empty and res.stdout:
            ok = False
            detail = ("stdout is not empty on failure: %r; stderr=%r"
                      % (brief(res.stdout), brief(res.stderr)))
        return self.check("%s: diagnostic written to stderr with 'argoseal:' prefix" % name,
                          ok, detail, fatal=fatal)

    def check_absent(self, name: str, path: Path, fatal: bool = True) -> bool:
        exists = os.path.lexists(str(path))
        return self.check("%s: target not created" % name, not exists,
                          "unexpected output exists: %s" % path, fatal=fatal)

    def check_exists(self, name: str, path: Path, fatal: bool = True) -> bool:
        return self.check("%s: file exists" % name, path.is_file(),
                          "missing file: %s" % path, fatal=fatal)

    def check_file_bytes(self, name: str, path: Path, expected: bytes,
                         fatal: bool = True) -> bool:
        if not path.is_file():
            self.record("FAIL", name, "file does not exist: %s" % path)
            if fatal:
                raise CheckFailed(name)
            return False
        actual = path.read_bytes()
        if actual == expected:
            self.record("PASS", name)
            return True
        diff = first_difference(actual, expected)
        self.record("FAIL", name,
                    "bytes differ: expected %d bytes, got %d bytes; first difference at offset %s"
                    % (len(expected), len(actual), diff))
        if fatal:
            raise CheckFailed(name)
        return False

    def expect_no_new_entries(self, name: str, before: Sequence[str],
                              after: Sequence[str], fatal: bool = True) -> bool:
        added = sorted(set(after) - set(before))
        removed = sorted(set(before) - set(after))
        return self.check(name, not added and not removed,
                          "new entries: %r; removed entries: %r" % (added[:10], removed[:10]),
                          fatal=fatal)


def temp_entries(directory: Path) -> List[str]:
    return sorted(os.listdir(str(directory)))


# ---------------------------------------------------------------------------
# Case 1: basic commands and usage errors (exit code 2)
# ---------------------------------------------------------------------------

def test_meta(r: Runner, d: Path) -> None:
    res = r.run(["--version"])
    r.expect_ok("--version", res)
    version_text = as_text(res.stdout) + as_text(res.stderr)
    r.check("--version prints a non-empty summary", bool(version_text.strip()),
            "stdout and stderr are both empty")
    r.check("--version mentions version 3.0.0", "3.0.0" in version_text,
            "output: %r" % brief(version_text), fatal=False)

    res = r.run(["--help"])
    r.expect_ok("--help", res)
    help_text = (as_text(res.stdout) + as_text(res.stderr)).lower()
    missing = [w for w in ("seal", "open", "pack", "unpack", "inspect", "selftest")
               if w not in help_text]
    r.check("--help lists all commands (seal/open/pack/unpack/inspect/selftest)",
            not missing, "missing words: %r; help=%r" % (missing, brief(help_text, 700)))

    selftest_timeout = max(r.timeout, 180.0)
    res = r.run(["selftest"], timeout=selftest_timeout)
    r.expect_ok("selftest", res)
    r.check("selftest prints a short summary",
            bool((as_text(res.stdout) + as_text(res.stderr)).strip()),
            "selftest produced no output", fatal=False)

    res = r.run(["frobnicate"])
    r.expect_rc("unknown command", res, 2)
    r.expect_diag("unknown command", res, require_stdout_empty=True, fatal=False)

    for args, label in (
        (["seal"], "seal"),
        (["open"], "open"),
        (["pack"], "pack"),
        (["unpack"], "unpack"),
        (["inspect"], "inspect"),
    ):
        r.expect_rc("missing arguments: %s" % label, r.run(args), 2)
    r.expect_rc("missing value for --passphrase-file",
                r.run(["seal", "--passphrase-file"]), 2)

    inp = d / "plain.bin"
    inp.write_bytes(build_plaintext(4096))
    pwf = write_pw(d / "passphrase.txt", PASSPHRASE)

    out = d / "unknown-option.aseal"
    res = r.run(["seal", "--profile", "fast", "--passphrase-file", pwf,
                 "--bogus", "x", inp, "-o", out])
    r.expect_rc("unknown option --bogus on seal", res, 2)
    r.check_absent("unknown option --bogus on seal", out)

    out = d / "bad-profile.aseal"
    res = r.run(["seal", "--profile", "turbo", "--passphrase-file", pwf,
                 inp, "-o", out])
    r.expect_rc("invalid --profile turbo", res, 2)
    r.check_absent("invalid --profile turbo", out)

    out = d / "force-seal.aseal"
    res = r.run(["seal", "--force", "--profile", "fast", "--passphrase-file", pwf,
                 inp, "-o", out])
    r.expect_rc("unimplemented --force on seal", res, 2)
    r.check_absent("unimplemented --force on seal", out)

    out = d / "password-option.aseal"
    res = r.run(["seal", "--password", PASSPHRASE, "--profile", "fast",
                 inp, "-o", out])
    r.expect_rc("unsupported --password option", res, 2)
    r.check_absent("unsupported --password option", out)

    # --force must not be accepted as a hidden success path on open either.
    valid = d / "valid.aseal"
    r.expect_ok("seal a valid archive for the --force-on-open probe",
                r.run(["seal", "--profile", "fast", "--passphrase-file", pwf,
                       inp, "-o", valid]))
    r.check_exists("setup: valid archive", valid)
    force_out = d / "force-open.bin"
    res = r.run(["open", "--force", "--passphrase-file", pwf, valid, "-o", force_out])
    r.expect_rc("unimplemented --force on open", res, 2)
    r.check_absent("unimplemented --force on open", force_out)


# ---------------------------------------------------------------------------
# Case 2: round trips at every chunk / record boundary (plus empty)
# ---------------------------------------------------------------------------

def test_roundtrip_sizes(r: Runner, d: Path) -> None:
    pwf = write_pw(d / "passphrase.txt", PASSPHRASE)
    sizes = [
        ("empty", 0),
        ("1B", 1),
        ("1MiB-1", CHUNK_SIZE - 1),
        ("1MiB", CHUNK_SIZE),
        ("1MiB+1", CHUNK_SIZE + 1),
        ("2MiB+777", 2 * CHUNK_SIZE + 777),
    ]
    for index, (label, size) in enumerate(sizes):
        plaintext = build_plaintext(size)
        inp = d / ("plain-%d.bin" % index)
        inp.write_bytes(plaintext)
        sealed = d / ("sealed-%d.aseal" % index)

        res = r.run(["seal", "--profile", "fast", "--passphrase-file", pwf,
                     inp, "-o", sealed])
        r.expect_ok("seal %s" % label, res)
        r.check_exists("seal %s" % label, sealed)
        expected_size = expected_ciphertext_size(size)
        actual_size = sealed.stat().st_size
        r.check("seal %s: ciphertext length equals SPEC framing (%d bytes)" % (label, expected_size),
                actual_size == expected_size,
                "expected %d bytes, got %d bytes" % (expected_size, actual_size))

        opened = d / ("opened-%d.bin" % index)
        res = r.run(["open", "--passphrase-file", pwf, sealed, "-o", opened])
        r.expect_ok("open %s" % label, res)
        r.check_file_bytes("open %s: plaintext byte-for-byte identical to input" % label,
                           opened, plaintext)


# ---------------------------------------------------------------------------
# Case 3: authentication / format failures leave no output
# ---------------------------------------------------------------------------

def test_crypto_failures(r: Runner, d: Path) -> None:
    pwf = write_pw(d / "passphrase.txt", PASSPHRASE)
    wrongf = write_pw(d / "wrong-passphrase.txt", WRONG_PASSPHRASE)
    data = build_plaintext(CHUNK_SIZE + 4096)
    inp = d / "plain.bin"
    inp.write_bytes(data)
    arc = d / "archive.aseal"
    r.expect_ok("seal 1 MiB+4096 sample",
                r.run(["seal", "--profile", "fast", "--passphrase-file", pwf,
                       inp, "-o", arc]))
    r.check_exists("setup: archive", arc)
    original = arc.read_bytes()
    r.check("seal: ciphertext does not contain the plaintext marker",
            PLAINTEXT_MARKER not in original, "plaintext marker found in ciphertext")
    r.check("seal: ciphertext does not contain the passphrase",
            PASSPHRASE.encode("utf-8") not in original, "passphrase found in ciphertext")

    discard = d / "discard.bin"

    # --- wrong passphrase -> 3, no output, unified authentication message
    res = r.run(["open", "--passphrase-file", wrongf, arc, "-o", discard])
    r.expect_rc("open with wrong passphrase", res, 3)
    r.check_absent("open with wrong passphrase", discard)
    r.expect_diag("open with wrong passphrase", res, fatal=False)
    wrong_err = res.stderr.strip()
    r.check("wrong-passphrase stdout is empty", res.stdout == b"",
            "stdout=%r" % brief(res.stdout), fatal=False)
    r.check("wrong-passphrase diagnostics do not leak passphrase or plaintext",
            all(token not in res.stderr for token in
                (PASSPHRASE.encode(), WRONG_PASSPHRASE.encode(), PLAINTEXT_MARKER)),
            "stderr=%r" % brief(res.stderr))

    # --- tamper one byte inside the first data record's ciphertext -> 3
    tamper_at = HEADER_SIZE + 8 + 10
    tampered = bytearray(original)
    tampered[tamper_at] ^= 0x01
    arc.write_bytes(bytes(tampered))
    try:
        res2 = r.run(["open", "--passphrase-file", pwf, arc, "-o", discard])
    finally:
        arc.write_bytes(original)
    r.expect_rc("open tampered data ciphertext", res2, 3)
    r.check_absent("open tampered data ciphertext", discard)
    tamper_err = res2.stderr.strip()
    r.check("wrong passphrase and tampered data share the same authentication diagnostic",
            bool(wrong_err) and wrong_err == tamper_err,
            "wrong-password stderr=%r; tampered-data stderr=%r"
            % (brief(wrong_err), brief(tamper_err)))

    # --- truncated ciphertext (drop the final Footer byte) -> 4
    trunc = d / "truncated.aseal"
    trunc.write_bytes(original[:-1])
    out_trunc = d / "out-truncated.bin"
    res = r.run(["open", "--passphrase-file", pwf, trunc, "-o", out_trunc])
    r.expect_rc("open ciphertext truncated by one byte", res, 4)
    r.check_absent("open ciphertext truncated by one byte", out_trunc)
    r.expect_diag("open ciphertext truncated by one byte", res, fatal=False)

    # --- one trailing byte after the Footer -> 4
    trailing = d / "trailing.aseal"
    trailing.write_bytes(original + b"\x00")
    out_trailing = d / "out-trailing.bin"
    res = r.run(["open", "--passphrase-file", pwf, trailing, "-o", out_trailing])
    r.expect_rc("open ciphertext with one trailing byte", res, 4)
    r.check_absent("open ciphertext with one trailing byte", out_trailing)
    r.expect_diag("open ciphertext with one trailing byte", res, fatal=False)

    # --- bad magic -> 4
    bad_magic = d / "bad-magic.aseal"
    bad_magic.write_bytes(b"X" + original[1:])
    out_magic = d / "out-bad-magic.bin"
    res = r.run(["open", "--passphrase-file", pwf, bad_magic, "-o", out_magic])
    r.expect_rc("open ciphertext with bad magic", res, 4)
    r.check_absent("open ciphertext with bad magic", out_magic)
    r.expect_diag("open ciphertext with bad magic", res, fatal=False)


# ---------------------------------------------------------------------------
# Case 4: never overwrite, clean staging, I/O error 5
# ---------------------------------------------------------------------------

def test_existing_and_cleanup(r: Runner, d: Path) -> None:
    pwf = write_pw(d / "passphrase.txt", PASSPHRASE)
    inp = d / "plain.bin"
    data = build_plaintext(4096)
    inp.write_bytes(data)
    arc = d / "archive.aseal"
    r.expect_ok("setup: seal", r.run(["seal", "--profile", "fast",
                                      "--passphrase-file", pwf, inp, "-o", arc]))
    r.check_exists("setup: sealed archive", arc)

    # --- seal refuses an existing output file
    existing = d / "existing-seal.out"
    sentinel = b"EXISTING-SEAL-SENTINEL\n"
    existing.write_bytes(sentinel)
    before = temp_entries(d)
    res = r.run(["seal", "--profile", "fast", "--passphrase-file", pwf,
                 inp, "-o", existing])
    r.expect_rc("seal refuses existing output", res, 6)
    r.check_file_bytes("seal refuses existing output: original bytes unchanged",
                       existing, sentinel)
    r.expect_no_new_entries("seal refuses existing output: no staging leftovers",
                            before, temp_entries(d))

    # --- open refuses an existing output file
    existing_open = d / "existing-open.out"
    sentinel_open = b"EXISTING-OPEN-SENTINEL\n"
    existing_open.write_bytes(sentinel_open)
    before = temp_entries(d)
    res = r.run(["open", "--passphrase-file", pwf, arc, "-o", existing_open])
    r.expect_rc("open refuses existing output", res, 6)
    r.check_file_bytes("open refuses existing output: original bytes unchanged",
                       existing_open, sentinel_open)
    r.expect_no_new_entries("open refuses existing output: no staging leftovers",
                            before, temp_entries(d))

    # --- pack setup and refusal of existing output
    src = d / "source"
    src.mkdir()
    (src / "a.txt").write_bytes(b"pack source content\n")
    (src / "sub").mkdir()
    (src / "sub" / "b.bin").write_bytes(os.urandom(1000))
    packed = d / "packed.aseal"
    r.expect_ok("setup: pack", r.run(["pack", "--profile", "fast",
                                      "--passphrase-file", pwf, src, "-o", packed]))
    r.check_exists("setup: packed archive", packed)
    existing_pack = d / "existing-pack.out"
    sentinel_pack = b"EXISTING-PACK-SENTINEL\n"
    existing_pack.write_bytes(sentinel_pack)
    before = temp_entries(d)
    res = r.run(["pack", "--profile", "fast", "--passphrase-file", pwf,
                 src, "-o", existing_pack])
    r.expect_rc("pack refuses existing output", res, 6)
    r.check_file_bytes("pack refuses existing output: original bytes unchanged",
                       existing_pack, sentinel_pack)
    r.expect_no_new_entries("pack refuses existing output: no staging leftovers",
                            before, temp_entries(d))

    # --- unpack refuses an existing directory and leaves it untouched
    target = d / "existing-dir"
    target.mkdir()
    (target / "keep.txt").write_bytes(b"KEEP-DIR-SENTINEL\n")
    (target / "sub").mkdir()
    (target / "sub" / "nested.txt").write_bytes(b"nested sentinel\n")
    snap = snapshot_tree(target)
    before = temp_entries(d)
    res = r.run(["unpack", "--passphrase-file", pwf, packed, "-o", target])
    r.expect_rc("unpack refuses existing target directory", res, 6)
    r.check("unpack refuses existing target directory: contents unchanged",
            snapshot_tree(target) == snap,
            "directory tree changed: before=%r after=%r"
            % (brief(snap, 300), brief(snapshot_tree(target), 300)))
    r.expect_no_new_entries("unpack refuses existing target directory: no staging leftovers",
                            before, temp_entries(d))

    # --- missing input -> 5, no output, no staging residue
    before = temp_entries(d)
    missing = d / "no-such-input.bin"
    new_out = d / "should-not-exist.aseal"
    res = r.run(["seal", "--profile", "fast", "--passphrase-file", pwf,
                 missing, "-o", new_out])
    r.expect_rc("seal with missing input file", res, 5)
    r.check_absent("seal with missing input file", new_out)
    r.expect_no_new_entries("seal with missing input file: no staging leftovers",
                            before, temp_entries(d))
    r.expect_diag("seal with missing input file", res, fatal=False)

    out_missing_open = d / "no-open-out.bin"
    res = r.run(["open", "--passphrase-file", pwf, missing, "-o", out_missing_open])
    r.expect_rc("open with missing input file", res, 5)
    r.check_absent("open with missing input file", out_missing_open)

    # --- recursive staging scan for this case
    leftovers = find_staging_files(d)
    r.check("no %s leftovers in this case tree" % STAGING_PATTERN,
            not leftovers, "leftovers: %r" % leftovers[:10])


# ---------------------------------------------------------------------------
# Case 5: keyfile handling
# ---------------------------------------------------------------------------

def test_keyfile(r: Runner, d: Path) -> None:
    # Keyfile bytes are raw: include LF, CRLF and NUL to prove no trimming.
    key1 = b"key-one\n\r\n\x00-" + os.urandom(32)
    key2 = b"key-two\n\r\n\x00-" + os.urandom(32)
    k1 = d / "key1.bin"
    k2 = d / "key2.bin"
    k1.write_bytes(key1)
    k2.write_bytes(key2)
    empty = d / "empty.key"
    empty.write_bytes(b"")
    missing = d / "missing.key"

    pwf = write_pw(d / "passphrase.txt", PASSPHRASE)
    wrongf = write_pw(d / "wrong-passphrase.txt", WRONG_PASSPHRASE)
    data = build_plaintext(5000)
    inp = d / "plain.bin"
    inp.write_bytes(data)

    arc = d / "keyed.aseal"
    res = r.run(["seal", "--profile", "fast", "--passphrase-file", pwf,
                 "--keyfile", k1, inp, "-o", arc])
    r.expect_ok("seal with passphrase + keyfile", res)
    r.check_exists("seal with passphrase + keyfile: archive", arc)

    out = d / "opened.bin"
    res = r.run(["open", "--passphrase-file", pwf, "--keyfile", k1, arc, "-o", out])
    r.expect_ok("open with correct passphrase + keyfile", res)
    r.check_file_bytes("open with correct passphrase + keyfile: plaintext identical",
                       out, data)

    out2 = d / "wrong-key-out.bin"
    res = r.run(["open", "--passphrase-file", pwf, "--keyfile", k2, arc, "-o", out2])
    r.expect_rc("open with wrong keyfile", res, 3)
    r.check_absent("open with wrong keyfile", out2)

    out3 = d / "no-key-out.bin"
    res = r.run(["open", "--passphrase-file", pwf, arc, "-o", out3])
    r.expect_rc("open without the required keyfile", res, 3)
    r.check_absent("open without the required keyfile", out3)

    out4 = d / "wrong-pw-key-out.bin"
    res = r.run(["open", "--passphrase-file", wrongf, "--keyfile", k1, arc, "-o", out4])
    r.expect_rc("open with correct keyfile but wrong passphrase", res, 3)
    r.check_absent("open with correct keyfile but wrong passphrase", out4)

    out5 = d / "missing-key-out.aseal"
    res = r.run(["seal", "--profile", "fast", "--passphrase-file", pwf,
                 "--keyfile", missing, inp, "-o", out5])
    r.expect_rc("seal with nonexistent keyfile path", res, 5)
    r.check_absent("seal with nonexistent keyfile path", out5)
    r.expect_diag("seal with nonexistent keyfile path", res, fatal=False)

    out6 = d / "empty-key-out.aseal"
    res = r.run(["seal", "--profile", "fast", "--passphrase-file", pwf,
                 "--keyfile", empty, inp, "-o", out6])
    rejected = (not res.timed_out) and res.returncode not in (None, 0)
    r.check("seal with empty keyfile: rejected with non-zero exit", rejected,
            "exit=%r; stderr=%r" % (res.returncode, brief(res.stderr)))
    r.check_absent("seal with empty keyfile", out6)

    out7 = d / "empty-key-open.bin"
    res = r.run(["open", "--passphrase-file", pwf, "--keyfile", empty,
                 arc, "-o", out7])
    rejected = (not res.timed_out) and res.returncode not in (None, 0)
    r.check("open with empty keyfile: rejected with non-zero exit", rejected,
            "exit=%r; stderr=%r" % (res.returncode, brief(res.stderr)))
    r.check_absent("open with empty keyfile", out7)


# ---------------------------------------------------------------------------
# Case 6: pack/unpack - tree coverage, deterministic tar, policy rejections
# ---------------------------------------------------------------------------

def test_pack_unpack(r: Runner, d: Path) -> None:
    src = d / "source"
    src.mkdir()
    long_name = "L" * 120 + ".bin"          # > 100 bytes: needs PAX path
    files: Dict[str, bytes] = {
        "alpha.txt": b"hello alpha\n" * 3,
        "empty.txt": b"",
        "nested/level2/deep.dat": os.urandom(300_000),
        "unicode/文件-é-😀.txt": "Unicode content\n".encode("utf-8"),
        "long/" + long_name: b"long name content",
        "exactly_1mib.bin": os.urandom(CHUNK_SIZE),
    }
    dirs = ["emptydir", "nested", "nested/level2", "unicode", "long"]
    for rel, content in files.items():
        p = src / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(content)
    for rel in dirs:
        (src / rel).mkdir(parents=True, exist_ok=True)

    pwf = write_pw(d / "passphrase.txt", PASSPHRASE)
    arc1 = d / "pack1.aseal"
    arc2 = d / "pack2.aseal"

    res = r.run(["pack", "--profile", "fast", "--passphrase-file", pwf, src, "-o", arc1])
    r.expect_ok("pack nested/unicode/empty/long-name tree (1st)", res)
    r.check_exists("pack 1st: archive", arc1)
    res = r.run(["pack", "--profile", "fast", "--passphrase-file", pwf, src, "-o", arc2])
    r.expect_ok("pack the same tree again (2nd)", res)
    r.check_exists("pack 2nd: archive", arc2)
    r.check("two packs of the same tree are randomized (ciphertexts differ)",
            arc1.read_bytes() != arc2.read_bytes(), "ciphertexts are identical")

    tar1 = d / "tar1.tar"
    tar2 = d / "tar2.tar"
    r.expect_ok("open kind=2 pack archive (1st)",
                r.run(["open", "--passphrase-file", pwf, arc1, "-o", tar1]))
    r.expect_ok("open kind=2 pack archive (2nd)",
                r.run(["open", "--passphrase-file", pwf, arc2, "-o", tar2]))
    t1 = tar1.read_bytes()
    t2 = tar2.read_bytes()
    r.check("two packs decrypt to byte-identical tar plaintext (deterministic)",
            t1 == t2, "tar lengths %d/%d; first difference at offset %s"
            % (len(t1), len(t2), first_difference(t1, t2)))
    r.check("decrypted pack payload is non-empty", len(t1) > 0, "empty tar")

    members = []
    try:
        with tarfile.open(str(tar1), "r:") as tf:
            members = tf.getmembers()
    except Exception as exc:  # noqa: BLE001
        r.check("decrypted pack payload is a readable tar archive", False,
                "%s: %s" % (type(exc).__name__, exc))
    else:
        r.check("decrypted pack payload is a readable tar archive", True)

    actual_names = set()
    bad_header = None
    for member in members:
        name = member.name[:-1] if (member.isdir() and member.name.endswith("/")) else member.name
        actual_names.add(name)
        common_bad = (member.uid != 0 or member.gid != 0 or member.uname != ""
                      or member.gname != "" or member.mtime != 0)
        if member.isdir():
            if common_bad or member.mode != 0o700:
                bad_header = bad_header or (
                    "dir %r: mode=%s uid=%r gid=%r uname=%r gname=%r mtime=%r"
                    % (name, oct(member.mode), member.uid, member.gid,
                       member.uname, member.gname, member.mtime))
        elif member.isfile():
            if common_bad or member.mode != 0o600:
                bad_header = bad_header or (
                    "file %r: mode=%s uid=%r gid=%r uname=%r gname=%r mtime=%r"
                    % (name, oct(member.mode), member.uid, member.gid,
                       member.uname, member.gname, member.mtime))
        else:
            bad_header = bad_header or "unexpected member type for %r" % name

    expected_names = set(files) | set(dirs)
    r.check("tar contains exactly the expected relative names (long PAX name, Unicode, empty dir/file, no './' prefix)",
            actual_names == expected_names,
            "missing=%r; unexpected=%r"
            % (sorted(expected_names - actual_names)[:8],
               sorted(actual_names - expected_names)[:8]))
    r.check("tar headers are minimal (files 0600, dirs 0700, uid=gid=0, no uname/gname, mtime=0)",
            bad_header is None, bad_header or "")

    # --- unpack into a brand-new directory
    dst = d / "unpacked"
    res = r.run(["unpack", "--passphrase-file", pwf, arc1, "-o", dst])
    r.expect_ok("unpack kind=2 archive into new directory", res)
    r.check("unpack: target is a directory", dst.is_dir(), "target directory missing")
    for rel, content in files.items():
        r.check_file_bytes("unpack file bytes identical: %s" % rel, dst / rel, content)
    missing_dirs = [rel for rel in dirs if not (dst / rel).is_dir()]
    r.check("unpack: all directories (including empty ones) are recreated",
            not missing_dirs, "missing directories: %r" % missing_dirs)
    r.check("unpack: exact expected entry set with no extras",
            set(snapshot_tree(dst) or {}) == expected_names,
            "actual=%r" % sorted((snapshot_tree(dst) or {}).keys()))

    # --- unpack refuses an existing directory, contents stay unchanged
    existing = d / "existing-unpack-dir"
    existing.mkdir()
    (existing / "keep.txt").write_bytes(b"KEEP-ME\n")
    snap = snapshot_tree(existing)
    before = temp_entries(d)
    res = r.run(["unpack", "--passphrase-file", pwf, arc1, "-o", existing])
    r.expect_rc("unpack refuses existing target directory", res, 6)
    r.check("unpack refuses existing target directory: original contents unchanged",
            snapshot_tree(existing) == snap,
            "before=%r after=%r" % (brief(snap, 300), brief(snapshot_tree(existing), 300)))
    r.expect_no_new_entries("unpack refuses existing target directory: no staging leftovers",
                            before, temp_entries(d))

    # --- pack output inside the source tree is a policy error (6)
    src_snap = snapshot_tree(src)
    inside = src / "inside.aseal"
    res = r.run(["pack", "--profile", "fast", "--passphrase-file", pwf,
                 src, "-o", inside])
    r.expect_rc("pack with -o inside the source tree", res, 6)
    r.check_absent("pack with -o inside the source tree", inside)
    r.check("pack with -o inside the source tree: source tree unchanged",
            snapshot_tree(src) == src_snap, "source tree changed")

    # --- unpack must reject a seal (kind=1) archive with 4 and create nothing
    opaque = d / "opaque.aseal"
    r.expect_ok("seal kind=1 archive for the unpack-rejection probe",
                r.run(["seal", "--profile", "fast", "--passphrase-file", pwf,
                       src / "alpha.txt", "-o", opaque]))
    r.check_exists("setup: kind=1 archive", opaque)
    before = temp_entries(d)
    opaque_target = d / "unpack-opaque"
    res = r.run(["unpack", "--passphrase-file", pwf, opaque, "-o", opaque_target])
    r.expect_rc("unpack rejects a seal (kind=1) archive", res, 4)
    r.check_absent("unpack rejects a seal (kind=1) archive", opaque_target)
    r.expect_no_new_entries("unpack rejects a seal (kind=1) archive: no staging leftovers",
                            before, temp_entries(d))

    # --- case-only colliding names: only testable on a case-sensitive directory
    case_src = d / "case-source"
    case_src.mkdir()
    upper = case_src / "Case.txt"
    lower = case_src / "case.txt"
    can_create_both = False
    try:
        upper.write_bytes(b"UPPER-CASE-CONTENT")
        lower.write_bytes(b"lower-case-content")
        names = set(os.listdir(str(case_src)))
        can_create_both = ({"Case.txt", "case.txt"} <= names
                           and upper.read_bytes() != lower.read_bytes())
    except OSError:
        can_create_both = False
    if not can_create_both:
        r.skip("pack rejects case-only colliding names (Case.txt vs case.txt)",
               "filesystem cannot create both names in one directory (case-insensitive directory); subcase skipped")
    else:
        case_out = d / "case-packed.aseal"
        res = r.run(["pack", "--profile", "fast", "--passphrase-file", pwf,
                     case_src, "-o", case_out])
        r.expect_rc("pack rejects case-only colliding names (Case.txt vs case.txt)",
                    res, 6)
        r.check_absent("pack rejects case-only colliding names", case_out)


# ---------------------------------------------------------------------------
# Case 7: inspect (unauthenticated JSON, corrupt body, bad magic)
# ---------------------------------------------------------------------------

def test_inspect(r: Runner, d: Path) -> None:
    pwf = write_pw(d / "passphrase.txt", PASSPHRASE)
    data = build_plaintext(CHUNK_SIZE + 100)
    inp = d / "plain.bin"
    inp.write_bytes(data)
    arc = d / "archive.aseal"
    r.expect_ok("setup: seal fast archive",
                r.run(["seal", "--profile", "fast", "--passphrase-file", pwf,
                       inp, "-o", arc]))
    r.check_exists("setup: archive", arc)
    original = arc.read_bytes()

    res = r.run(["inspect", "--json", arc])
    r.expect_ok("inspect --json (no credentials supplied)", res)
    doc, error = parse_json_doc(res.stdout)
    r.check("inspect --json: stdout is valid JSON", doc is not None, error)
    assert doc is not None
    ok, detail = authenticated_is_false(doc)
    r.check("inspect --json: authenticated is boolean false", ok, detail)
    r.check("inspect --json: carries an unauthenticated warning field or text",
            has_unauthenticated_warning(doc),
            "no warning-like field found; top-level keys=%r"
            % (list(doc)[:25] if isinstance(doc, dict) else type(doc).__name__))
    ok, detail = fast_params_match(doc)
    r.check("inspect --json: fast params are 64 MiB / t=2 / p=1 / rom_rounds=32",
            ok, detail)
    r.check("inspect: stdout JSON does not leak passphrase or plaintext",
            PASSPHRASE.encode() not in res.stdout
            and PLAINTEXT_MARKER not in res.stdout,
            "stdout contains passphrase or plaintext marker")

    res = r.run(["inspect", arc])
    r.expect_ok("inspect (human-readable, without --json)", res)
    r.check("inspect human-readable: prints a non-empty summary",
            bool((as_text(res.stdout) + as_text(res.stderr)).strip()),
            "inspect produced no output", fatal=False)

    # A bit flip in data ciphertext does not change structure; inspect must
    # still succeed and must still say authenticated=false.
    tampered = bytearray(original)
    tampered[HEADER_SIZE + 8 + 10] ^= 0x01
    bad_body = d / "tampered-body.aseal"
    bad_body.write_bytes(bytes(tampered))
    res = r.run(["inspect", "--json", bad_body])
    r.expect_ok("inspect --json succeeds on structurally valid archive with corrupted body ciphertext",
                res)
    doc2, error2 = parse_json_doc(res.stdout)
    if doc2 is None:
        r.check("inspect --json after body tamper: still valid JSON with authenticated=false",
                False, error2)
    else:
        ok2, detail2 = authenticated_is_false(doc2)
        r.check("inspect --json after body tamper: still valid JSON with authenticated=false",
                ok2, detail2)

    bad_magic = d / "bad-magic.aseal"
    bad_magic.write_bytes(b"X" + original[1:])
    res = r.run(["inspect", "--json", bad_magic])
    r.expect_rc("inspect --json on bad magic", res, 4)
    r.expect_diag("inspect --json on bad magic", res, fatal=False)


# ---------------------------------------------------------------------------
# Case 8: passphrase-file newline handling and whitespace preservation
# ---------------------------------------------------------------------------

def test_passphrase_files(r: Runner, d: Path) -> None:
    base = "ArgoSeal passphrase with spaces 42"
    data = build_plaintext(2000)
    inp = d / "plain.bin"
    inp.write_bytes(data)

    variants = [("LF", base + "\n"), ("CRLF", base + "\r\n"), ("none", base)]
    pw_files = {label: write_pw(d / ("pw-%s.txt" % label), content)
                for label, content in variants}
    archives: Dict[str, Path] = {}
    for label, _ in variants:
        arc = d / ("archive-%s.aseal" % label)
        res = r.run(["seal", "--profile", "fast", "--passphrase-file", pw_files[label],
                     inp, "-o", arc])
        r.expect_ok("seal with %s passphrase file" % label, res)
        r.check_exists("seal with %s passphrase file: archive" % label, arc)
        archives[label] = arc

    # Full 3x3 matrix: all three newline spellings are the same passphrase.
    for archive_label, _ in variants:
        for pw_label, _ in variants:
            out = d / ("opened-%s-with-%s.bin" % (archive_label, pw_label))
            res = r.run(["open", "--passphrase-file", pw_files[pw_label],
                         archives[archive_label], "-o", out])
            r.expect_ok("open archive<%s> with %s passphrase file"
                        % (archive_label, pw_label), res)
            r.check_file_bytes("open archive<%s> with %s passphrase file: plaintext identical"
                               % (archive_label, pw_label), out, data)

    # --- leading/trailing spaces are NOT trimmed
    spaced = "  spaced passphrase with edge blanks  "
    stripped = spaced.strip()
    spaced_file = write_pw(d / "pw-spaced-lf.txt", spaced + "\n")
    stripped_file = write_pw(d / "pw-stripped-lf.txt", stripped + "\n")
    spaced_arc = d / "spaced.aseal"
    res = r.run(["seal", "--profile", "fast", "--passphrase-file", spaced_file,
                 inp, "-o", spaced_arc])
    r.expect_ok("seal with passphrase having leading/trailing spaces", res)
    r.check_exists("seal with spaced passphrase: archive", spaced_arc)
    out = d / "spaced-open.bin"
    res = r.run(["open", "--passphrase-file", spaced_file, spaced_arc, "-o", out])
    r.expect_ok("open with the same spaced passphrase", res)
    r.check_file_bytes("spaced passphrase roundtrip: plaintext identical", out, data)
    out_stripped = d / "stripped-open.bin"
    res = r.run(["open", "--passphrase-file", stripped_file, spaced_arc, "-o", out_stripped])
    r.expect_rc("open with whitespace-stripped passphrase fails (whitespace preserved)", res, 3)
    r.check_absent("open with whitespace-stripped passphrase fails (whitespace preserved)",
                   out_stripped)

    # --- exactly one trailing LF is removed: "base\n\n" != "base\n"
    pw_two = write_pw(d / "pw-two-lf.txt", base + "\n\n")
    pw_one = write_pw(d / "pw-one-lf.txt", base + "\n")
    two_arc = d / "two-lf.aseal"
    res = r.run(["seal", "--profile", "fast", "--passphrase-file", pw_two,
                 inp, "-o", two_arc])
    r.expect_ok("seal with passphrase file ending in two LFs", res)
    r.check_exists("seal with two-LF passphrase: archive", two_arc)
    out = d / "two-lf-open.bin"
    res = r.run(["open", "--passphrase-file", pw_two, two_arc, "-o", out])
    r.expect_ok("open with the same two-LF file (exactly one LF stripped)", res)
    r.check_file_bytes("two-LF passphrase roundtrip: plaintext identical", out, data)
    out_one = d / "one-lf-open.bin"
    res = r.run(["open", "--passphrase-file", pw_one, two_arc, "-o", out_one])
    r.expect_rc("one-LF file is a different passphrase (exactly one LF stripped)", res, 3)
    r.check_absent("one-LF file is a different passphrase (exactly one LF stripped)", out_one)

    # --- empty passphrase file is a usage error (2) for seal and open
    empty = write_pw(d / "pw-empty.txt", "")
    out_empty = d / "empty-pw.aseal"
    res = r.run(["seal", "--profile", "fast", "--passphrase-file", empty,
                 inp, "-o", out_empty])
    r.expect_rc("seal with empty passphrase file", res, 2)
    r.check_absent("seal with empty passphrase file", out_empty)
    out_empty_open = d / "empty-pw-open.bin"
    res = r.run(["open", "--passphrase-file", empty, archives["LF"], "-o", out_empty_open])
    r.expect_rc("open with empty passphrase file", res, 2)
    r.check_absent("open with empty passphrase file", out_empty_open)


# ---------------------------------------------------------------------------
# Case 9: argument order, --flag=value, fast profile recorded in inspect JSON
# ---------------------------------------------------------------------------

def test_argument_order(r: Runner, d: Path) -> None:
    pwf = write_pw(d / "passphrase.txt", PASSPHRASE)
    data = build_plaintext(4096)
    inp = d / "plain.bin"
    inp.write_bytes(data)

    out1 = d / "ordered-1.aseal"
    res = r.run(["seal", "--profile", "fast", "--passphrase-file", pwf,
                 inp, "-o", out1])
    r.expect_ok("seal INPUT -o OUTPUT (positional before -o)", res)
    r.check_exists("seal INPUT -o OUTPUT: archive", out1)

    out2 = d / "ordered-2.aseal"
    res = r.run(["seal", "-o", out2, "--profile", "fast", inp,
                 "--passphrase-file", pwf])
    r.expect_ok("seal -o OUTPUT INPUT (option before positional; options after positional)",
                res)
    r.check_exists("seal -o OUTPUT INPUT: archive", out2)

    out3 = d / "ordered-3.aseal"
    res = r.run(["seal", "--profile=fast", "--passphrase-file=" + str(pwf),
                 "-o", out3, inp])
    r.expect_ok("seal with --flag=value forms", res)
    r.check_exists("seal with --flag=value forms: archive", out3)

    for index, arc in enumerate((out1, out2, out3), start=1):
        opened = d / ("opened-%d.bin" % index)
        res = r.run(["open", "--passphrase-file", pwf, "-o", opened, arc])
        r.expect_ok("open archive from argument-order variant %d" % index, res)
        r.check_file_bytes("open archive from argument-order variant %d: plaintext identical"
                           % index, opened, data)

    res = r.run(["inspect", "--json", out1])
    r.expect_ok("inspect ordered archive --json", res)
    doc, error = parse_json_doc(res.stdout)
    r.check("inspect ordered archive: stdout is valid JSON", doc is not None, error)
    assert doc is not None
    ok, detail = fast_params_match(doc)
    r.check("--profile fast is recorded as 64 MiB / t=2 / p=1 / rom_rounds=32",
            ok, detail)


# ---------------------------------------------------------------------------
# Final global staging scan
# ---------------------------------------------------------------------------

def test_global_staging(r: Runner, d: Path) -> None:
    leftovers = find_staging_files(r.root)
    r.check("global: no %s staging leftovers anywhere in the test temp tree"
            % STAGING_PATTERN, not leftovers, "leftovers: %r" % leftovers[:10])


CASES = [
    ("01-meta-and-usage-errors", test_meta),
    ("02-roundtrip-sizes", test_roundtrip_sizes),
    ("03-crypto-failures", test_crypto_failures),
    ("04-existing-and-cleanup", test_existing_and_cleanup),
    ("05-keyfile", test_keyfile),
    ("06-pack-unpack", test_pack_unpack),
    ("07-inspect", test_inspect),
    ("08-passphrase-files", test_passphrase_files),
    ("09-argument-order-fast-profile", test_argument_order),
]
GLOBAL_CASE = "99-global-staging-scan"


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    default_exe = Path(__file__).resolve().parent.parent / "dist" / "argoseal.exe"
    parser = argparse.ArgumentParser(
        description="Independent black-box CLI tests for ArgoSeal v1.0 (SPEC.md).",
    )
    parser.add_argument("--exe", default=str(default_exe),
                        help="path to the argoseal executable (default: %(default)s)")
    parser.add_argument("--keep", action="store_true",
                        help="keep the temporary test directories for inspection")
    parser.add_argument("--timeout", type=float, default=120.0,
                        help="per-subprocess timeout in seconds (default: %(default)s)")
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
            print("  - [%s] %s: %s" % (case, name, brief(detail, 700)))
    print("RESULT: %s" % ("FAIL" if fails else ("PASS (with skips)" if skips else "PASS")))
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

    runner = Runner(exe, bool(args.keep), args.timeout)
    print("ArgoSeal CLI black-box tests (SPEC v1.0)")
    print("executable: %s" % exe)
    print("temp root : %s" % runner.root)
    print()
    started = time.monotonic()
    try:
        for case_name, func in CASES:
            with runner.case(case_name) as case_dir:
                func(runner, case_dir)
            if runner.timed_out:
                print("ABORT: a subprocess timed out; remaining cases are not run")
                break
        else:
            with runner.case(GLOBAL_CASE) as case_dir:
                test_global_staging(runner, case_dir)
    except BaseException:
        print_summary(runner, time.monotonic() - started)
        if not runner.keep:
            shutil.rmtree(str(runner.root), ignore_errors=True)
        raise

    elapsed = time.monotonic() - started
    print_summary(runner, elapsed)
    if runner.keep:
        print("Kept temporary test directory: %s" % runner.root)
    else:
        try:
            shutil.rmtree(str(runner.root))
        except OSError as exc:
            print("WARNING: could not remove temp dir %s: %s" % (runner.root, exc),
                  file=sys.stderr)
    return 1 if any(status == "FAIL" for status, _, _, _ in runner.results) else 0


if __name__ == "__main__":
    sys.exit(main())
