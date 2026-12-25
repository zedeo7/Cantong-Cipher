"""Small, non-cryptographic compression probe for CANTONG-7Z-DESIGN.md.

This is NOT the Cantong codec, a benchmark of encrypted archives, or a
replacement for the product benchmark in that design.  It builds deterministic
tar samples from the adjacent repository, invokes the installed xz.exe and
zstd.exe on whole streams, checks round trips, and records wall time and
Windows peak working set of each compressor/decompressor process.

Run from any directory with Python 3.9+ on Windows (ctypes memory counters are
Windows-only; other fields would still be collected on other OSes if paths are
changed to binaries on PATH):

    python cantong-cipher/design/research/bench.py

The large generated corpus and compressor outputs are placed in bench/work/
and bench/out/.  Results are bench/results.json and bench/results.csv.
"""

from __future__ import annotations

import csv
import ctypes
from ctypes import wintypes
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import statistics
import subprocess
import sys
import tarfile
import time


HERE = Path(__file__).resolve().parent
WORKSPACE = HERE.parents[2]
ARGOSEAL = WORKSPACE / "argoseal"
CANTONG = WORKSPACE / "cantong-cipher"
BENCH = HERE / "bench"
WORK = BENCH / "work"
OUT = BENCH / "out"
RUNS = 3
CHUNK = 1024 * 1024
RANDOM_SIZE = 8 * 1024 * 1024


class PMC(ctypes.Structure):
    _fields_ = [
        ("cb", wintypes.DWORD),
        ("PageFaultCount", wintypes.DWORD),
        ("PeakWorkingSetSize", ctypes.c_size_t),
        ("WorkingSetSize", ctypes.c_size_t),
        ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
        ("QuotaPagedPoolUsage", ctypes.c_size_t),
        ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
        ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
        ("PagefileUsage", ctypes.c_size_t),
        ("PeakPagefileUsage", ctypes.c_size_t),
    ]


PSAPI = ctypes.WinDLL("psapi") if os.name == "nt" else None


def peak_working_set(handle):
    if PSAPI is None:
        return None
    counters = PMC()
    counters.cb = ctypes.sizeof(PMC)
    ok = PSAPI.GetProcessMemoryInfo(
        wintypes.HANDLE(handle), ctypes.byref(counters), counters.cb
    )
    if not ok:
        return None
    return int(counters.PeakWorkingSetSize)


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            b = f.read(1024 * 1024)
            if not b:
                break
            h.update(b)
    return h.hexdigest()


def pseudo_random(size, seed=b"cantong-design-bench-v1"):
    out = bytearray()
    i = 0
    while len(out) < size:
        out += hashlib.sha256(seed + i.to_bytes(8, "big")).digest()
        i += 1
    return bytes(out[:size])


def tar_info(name, size, executable=False):
    ti = tarfile.TarInfo(name)
    ti.size = size
    ti.mtime = 0
    ti.mode = 0o755 if executable else 0o644
    ti.uid = ti.gid = 0
    ti.uname = ti.gname = ""
    ti.type = tarfile.REGTYPE
    return ti


def write_tar(path, entries):
    """entries: iterable of (archive name, bytes, executable)."""
    with tarfile.open(path, "w", format=tarfile.GNU_FORMAT) as tf:
        for name, data, executable in entries:
            tf.addfile(tar_info(name, len(data), executable), io.BytesIO(data))


def build_inputs():
    shutil.rmtree(WORK, ignore_errors=True)
    shutil.rmtree(OUT, ignore_errors=True)
    WORK.mkdir(parents=True)
    OUT.mkdir(parents=True)

    def md_files(base, prefix):
        found = []
        for p in sorted(base.rglob("*.md")):
            if "vendor" in p.parts or "_research_outputs" in p.parts:
                continue
            try:
                rel = p.relative_to(WORKSPACE).as_posix()
            except ValueError:
                continue
            if rel.startswith("cantong-cipher/design/research/") or rel == "cantong-cipher/design/CANTONG-7Z-DESIGN.md":
                continue
            found.append((prefix + "/" + rel, p.read_bytes(), False))
        return found

    text = md_files(ARGOSEAL, "text") + md_files(CANTONG, "text")
    source = []
    for p in sorted(ARGOSEAL.rglob("*.go")):
        rel = p.relative_to(ARGOSEAL).as_posix()
        source.append(("source/" + rel, p.read_bytes(), False))
    binary = []
    for name in ("argoseal.exe", "argoseal-linux-amd64"):
        p = ARGOSEAL / "dist" / name
        binary.append(("binary/" + name, p.read_bytes(), True))
    random_data = pseudo_random(RANDOM_SIZE)
    rnd = [("random/sha256-counter-8MiB.bin", random_data, False)]

    # Mixed: round-robin text/source, then both binaries, then 4 MiB of the
    # same deterministic pseudo-random stream.  It is a stress mixture, not a
    # statistically independent second sample.
    mixed = []
    for i in range(max(len(text), len(source))):
        if i < len(text):
            mixed.append(text[i])
        if i < len(source):
            mixed.append(source[i])
    mixed.extend(binary)
    mixed.append(("random/sha256-counter-4MiB.bin", random_data[:4 * 1024 * 1024], False))

    samples = {"text": text, "source": source, "binary": binary, "random": rnd, "mixed": mixed}
    manifest = {
        "purpose": "compression-only design probe; not an encrypted archive benchmark",
        "tar_format": "GNU tar, mtime=0, uid/gid=0, no directory entries",
        "samples": {},
    }
    for label, entries in samples.items():
        path = WORK / (label + ".tar")
        write_tar(path, entries)
        raw = sum(len(data) for _, data, _ in entries)
        manifest["samples"][label] = {
            "tar_bytes": path.stat().st_size,
            "sum_member_bytes": raw,
            "member_count": len(entries),
            "tar_sha256": sha256_file(path),
            "tar_padding_bytes": path.stat().st_size - raw,
            "members": [
                {"name": name, "bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}
                for name, data, _ in entries
            ],
        }
        print("built", label, path.stat().st_size, len(entries), flush=True)
    (BENCH / "corpus-manifest.json").write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    return manifest


def run_once(cmd, output_path):
    errpath = OUT / "stderr.tmp"
    start = time.perf_counter()
    with open(output_path, "wb") as out, open(errpath, "wb") as err:
        p = subprocess.Popen(cmd, stdout=out, stderr=err)
        peak = 0
        try:
            while p.poll() is None:
                current = peak_working_set(p._handle)
                if current is not None:
                    peak = max(peak, current)
                time.sleep(0.004)
            current = peak_working_set(p._handle)
            if current is not None:
                peak = max(peak, current)
        finally:
            p.wait()
    elapsed = time.perf_counter() - start
    message = errpath.read_text(encoding="utf-8", errors="replace")
    errpath.unlink(missing_ok=True)
    if p.returncode != 0:
        raise RuntimeError("command failed: %r\n%s" % (cmd, message))
    return {"wall_s": elapsed, "peak_working_set_bytes": peak or None}


def tool(name):
    p = shutil.which(name)
    if not p:
        raise SystemExit("required tool not found on PATH: " + name)
    return p


def version(cmd):
    p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    return p.stdout.decode("utf-8", "replace").strip().splitlines()[0]


def compressors():
    xz = tool("xz")
    zstd = tool("zstd")
    return {
        "xz6-crc32": {
            "argv": [xz, "-z", "-c", "-T1", "-6", "--check=crc32"],
            "decompress": [xz, "-d", "-c", "-T1"],
        },
        "xz9-crc32": {
            "argv": [xz, "-z", "-c", "-T1", "-9", "--check=crc32"],
            "decompress": [xz, "-d", "-c", "-T1"],
        },
        "zstd3": {
            "argv": [zstd, "-3", "--single-thread", "--check", "-q", "-c"],
            "decompress": [zstd, "-d", "--single-thread", "-q", "-c"],
        },
        "zstd19": {
            "argv": [zstd, "-19", "--single-thread", "--check", "-q", "-c"],
            "decompress": [zstd, "-d", "--single-thread", "-q", "-c"],
        },
    }


def chunk_sizes(path, argv):
    total = 0
    chunks = 0
    with open(path, "rb") as f:
        while True:
            block = f.read(CHUNK)
            if not block:
                break
            chunks += 1
            target = OUT / "chunk.probe"
            with open(target, "wb") as out:
                p = subprocess.run(argv, input=block, stdout=out, stderr=subprocess.PIPE)
            if p.returncode != 0:
                raise RuntimeError(p.stderr.decode("utf-8", "replace"))
            total += target.stat().st_size
    target.unlink(missing_ok=True)
    return {"chunks": chunks, "compressed_bytes_sum": total}


def main():
    manifest = build_inputs()
    comps = compressors()
    env = {
        "python": sys.version,
        "os": sys.platform,
        "xz": version([tool("xz"), "--version"]),
        "zstd": version([tool("zstd"), "--version"]),
        "repeat": RUNS,
        "timer": "time.perf_counter wall time; no CPU pinning, no warmup beyond first timed run",
        "memory": "maximum sampled PeakWorkingSetSize of the direct tool process (4 ms poll); Windows only",
        "solid_commands": {k: v["argv"] for k, v in comps.items()},
    }
    rows = []
    for label in ("text", "source", "binary", "random", "mixed"):
        src = WORK / (label + ".tar")
        original_sha = manifest["samples"][label]["tar_sha256"]
        tar_bytes = src.stat().st_size
        for name, spec in comps.items():
            out = OUT / (label + "." + name)
            compress_runs = [run_once(spec["argv"] + [str(src)], out) for _ in range(RUNS)]
            recovered = OUT / (label + "." + name + ".roundtrip")
            decompress_runs = [run_once(spec["decompress"] + [str(out)], recovered) for _ in range(RUNS)]
            if sha256_file(recovered) != original_sha:
                raise RuntimeError("round-trip hash mismatch: " + str(out))
            recovered.unlink()
            cbytes = out.stat().st_size
            row = {
                "corpus": label,
                "method": name,
                "input_tar_bytes": tar_bytes,
                "compressed_bytes": cbytes,
                "ratio_compressed_over_tar": round(cbytes / tar_bytes, 6),
                "tiny_percent": round(100.0 * (1.0 - cbytes / tar_bytes), 3),
                "compress_wall_s_median": round(statistics.median(r["wall_s"] for r in compress_runs), 5),
                "decompress_wall_s_median": round(statistics.median(r["wall_s"] for r in decompress_runs), 5),
                "compress_peak_bytes": max(r["peak_working_set_bytes"] or 0 for r in compress_runs) or None,
                "decompress_peak_bytes": max(r["peak_working_set_bytes"] or 0 for r in decompress_runs) or None,
                "roundtrip_sha256_ok": True,
                "runs": {"compress": compress_runs, "decompress": decompress_runs},
            }
            rows.append(row)
            out.unlink()
            print(
                label, name, cbytes, row["compress_wall_s_median"],
                row["decompress_wall_s_median"], row["compress_peak_bytes"],
                row["decompress_peak_bytes"], flush=True,
            )

    # Size-only proxy for independent 1 MiB frames.  It is deliberately NOT
    # recorded as actual T1/A2 performance: no A2 header, encryption, or T1
    # Frame header is present, and zstd CLI settings differ from a2pack.
    proxies = {}
    for label in ("text", "source", "binary", "random", "mixed"):
        src = WORK / (label + ".tar")
        proxies[label] = {
            "1MiB-independent-xz6-crc32": chunk_sizes(src, comps["xz6-crc32"]["argv"]),
            "1MiB-independent-zstd19": chunk_sizes(src, comps["zstd19"]["argv"]),
        }
        print("proxy", label, proxies[label], flush=True)

    report = {"environment": env, "rows": rows, "one_mib_independent_size_proxy": proxies}
    (BENCH / "results.json").write_text(
        json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    columns = [k for k in rows[0] if k not in ("runs",)]
    with open(BENCH / "results.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=columns, extrasaction="ignore")
        w.writeheader()
        w.writerows(rows)
    print("wrote", BENCH / "results.json")


if __name__ == "__main__":
    main()
