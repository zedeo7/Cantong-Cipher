"""Optional BCJ/Delta probes for CANTONG-7Z-DESIGN.md.

Requires bench.py to have created bench/work/binary.tar.  Uses only xz.exe and
the Python standard library.  These are filter demonstrations on one x86-64
machine; they are not ARM64/LoongArch measurements and not a commit to ship
BCJ or Delta in the first container.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import shutil
import statistics
import subprocess
import tarfile
import wave

import bench


def wav_like():
    p = bench.WORK / "synthetic-stereo16.wav"
    rate = 44100
    frames = 4 * 1024 * 1024 // 4
    with wave.open(str(p), "wb") as w:
        w.setnchannels(2)
        w.setsampwidth(2)
        w.setframerate(rate)
        # A deterministic bounded random walk in each channel, not real audio.
        # Adjacent samples correlate; this is the kind of input Delta targets.
        # A pure sine was tried first and was actually slightly larger with
        # Delta because LZMA already represented its repetition very well.
        state_a = 0x13579BDF
        state_b = 0x2468ACE1
        a = 16000
        b = 16000
        for block in range(0, frames, 4096):
            buf = bytearray()
            for i in range(block, min(block + 4096, frames)):
                state_a = (1103515245 * state_a + 12345) & 0x7FFFFFFF
                state_b = (1103515245 * state_b + 12345) & 0x7FFFFFFF
                a = min(32767, max(0, a + ((state_a >> 16) % 321) - 160))
                b = min(32767, max(0, b + ((state_b >> 16) % 321) - 160))
                buf += int(a).to_bytes(2, "little", signed=True)
                buf += int(b).to_bytes(2, "little", signed=True)
            w.writeframes(buf)
    tar = bench.WORK / "audio.tar"
    with tarfile.open(tar, "w", format=tarfile.GNU_FORMAT) as tf:
        ti = bench.tar_info("audio/synthetic-stereo16.wav", p.stat().st_size)
        with open(p, "rb") as f:
            tf.addfile(ti, f)
    return tar


def main():
    xz = bench.tool("xz")
    binary = bench.WORK / "binary.tar"
    if not binary.exists():
        raise SystemExit("run bench.py first")
    audio = wav_like()
    cases = {
        "x86-bcj-on-binary": {
            "input": binary,
            "encode": [xz, "-z", "-c", "-T1", "--check=crc32", "--x86",
                       "--lzma2=preset=6,dict=8MiB"],
        },
        "xz6-no-filter-on-binary": {
            "input": binary,
            "encode": [xz, "-z", "-c", "-T1", "-6", "--check=crc32"],
        },
        "delta2-on-stereo16-wav-tar": {
            "input": audio,
            "encode": [xz, "-z", "-c", "-T1", "--check=crc32",
                       "--delta=dist=2", "--lzma2=preset=6,dict=8MiB"],
        },
        "xz6-no-filter-on-stereo16-wav-tar": {
            "input": audio,
            "encode": [xz, "-z", "-c", "-T1", "-6", "--check=crc32"],
        },
    }
    results = {"purpose": "filter probe; sizes/time are local observations only", "cases": {}}
    list_evidence = []
    for name, spec in cases.items():
        out = bench.OUT / (name + ".xz")
        recovered = bench.OUT / (name + ".roundtrip")
        cruns = [bench.run_once(spec["encode"] + [str(spec["input"])], out) for _ in range(bench.RUNS)]
        druns = [bench.run_once([xz, "-d", "-c", "-T1", str(out)], recovered) for _ in range(bench.RUNS)]
        if bench.sha256_file(recovered) != bench.sha256_file(spec["input"]):
            raise RuntimeError("round-trip mismatch for " + name)
        results["cases"][name] = {
            "input_bytes": spec["input"].stat().st_size,
            "compressed_bytes": out.stat().st_size,
            "compress_wall_s_median": round(statistics.median(x["wall_s"] for x in cruns), 5),
            "decompress_wall_s_median": round(statistics.median(x["wall_s"] for x in druns), 5),
            "compress_peak_bytes": max(x["peak_working_set_bytes"] or 0 for x in cruns) or None,
            "decompress_peak_bytes": max(x["peak_working_set_bytes"] or 0 for x in druns) or None,
            "command": [Path(c).name if c.lower().endswith(".exe") else c for c in spec["encode"]],
            "roundtrip_sha256_ok": True,
        }
        if name == "xz6-no-filter-on-binary":
            p = subprocess.run([xz, "--list", "--verbose", str(out)], stdout=subprocess.PIPE,
                               stderr=subprocess.STDOUT)
            list_evidence.append(p.stdout.decode("utf-8", "replace"))
        recovered.unlink()
        out.unlink()
    (bench.BENCH / "probes-results.json").write_text(
        json.dumps(results, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    (bench.BENCH / "xz-list-binary.txt").write_text("\n".join(list_evidence), encoding="utf-8")
    print(json.dumps(results, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
