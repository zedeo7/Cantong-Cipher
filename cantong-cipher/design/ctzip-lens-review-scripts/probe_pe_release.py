"""Read-only PE/subsystem/resource and release ZIP verification for CTZIP 0.3.0."""
import hashlib
import json
import re
import struct
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent
WS = ROOT.parents[2]
BIN = WS / "cantong-cipher" / "bin"
ZIP = WS / "cantong-cipher" / "release" / "CTZIP-0.5.0-windows-x64.zip"
ICO = WS / "argoseal" / "cmd" / "ctzip" / "assets" / "ctzip.ico"
SYSO = WS / "argoseal" / "cmd" / "ctzip" / "rsrc_windows_amd64.syso"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def inspect_pe(path):
    d = path.read_bytes()
    pe = struct.unpack_from("<I", d, 0x3C)[0]
    assert d[pe:pe + 4] == b"PE\0\0"
    machine, nsec = struct.unpack_from("<HH", d, pe + 4)
    optsize = struct.unpack_from("<H", d, pe + 20)[0]
    opt = pe + 24
    magic = struct.unpack_from("<H", d, opt)[0]
    subsystem = struct.unpack_from("<H", d, opt + 68)[0]
    dd = opt + (112 if magic == 0x20B else 96)
    res_rva, res_size = struct.unpack_from("<II", d, dd + 2 * 8)
    secs = []
    sh = opt + optsize
    for i in range(nsec):
        name_raw = d[sh + i * 40:sh + i * 40 + 8].rstrip(b"\0").decode("ascii", "replace")
        vsize, va, rsize, roff = struct.unpack_from("<IIII", d, sh + i * 40 + 8)
        secs.append({"name": name_raw, "vsize": vsize, "va": va, "rsize": rsize, "roff": roff})
    res_off = None
    for s in secs:
        if s["va"] <= res_rva < s["va"] + max(s["vsize"], s["rsize"]):
            res_off = s["roff"] + (res_rva - s["va"])
    # Resource directory: number of named/id entries and child offsets.
    res_info = None
    if res_off is not None and res_size >= 16:
        named, ids = struct.unpack_from("<HH", d, res_off + 12)
        entries = []
        for i in range(named + ids):
            name_or_id, data_off = struct.unpack_from("<II", d, res_off + 16 + i * 8)
            entries.append(name_or_id & 0x7FFFFFFF)
        res_info = {"offset": res_off, "size": res_size, "top_level_named": named,
                    "top_level_ids": ids, "top_level_ids_or_names": entries}
    text = d.decode("utf-16le", "ignore") + "\n" + d.decode("latin1", "ignore")
    ico = ICO.read_bytes()
    count = struct.unpack_from("<H", ico, 4)[0]
    ico_entries = []
    pos = 6
    payloads = []
    for i in range(count):
        w, h, ncol, _, planes, bits, size, off = struct.unpack_from("<BBBBHHII", ico, pos + i * 16)
        ico_entries.append({"width": w or 256, "height": h or 256, "bpp": bits, "size": size})
        payloads.append(ico[off:off + size])
    return {
        "bytes": len(d), "sha256": sha(d), "machine": hex(machine), "optional_magic": hex(magic),
        "subsystem": subsystem, "section_count": nsec,
        "resource_dir": {"rva": res_rva, "size": res_size}, "resource_tree": res_info,
        "rsrc_section": next((s for s in secs if s["name"] == ".rsrc"), None),
        "manifest_tokens": {x: (x in text) for x in ["PerMonitorV2", "asInvoker", "longPathAware",
                                                       "Microsoft.Windows.Common-Controls", "6.0.0.0", "6595b64144ccf1df"]},
        "source_ico_frames": count, "source_ico_frame_sizes": ico_entries,
        "source_ico_png_payloads_fully_present_in_pe": sum(p in d for p in payloads),
        "source_ico_png_payloads_fully_present_in_rsrc_or_pe": sum(p in d for p in payloads),
    }


def main():
    out = {"pe": {}}
    for name in ["CTZIP.exe", "ctzip-windows-amd64.exe"]:
        out["pe"][name] = inspect_pe(BIN / name)
    out["icon_source_sha256"] = sha(ICO.read_bytes())
    out["syso_sha256"] = sha(SYSO.read_bytes())
    with zipfile.ZipFile(ZIP) as z:
        out["zip"] = {"sha256": sha(ZIP.read_bytes()), "bytes": ZIP.stat().st_size,
                      "testzip_bad_member": z.testzip(),
                      "members": [{"name": i.filename, "bytes": i.file_size,
                                    "compressed": i.compress_size, "crc32": hex(i.CRC)} for i in z.infolist()]}
        names = [i.filename for i in z.infolist()]
        out["zip"]["duplicate_names"] = len(names) - len(set(names))
        out["zip"]["unsafe_or_unwanted_names"] = [n for n in names if
            n.startswith(("/", "\\")) or ".." in n.split("/") or re.search(r"\.(log|ctkey|avlt|tmp)$|\\.ctzip-desktop|_work", n, re.I)]
        checks = {}
        for n in names:
            raw = z.read(n)
            if n == "CTZIP.exe":
                checks[n] = {"matches_bin": raw == (BIN / "CTZIP.exe").read_bytes(), "sha256": sha(raw)}
            elif n == "cli/ctzip.exe":
                checks[n] = {"matches_bin": raw == (BIN / "ctzip-windows-amd64.exe").read_bytes(), "sha256": sha(raw)}
            elif n == "SHA256SUMS.txt":
                checks[n] = {"text": raw.decode("utf-8", "replace")}
            elif n in ("QUICKSTART.txt", "LICENSE"):
                checks[n] = {"sha256": sha(raw), "bytes": len(raw)}
        out["zip"]["content_checks"] = checks
        allbytes = b"".join(z.read(n) for n in names)
        needles = {
            "fixture_bridge_key": b"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            "fixture_vault_pass": b"ctzip-interop-public-vault-passphrase-2026",
            "review_throwaway": b"review-throwaway",
            "pem_private_key": b"BEGIN PRIVATE KEY",
            "ctzip_taskkey": b".ctkey",
            "vault_ext": b".avlt",
        }
        out["zip"]["secret_marker_hits"] = {k: (v in allbytes) for k, v in needles.items()}
        # Ensure embedded SHA256SUMS agrees with member bytes (excluding itself).
        sums = z.read("SHA256SUMS.txt").decode("utf-8", "replace")
        parsed = {}
        for line in sums.splitlines():
            m = re.fullmatch(r"([0-9a-f]{64})\s+<?([^<>]+?)>?", line.strip())
            if m:
                parsed[m.group(2).replace("\\", "/")] = m.group(1)
        out["zip"]["sums_entries_match"] = {
            n: (parsed.get(n) == sha(z.read(n)) if n != "SHA256SUMS.txt" else None)
            for n in names if n != "SHA256SUMS.txt"
        }
        out["zip"]["sums_parsed_names"] = sorted(parsed)
        out["zip"]["quickstart_mentions"] = {
            "untrusted_warning_or_signature": any(x in z.read("QUICKSTART.txt").decode("utf-8", "replace")
                                                    for x in ["SmartScreen", "未签名", "unsig"]),
            "portable_downgrade": any(x in z.read("QUICKSTART.txt").decode("utf-8", "replace")
                                       for x in ["降级", "downgrad", "WinRAR", "80-bit", "80 bit"]),
        }
    print(json.dumps(out, ensure_ascii=False, indent=2))
    (ROOT / "probe_pe_release_results.json").write_text(json.dumps(out, ensure_ascii=False, indent=2), encoding="utf-8")


if __name__ == "__main__":
    main()
