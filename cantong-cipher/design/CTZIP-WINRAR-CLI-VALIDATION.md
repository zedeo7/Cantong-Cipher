# CTZIP portable ZIP — WinRAR 6.00 CLI validation

Date: 2026-12-26. This is an independent, synthetic-data validation of a CTZIP-exported `*.portable.zip` using the **preinstalled WinRAR 6.00 x64** on the Windows test host. WinRAR is proprietary software and is not included in this repository.

## Inputs

- CTZIP export fixture: `design/ctzip-interop-fixtures/results/candidate-export/ctzip-fixture.portable.zip`
  - SHA-256: `9719f28aa18a6f7900fd89a8617c2732d776e0ccb31c6aef7bc07a2c166f2c6d`
- Bridge Key: the public synthetic test key stored separately in `revealed-test-bridge-key.txt` in the same fixture directory (not a real secret).
- Expected payload: `design/ctzip-interop-fixtures/payload/` — 9 regular files, 9 directories, 2,315 bytes; expected hashes in `expected/`.

## Command and result

Run in a private temporary directory with a copy of the fixture ZIP:

```text
WinRAR.exe t -ibck -p<fixture-key> "<tmp>\fixture.portable.zip"
→ exit 0

WinRAR.exe x -ibck -y -o+ -ilog"<tmp>\winrar-x.log" -p<fixture-key> "<tmp>\fixture.portable.zip" "<tmp>\extracted\"
→ exit 0
```

- Extracted: **9 files, 9 directories, 2,315 bytes**.
- SHA-256 of all 9 extracted files matched the fixture payload; 0 missing, 0 mismatches.
- The temporary extraction directory was removed after verification.
- An initial invocation without a trailing destination separator / equivalent extraction options returned exit 10; retrying with the explicit destination form above and `-y -o+` succeeded. This record treats only the successful invocation as the compatibility evidence.

## Scope and limitations

- This is **WinRAR 6.00 x64 command-line** validation on Windows; it is not a GUI double-click test and not a test of WinRAR 7.13+ (the recommended minimum for security fixes).
- WinRAR 6.00 is old and has historical vulnerabilities; it must not be recommended as a secure extraction target. The test establishes interoperability with that command-line reader, not a security endorsement.
- No UOS/Linux real-machine test, no fuzzing and no external crypto audit.
- Only the explicitly exported `*.portable.zip` was tested. **WinRAR cannot open the native `.ctar` to plaintext.**
- The `.portable.zip` security model is standard WinZip AES-256 AE-2 + high-entropy Bridge Key; it is weaker than native A2-S (80-bit per-file authentication tag, plaintext filenames). See `../CTZIP-REVIEW.md` and `../CTZIP-P0-IMPLEMENTATION.md`.
