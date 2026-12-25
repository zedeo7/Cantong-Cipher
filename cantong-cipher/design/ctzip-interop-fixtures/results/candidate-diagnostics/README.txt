Candidate ctzip diagnostic (manual, not part of the committed fixture manifest)
================================================================================
Question: does the remaining candidate failure on samples/aes256_winrar.zip come from
mixed AE-1/AE-2 members, or from the Info-ZIP Unicode Path extra 0x7075?

Ad-hoc ASCII-only WinRAR.exe 6.00 AES ZIP was created with the same public bridge key,
containing README.txt (AE-1) and sub/zero.txt (AE-2). Its members were classified by
verify_fixtures.py as:
  README.txt   aes256_ae1
  sub/zero.txt aes256_ae2
  overall      aes256_ae_mixed; no 0x7075 entries
Candidate ctzip-windows-amd64.exe SHA256 6cdfcb044922568f957666434ad2d9163ac0781102bda3c5e2490b8b68520555
extracted it successfully with --password-file (exit 0, output exists).

Conclusion for that candidate build: mixed AE-1/AE-2 per member is accepted. The
samples/aes256_winrar.zip failure (exit 6, unsafe entry name "docs/..." not valid UTF-8)
is due to not resolving the valid Info-ZIP Unicode Path extra 0x7075 that WinRAR 6.00
writes for the GBK raw name docs/说明.txt. 7z 21.07 and the pure-Python reader in
verify_fixtures.py resolve it through the 0x7075 CRC and read all 9 files correctly.

The small ad-hoc ZIP is retained beside this note as ascii-only-winrar-mixed-ae.zip.
It is not listed in expected/manifest.json (it was a one-off diagnostic).
