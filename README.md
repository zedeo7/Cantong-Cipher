# Cantong Cipher（参同密码）

> **A dual-plane archive-encryption research program: Vault-bound hybrid recipients, framed compression, and an experimental Even–Mansour tensor layer.**
>
> Research snapshot · 2026-12-26 · **Not peer reviewed and not externally audited.**

**Cantong Cipher** is the public name of this project (Chinese: **参同密码**). `Cantong` comes from the classical Chinese term *cantong* (“参同”): bringing different systems into one coherent whole. The name reflects the project’s two-plane design—a stable plane and an experimental tensor plane—and its combination of classical and post-quantum hybrid recipients.

GitHub repository name uses a hyphen because repository names cannot contain spaces: **`Cantong-Cipher`**.

## Start here

- **[Cantong Cipher research preprint (PDF, 13 pages)](cantong-cipher/papers/Cantong-Cipher-Preprint-2026-12-26.pdf)** · [Markdown source](cantong-cipher/papers/Cantong-Cipher-Preprint-2026-12-26.md) · [DOCX](cantong-cipher/papers/Cantong-Cipher-Preprint-2026-12-26.docx)
  - The preprint compiles the design, byte-level specification, A2-S/A2-X implementation, G3.1–G3.7 cryptanalysis, formal results, evidence grades, limitations, and roadmap.
- **[Cantong Cipher program overview](cantong-cipher/README.md)** · [Naming rationale](cantong-cipher/NAMING.md) · [Roadmap](cantong-cipher/ROADMAP.md)
- **[Reference implementation and full usage guide](argoseal/README.md)** — the ArgoSeal v3.0.0 codebase and historical evidence. Legacy code/format identifiers (`argoseal`, `ARGSEAL3`, `ARGVAULT`, `a2*`) are retained for byte-level compatibility; the public project name is now Cantong Cipher.
- **[Specification](argoseal/docs/SPEC-A2.md)** · [Examples](argoseal/examples/README.md) · [Tests and results](argoseal/test-results/README.md)

## What is in this repository?

### 7z-inspired compression prototype: `cantong` 0.1.0

A first, low-risk compression front-end is now included (2026-12-26 follow-up):

- **[Design study: Cantong 7z compression](cantong-cipher/design/CANTONG-7Z-DESIGN.md)** — what to learn from 7-Zip (LZMA2 solid blocks; optional BCJ later; no 7z container/AES/PPMd in the first cut), a v4 draft with an encrypted manifest and block-level codecs, and a UOS architecture matrix.
- **[Prototype implementation and verification](cantong-cipher/PROTOTYPE.md)** — `cantong pack/unpack` in `argoseal/cmd/cantong/` (pure Go, CGO-free; prebuilt binaries in `cantong-cipher/bin/`). A `.ctar` file is still an **A2-S suite-4 archive**: its encrypted opaque payload is `CTP1(10 B) || single xz/LZMA2 stream(deterministic tar)`. The whole tar is one solid LZMA2 stream, so the dictionary crosses the old 1 MiB frame boundaries and file boundaries.
- **[Independent prototype review](cantong-cipher/PROTOTYPE-REVIEW.md)** — no open Blocker/High/Medium after the F-01 error-precedence fix; remaining Low is weak reproducibility of the single-run benchmark, plus an Info note. Not production/audited software.

Quick usage (Vault and recipient bundle are created by the existing `argoseal` CLI):

```powershell
cantong pack   --to me.recipient.json -o docs.ctar --level 5 DIR
cantong unpack -i docs.ctar -o DIR.restored --vault me.avlt --passphrase-file pass.txt
```

On the 570-file / 9.13 MB repeated-source test corpus, `cantong` level 5 produced 705,454 B vs `a2pack --compress auto/zstd` 2,874,763 B and `deflate` 3,382,523 B; on a 1.52 MB non-repeated source tree it was 2.8% smaller than `a2pack auto` (single-run observations, not a benchmark guarantee). T64-2/Cantong-X is deliberately **not** used in this stable compression path. UOS notes: pure-Go amd64/arm64 are the primary targets; loong64 needs ABI 2.0/kernel 5.19+ (older ABI 1.0 UOS needs a different toolchain/real-machine test); mips64le is a secondary port; sw64 is not a Go architecture. No real UOS/Linux execution has been done yet.

### CTZIP P0: runnable experimental prototype

Design: [CTZIP architecture](cantong-cipher/design/CTZIP-DESIGN.md) · [compression/security boundaries](cantong-cipher/design/CTZIP-COMPRESSION.md) · [WinRAR/backend feasibility](cantong-cipher/design/CTZIP-FEASIBILITY.md). Implementation and evidence: [CTZIP P0 implementation](cantong-cipher/CTZIP-P0-IMPLEMENTATION.md) · [independent review](cantong-cipher/CTZIP-REVIEW.md) · [interop fixtures](cantong-cipher/design/CTZIP-INTEROP-NOTES.md).

**WinRAR cannot read ARGSEAL3/A2-S and has no custom decryption plugin.** The only honest way for WinRAR to directly recover plaintext is a **separate portable copy** in a standard encrypted format. The implemented two-track design:

- default native `.ctar` stays A2-S + CTP1/LZMA2 solid (X-Wing/Vault/XChaCha20-Poly1305 remain the last line of defence);
- explicit `ctzip export-portable` creates `name.portable.zip` (WinZip AES-256 AE-2) plus `name.portable.ctkey` (a 256-bit random Bridge Key + manifest wrapped with A2-S to recipients). `ctzip key-unlock --reveal` displays the 64-character hex key for WinRAR; default and `--verify-only` do not reveal it. `.portable.7z` is only a design fallback and is **not implemented**. AES ZIP has an 80-bit per-file authentication tag, plaintext names and a different threat model; **it is not equivalent to A2-S**.
- `ctzip pack/unpack` keep native `.ctar`; `ctzip extract` handles native A2-S or explicitly cross-format tar/zip/7z/RAR4/5, including WinZip AES ZIP and password-protected 7z/RAR, while rejecting ZipCrypto and mixed encrypted/plain ZIPs. It is a pure-Go, CGO-free experiment; prebuilt binaries are in `cantong-cipher/bin/`.
- **Independent verification**: full Go tests and vet pass; 22/22 fixture probes pass (including a WinRAR 6.00 CLI-generated AES ZIP, encrypted 7z/RAR5, BCJ 7z, ZipCrypto rejection); 7-Zip 21.07 can read our exported `.portable.zip`; **WinRAR 6.00 CLI `t`/`x` opened a CTZIP-exported `.portable.zip` with exit 0, recovering 9 files/9 dirs/2,315 B with all SHA-256 matching** (see [WinRAR CLI validation](cantong-cipher/design/CTZIP-WINRAR-CLI-VALIDATION.md)). WinRAR GUI/7.13+, UOS/Linux real-machine runs, fuzzing and external audit are not done. Independent review: 0 Blocker / 0 High; H-1 (7z CRC/wrong-password commit), M-1 (mixed ZIP injection), L-1/L-2 fixed. **Two Mediums remain**: 7z dictionary/KDF/memory has no full archive-level cap (M-2) and AES ZIP buffers the whole encrypted member before authentication (M-3). It is an internal experimental prototype, not a production/untrusted-archive security sandbox. `inspect` is not implemented.

### CTZIP P1: bilingual GUI and resource hardening

- **`ctzip gui`** (version `0.2.0-gui`) starts an embedded, pure-Go local Web UI on loopback with a per-session token. It has four workspaces — **Secure archive** (create `.ctar` from a folder and recipient keys), **Open & Extract** (native `.ctar` with Vault, or cross-format zip/tar/7z/RAR), **WinRAR bridge export** (folder or authenticated `.ctar` → `.portable.zip` + `.ctkey`), and **Bridge Key** (verify or explicitly reveal). The **中文 | English** switch updates labels, placeholders, help, buttons and status messages live and remembers the preference; form state is kept. No Qt/WebView/CDN/third-party UI dependency. See [GUI.md](cantong-cipher/GUI.md) and [independent GUI review](cantong-cipher/CTZIP-GUI-REVIEW.md).
- Actual first-screen renders (headless Chrome against the local server): [中文](cantong-cipher/screenshots/gui-zh.png) · [English](cantong-cipher/screenshots/gui-en.png). Only the first screen was rendered for visual validation; full DOM/modal/keyboard/clipboard interaction acceptance is still outstanding.
- Security: loopback-only listen plus Host/Origin/Sec-Fetch checks, 32-byte CSPRNG session token in constant-time comparison, strict CSP without inline script/eval/external resources, request size/field validation, action allowlist (`pack`, `extract`, `export_portable`, `unlock`), one operation at a time, path browser rejects traversal/control chars/symlinks, no shell, no key in output/default/verify-only, reveal only after explicit request and browser confirmation, key DOM cleared on hide/switch/edit/unload. The GUI requires a Vault passphrase file to avoid hanging HTTP handlers on terminal prompts. It is a local-browser UI, not a native window; the auto-open browser URL contains the session token briefly (can use `--no-open`); real-browser DOM/focus/clipboard/responsive验收 and UOS/Linux real runs are still **not done**.
- Hardening (partial): local `sevenzip` fork enforces 64 MiB/coder LZMA1/LZMA2 dictionary caps (exit 7 before allocation); AES ZIP checks each member's declared compressed size against 256 MiB (exit 7 before buffering). Residual Mediums remain: 7z PPMd/other codecs, folder aggregate memory, solid CPU and aggregate KDF work still lack archive-level hard caps; AES ZIP is still whole-member buffered and has no process/archive total memory cap. P1 review: 0 Blocker / 0 High, 2 Low. Reports: [hardening](cantong-cipher/CTZIP-HARDENING.md), [GUI review](cantong-cipher/CTZIP-GUI-REVIEW.md).

### CTZIP Windows native desktop (`0.4.0-native`)

- **Portable download**: [`CTZIP-0.4.0-windows-x64.zip`](cantong-cipher/release/CTZIP-0.4.0-windows-x64.zip) — `CTZIP.exe` (native GUI), `cli/ctzip.exe` (CLI), `QUICKSTART.txt`, `LICENSE`, `SHA256SUMS.txt`. Windows is case-insensitive, so the CLI is in a subdirectory.
- **`CTZIP.exe`** is a single Windows x64 **GUI-subsystem** executable (PE subsystem 2, no console) using **native Win32/Walk controls**. The full CTZIP backend runs in the same process via `run()`; there is **no browser, no Edge/Chrome, no WebView2, no local HTTP server, and no `%TEMP%` browser profile**. Double-click opens four native tabs — Secure archive, Open & Extract, WinRAR bridge, Bridge Key — with native file/folder dialogs, live **中文 | English** switching (including titles/tabs/buttons/options/status), progress/busy protection, explicit confirmation before revealing a Bridge Key, read-only key field, copy button and clearing on tab/edit/clear. `--lang zh|en` sets the initial language. A custom ICO and manifest (Common Controls v6, PerMonitorV2, asInvoker) are embedded.
- **The failed previous browser wrapper has been removed** from the desktop path: it launched Edge/Chrome `--app` with a `%TEMP%` profile and produced `Access is denied` for the user. The desktop entry no longer imports HTTP/browser/temp-profile code. The HTML `ctzip gui` mode remains only for CLI/UOS/Linux/optional use.
- **Verification**: untagged + tagged Go tests/vet pass; PE subsystem/resources/reproducible rebuilds/distribution ZIP hashes checked; independent review [CTZIP-NATIVE-REVIEW.md](cantong-cipher/CTZIP-NATIVE-REVIEW.md) — **0 Blocker / 0 High / 0 Medium**, no open product-security Low after the CLI build-id drift was fixed; one process/coverage note remains. Lead's root CUA run opened the final `CTZIP.exe` (1026×860 native window), switched it to English (title, all four tabs and visible controls changed while fields were preserved), closed it via the title-bar close button and confirmed no CTZIP process remained. Actual native screenshots: [中文](cantong-cipher/screenshots/native-zh.png) · [English](cantong-cipher/screenshots/native-en.png). **Not yet done**: manually clicking every file dialog/confirmation/clipboard/long-operation-close path, code signing (SmartScreen may warn), installer/auto-update/tray/file association/single instance/language persistence, UOS/Linux real runs. UOS/Linux still use `ctzip gui`. See [DESKTOP.md](cantong-cipher/DESKTOP.md); the old [CTZIP-DESKTOP-REVIEW.md](cantong-cipher/CTZIP-DESKTOP-REVIEW.md) is retained only as history for the removed browser wrapper.

### Cantong-S (stable plane; suite 4)

- A local **Vault** unlocks an X-Wing identity seed once with Argon2id; the seed is wrapped with XChaCha20-Poly1305.
- Each archive has an independent random 256-bit Archive Key (AK), wrapped for 1–256 recipients using **X-Wing** (X25519 + ML-KEM-768; fixed vendored implementation).
- Payloads use the T1 frame format: 1 MiB chunks, raw/DEFLATE/zstd selection, strict single-member decoding, and XChaCha20-Poly1305 with header/chain-bound AAD and an authenticated Footer. `a2pack/a2unpack` add deterministic tar + extraction safety rules.
- Implemented in Go (module `argoseal`, v3.0.0), with a CLI, KATs, negative tests, and three independent CLI test suites. **No external human audit; no static forward secrecy; Vault is a single point; compression leaks length information.**

### Cantong-X (experimental plane; suite 5)

- Same envelope as Cantong-S, with an inner **T64-2 / TEM-512 rev.1** layer: a 64-byte public permutation built from a 20-round ChaCha permutation with public constants, a three-mode AES-MDS tensor layer, and a two-key Even–Mansour wrapper.
- Requires explicit `--experimental`; rejected by stable commands and must not be used for real high-value secrets.
- **G3 is PARTIAL/OPEN, G4–G5 are not done, and T64-2 is not promoted to default.**

### Current evidence in one paragraph

`B_byte(Λ) = B_lin(Λ) = 20` is closed by a solver-certified MILP (HiGHS + OR-Tools CP-SAT, two independent solvers and independently rebuilt models). `B_bit(Λ)` is **OPEN** with `20 ≤ B_bit ≤ 32`; the code is even, so K=31 is equivalent to K≤30. G3.6 ran six parallel B_bit routes; G3.7 extended K≤30 cube coverage to **32/240** and still has no new lower bound or <32 witness. The full-space **GF(2)-linear** centralizer and invariant subspaces of C20c/P_T are closed by a 0-orbit spanning theorem. Affine/nonlinear symmetry, full-round trails, and an actual Even–Mansour reduction for fixed public P_T remain OPEN. See [G3.7](argoseal/review/G3.7_P1_S4.md) and [G3.6](argoseal/review/G3.6_REPORT.md) reports in the [preprint](cantong-cipher/papers/Cantong-Cipher-Preprint-2026-12-26.pdf).

## Repository scope and evidence curation

This is a **curated public snapshot**:

- Included: source code, vendored Go dependencies, specifications, Markdown design/review reports, KATs, tests, examples, public demo files, release binaries/ZIPs, the preprint, and small reproducibility scripts/evidence from the analysis rounds.
- Not included: ~6.6 GB of raw SAT/SMT inputs, DRUP proof files, giant console logs and rejected artifacts from `argoseal/review/g3/`. Those remain in the author's local archive; the published Markdown reports explain their generation and evidence status. Some links inside reports to those excluded large files will not resolve in this GitHub snapshot.
- No real secrets are included. `argoseal/examples/demo.avlt` and the demo archives use the **public demo passphrase** printed in the examples; they must never be reused for real data.

## Quick verification

```powershell
cd argoseal
go test -mod=vendor -count=1 ./...
go vet -mod=vendor ./...
.\dist\argoseal.exe selftest
python tests\test_a2_cli.py --exe .\dist\argoseal.exe --timeout 150
```

Requirements: Go 1.25+ (validated with Go 1.27.5) and Python 3 for the independent CLI suites. Dependency versions and reproduction details are in [argoseal/README.md](argoseal/README.md).

## License

Project code and documentation are licensed under the **Apache License 2.0** (see [LICENSE](LICENSE)). Vendored third-party dependencies retain their own licenses under `argoseal/vendor/` and their upstream modules.

**No warranty; no security certification.** The material is a research snapshot, not a production-ready cryptographic standard. See [SECURITY.md](SECURITY.md) for scope and reporting.
