# Security and scope

**This repository is a research snapshot, not a certified cryptographic product.**

- No external human cryptanalysis audit has been completed.
- Cantong-X / T64-2 (suite 5) is experimental, must be explicitly enabled with `--experimental`, and must not be used for real high-value secrets.
- The stable Cantong-S (suite 4) implementation has internal and independent automated review, but no formal third-party certification.
- Known limitations include: no static forward secrecy, Vault as a single point of failure, no sender authentication, no anti-rollback/anonymous slots/threshold recovery, and compression length leakage (use `--compress none` where applicable).

For security reports, please use GitHub's **Security → Report a vulnerability** private advisory flow for this repository if available; do not open a public issue containing exploit details or secrets.

The technical claims and their evidence grades (proof / solver-certified / certificate-checked / empirical / OPEN) are documented in the preprint and `argoseal/review/` reports.
