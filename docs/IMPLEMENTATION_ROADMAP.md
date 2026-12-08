# Implementation roadmap

Each milestone ships as its own set of commits, each one built and verified by CI (self-tests, screenshots, Defender self-scan),
with `docs/PROGRESS.md` updated.

## Milestone 1 — Trustworthy foundation (P0) — ✅ done 2026-12-02
1. **F-04** Protected native-library extraction (custom `Program.Main` relaunch with `DOTNET_BUNDLE_EXTRACT_BASE_DIR`) + self-test.
2. **F-05** Install to `C:\Program Files\Kovert Shield` when "Start with Windows" is on; task + updater use that copy.
3. **F-08** Signed manifests:
   - Generate an ECDSA P-256 key and add the private key as a GitHub secret.
   - CI signs `version.json`; the intel workflow signs `intel/index.json`.
   - The app verifies both with an embedded public key and refuses anything unsigned.
4. **F-09** Vault: verify SHA-256 before restore; AES-256-GCM with a per-item nonce; key protected with DPAPI (LocalMachine); manifest MAC; migration of existing entries.
5. **F-11** Guard component health + restart + honest headline.
6. `tests/Kovert.Tests` (xUnit) for scoring, intel parsing, vault crypto round-trip, manifest verification; run in CI.

## Milestone 2 — Privilege separation (P0) — ✅ done 2026-12-07
Service host, named-pipe IPC with allow-listed typed commands and caller validation. Move Guard, remediation, vault, updates into
the service. The UI runs unelevated. Untrusted-file parsing goes into a low-privilege worker.

## Milestone 3 — Detection & monitoring quality (P1) — ✅ done 2026-12-07 (results in `AUDIT_REPORT.md` §9)
- Standardized `Detection` result type with confidence and engine version.
- Hash/result cache.
- Bounded event queues with duplicate suppression.
- Detection-latency metrics.
- Benchmarks before and after.
- IPv6 connections.
- Network event history.

## Milestone 4 — Investigation & reporting (P2) — ✅ done 2026-12-08 (results in `AUDIT_REPORT.md` §10)
Threat history page, incident timeline, reports export, intel source reliability and indicator expiry in the UI.

## Milestone 5 — Public distribution (P4)
- Installer (MSIX or WiX).
- Authenticode code signing (needs a certificate).
- `SECURITY.md`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, `LICENSE` choice.
- User guide, privacy and threat-model docs.
- CodeQL and dependency scanning in CI.
