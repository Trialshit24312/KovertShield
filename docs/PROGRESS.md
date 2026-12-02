# Progress

## 2026-12-02 — Milestone 2, stage 2.2: the service watches every user
- **What the service covers.**
  - Every user profile's Downloads, Desktop, Documents, AppData (including Temp) and Startup folder, following each user's own folder settings, e.g. a OneDrive Desktop.
  - Each signed-in user's Run keys (HKU\<SID>) and browser extensions.
- **Sign-ins.** New sign-ins and new accounts are picked up every 2 minutes. Their existing startup entries become the baseline instead of being reported as new.
- **What the app keeps.** Only the paste/Run-box check, which needs the user's session.
- **CI.** The service self-test drops a test file into the user's Downloads, and the service quarantines it.

## 2026-12-02 — Milestone 2, stage 2.1: Kovert Service
- **Service.** `KovertShield.exe --service` runs as the LocalSystem service "KovertShield" (automatic start, restarts on failure).
- **Pipe.** It answers on a named pipe that refuses network access, refuses any program that isn't byte-identical Kovert Shield, and refuses non-allow-listed commands.
- **System checks.** The system half of Kovert Guard runs in the service: process starts, services, tasks, drivers, Defender, DNS and C2 connections.
- **Relay.** Alerts are relayed to the app, and fixes are requested by event id only.
- **Audit log.** Everything is recorded in `Logs/audit-*.jsonl`.
- **Lifecycle.** Install, repair and remove live on the Protection page. Updates restart the service on the new version.
- **CI.** The self-test installs the real service, talks to it, checks the refusals and the audit entry, then removes it. All 40 self-tests and 30 unit tests pass.

## 2026-12-02 — Milestone 1 "Trustworthy foundation"
Done:
- F-04: protected native-library extraction.
- F-05: Program Files install for the sign-in task.
- F-08: signed updates and intel.
- F-09: AES-GCM vault with verified restore and a signed index.
- F-11: Guard health.
- xUnit project.

CI: 30 unit tests and 38 self-tests pass. Publishing is paused until the `UPDATE_SIGNING_KEY` secret is added.

Strix: wired to OpenRouter. The first run stopped because the OpenRouter account has no credits.

## 2026-12-02 — Audit + P0 hardening pass
- Full repository audit → `AUDIT_REPORT.md` (+ architecture, security model, debt, roadmap).
- Fixed and verified by CI self-tests:
  - F-01: data-folder ACL.
  - F-02: link-proof quarantine, cleanup and restore.
  - F-03: winget path.
  - F-06: archive extraction folder.
  - F-07: PowerShell quoting.
  - F-12: reg.exe quoting.
- Strix review workflow added (`.github/workflows/strix.yml`). Not run yet, because it needs `STRIX_LLM` + `LLM_API_KEY` secrets.
- Earlier the same day:
  - Network activity panel with per-program firewall blocking.
  - LOLDrivers, malicious-extension and C2 datasets.
  - Background intel refresh, with the intel workflow running every 6 h.
