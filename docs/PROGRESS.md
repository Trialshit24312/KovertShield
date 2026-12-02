# Progress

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
