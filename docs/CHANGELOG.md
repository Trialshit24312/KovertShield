# Changelog

## Unreleased (main, 2026-12-02)
### Security
- **Data folder:** locked to SYSTEM/Administrators. Links and files planted by other programs are removed at startup.
- **Quarantine, junk cleanup, restore and extension removal:** these now act through one verified file handle, so they can't be redirected through swapped folder links. In-use files are moved into the locked folder and deleted at restart.
- **winget:** only run from the protected `Program Files\WindowsApps` package, and only if it's Microsoft-signed.
- **ZIP inspection:** extracts into the locked folder instead of `%TEMP%`.
- **PowerShell literals:** escape typographic quotes. Registry keys containing `"` are refused for reg.exe export.
### Added
- **Network activity panel:** live connections per program, C2 matching, Block internet / Unblock (Windows Firewall).
- **New threat data:**
  - LOLDrivers malicious/vulnerable driver hashes, with a Drivers scan phase and a Guard re-check.
  - Malicious browser extension IDs, with "Block and remove".
  - abuse.ch Feodo/ThreatFox and C2IntelFeeds C2 servers, with scan and Guard checks.
  - A check that Microsoft's driver blocklist is still on.
- **Intel refresh:**
  - The intel workflow runs every 6 h.
  - The app refreshes intel in the background.
  - MalwareBazaar 48-hour export.
- **Strix workflow:** manual AI security review.
### Changed
- UI animations, faster startup, ReadyToRun publish.
