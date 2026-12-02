# Security model

## Assets
Admin/SYSTEM control of the PC; integrity of detection (not being blinded); user files (never destroyed — everything removable is
backed up); the update channel; the intel channel; quarantined samples.

## Trust boundaries
1. **Standard user / medium-integrity process → Kovert Shield (elevated).** The most important boundary. Anything the user can
   write is untrusted. That covers their profile, `%TEMP%`, Downloads, HKCU, the folder the exe sits in, browser profiles, and
   file and registry names.
2. **Internet → Kovert Shield.** Release assets, intel files and threat feeds come from GitHub over TLS.
3. **Scanned content → parser.** PE, ZIP, ASAR, JSON, scripts and notes are parsed (never executed) inside the elevated process
   today.

## Controls in place
- **Data folder lock-down.** `C:\ProgramData\KovertShield` is admin-only, and planted links and files are removed at startup.
- **Link-proof file operations.**
  - Quarantine, cleanup and restore act through one verified handle (`SecureFile`).
  - A path redirected outside the user's profile is refused.
  - In-use files are moved into the locked folder.
- **Refusal list.** Microsoft-signed Windows files are never removed (`SafeOps.IsProtectedSystemFile`).
- **External programs.**
  - System tools are launched by full System32 path.
  - winget comes only from the protected package folder.
  - PowerShell gets data only through `-EncodedCommand` and `PowerShell.Q` (all quote characters escaped).
- **Hosts file.** Entries are validated domains mapped to `0.0.0.0`, and a never-block list protects Windows Update, GitHub and others.
- **Updates.**
  - SHA-256 check and no downgrades.
  - CI scans every build with Defender, and an end-to-end update test runs before release.
- **Recovery Vault.** Every change can be undone.

## Known gaps (tracked in AUDIT_REPORT.md)
- F-04: native DLL extraction to `%TEMP%`.
- F-05: the sign-in task points at a user-writable exe.
- F-08: no signatures on updates or intel.
- F-09: no vault encryption or restore integrity check.
- F-10: no privilege separation.
- F-11: Guard health reporting.

## Non-goals
Kovert Shield does not replace Microsoft Defender: it never disables it and preserves its settings. It does not intercept network
traffic beyond the hosts file and per-program firewall rules the user asks for. It never executes scanned files.
