# Strix rules of engagement — Kovert Shield

Kovert Shield is a **Windows desktop security app** (C# / .NET 8 / WPF). It is not a web app: there is no server,
no HTTP API and no login. It runs **as administrator** (requireAdministrator manifest) and optionally at sign-in via
a scheduled task with highest privileges. Treat it as a local privileged program that processes untrusted input.

Do a white-box source review of `src/KovertShield` and `tools/`. Focus on:

1. **Local privilege escalation** from a standard user or a medium-integrity process running as the same user:
   - link-following (junctions, symlinks, hard links) and TOCTOU in quarantine, cleanup, restore, archive extraction,
     update staging and log/vault writes (`Core/Security/SafeOps.cs`, `Core/Native/SecureFile.cs`,
     `Core/Security/RecoveryVault.cs`, `Core/Tuning/Optimizer.cs`, `Core/Scanning/ArchiveInspector.cs`, `Core/AppUpdater.cs`);
   - writable locations the elevated process reads from or loads code from (ProgramData ACLs in `Core/AppInfo.cs`,
     single-file native library extraction, the folder the exe runs from, the sign-in scheduled task);
   - command / argument injection into PowerShell, reg.exe, schtasks.exe, netsh.exe and winget with attacker-controlled
     file names, registry key/value names, task names, WMI names and Defender exclusion values (`Core/Util/Shell.cs`).
2. **Untrusted data parsing**: scanned files (PE, ZIP, ASAR, scripts), browser Preferences JSON, intel JSON/regex rules
   (ReDoS), threat feeds, hosts-file generation (`Core/Guard/WebShield.cs`).
3. **Update and intel integrity** (`Core/AppUpdater.cs`, `Core/Security/KovertIntel.cs`, `.github/workflows/*.yml`).
4. **Detection bypasses** that let malware avoid being flagged or quarantined.

Out of scope: denial of service by filling the disk, issues that require an attacker who is already an administrator.
Do not run the app (it is Windows-only). Report each finding with file, line, a concrete exploit path and a fix.
