# Kovert Shield — Repository Audit (December 2026)

Scope: the whole repository at commit `main` on 2026-12-02 — `src/KovertShield` (≈15,000 lines of C#, ≈2,900 lines of XAML),
`tools/` (Python intel pipeline), `intel/` (rules, notes, datasets), `.github/workflows/` (build, intel, fp-audit, strix).

Method: manual source review of every privileged code path, plus the evidence the CI already produces
(33 Windows self-tests, a weekly 40-minute false-positive audit on a clean machine, a Defender scan of our own binaries).
The AI pentest tools were evaluated: **Strix** can review a local codebase and is wired up (`.github/workflows/strix.yml`) but
needs an LLM API key that isn't configured yet, so **it has not run**. **Shannon** only attacks running web apps/APIs, so it
does not apply to a desktop app. Nothing below comes from either tool.

Legend — **Status**: *Fixed* (changed and verified by a CI self-test in this pass), *Open* (confirmed, not fixed yet).
**Confirmed** means the weakness is visible in the code; where an exploit was not actually reproduced, that is stated.

---

## 1. Architecture overview (as built)

One WPF executable (`KovertShield.exe`, .NET 8, self-contained single-file) that **runs as administrator**
(`app.manifest: requireAdministrator`) for everything: UI, scanning, real-time monitoring, remediation, updates.

| Area | Main files | What it does |
|---|---|---|
| UI shell / MVVM | `App.xaml.cs`, `MainWindow`, `ViewModels/*`, `Views/*`, `Controls/Controls.cs`, `Themes/Dark.xaml` | Dashboard, Scan, Protection, Performance, Optimizer, Vault, Research, Tools, Activity pages; tray icon; animations |
| Scan engine | `Core/Scanning/ScanEngine.cs`, `Modules/*` (13 modules) | PreScan → Update → Exclusions → Settings → Vulnerabilities → Drivers → Memory → Startup → Registry → AppTamper → ThreatHunt → FileSystem → Heuristics |
| File analysis | `FileAnalyzer.cs`, `ArchiveInspector.cs`, `Core/Security/Analysis.cs`, `Core/Native/FileTrust.cs` | PE/script/ZIP/ASAR inspection, Authenticode, Mark-of-the-Web, signal scoring with location damping |
| Real-time (Kovert Guard) | `Core/Guard/KovertGuard.cs` | FileSystemWatcher on user folders, WMI process-start trace, startup/driver/extension/network polling loops, auto-quarantine |
| Web Shield | `Core/Guard/WebShield.cs` | Hosts-file block list (~18k malicious domains) |
| Intel | `Core/Security/KovertIntel.cs`, `DataIntel.cs`, `tools/intel_build.py`, `intel/` | Rules, 1,110 notes, malware hashes, LOLDrivers, bad extensions, C2 servers; refreshed every 6 h |
| Remediation + Recovery Vault | `Core/Security/SafeOps.cs`, `RecoveryVault.cs`, `Core/Native/SecureFile.cs` | Every destructive action backs up first; undo/restore |
| Updates | `Core/AppUpdater.cs`, `build.yml` | Downloads `latest` release, SHA-256 check, swap exe, restart |
| Tuning / Optimizer | `Core/Tuning/*` | Gaming/power tweaks, junk cleanup, debloat |
| Tests | `Core/SelfTest.cs` (`--selftest`), `--fp-audit`, `--update-test`, `--screenshots` | Run in CI on Windows; there is no unit-test project |

## 2. Functionality inventory

**Working and verified in CI:** malware heuristics with an 18-sample detection corpus; known-bad hash matching; Kovert Intel rules
with exclusions; ZIP/ASAR inspection; Mark-of-the-Web origin; startup/task/service/WMI/registry persistence checks; browser tamper
checks (Discord injection, sideloaded/forced extensions, proxy, shortcuts); known-malicious extension IDs; LOLDrivers driver check;
Microsoft driver-blocklist check; C2 connection matching; Defender status/exclusion audit; Kovert Guard (files, processes, startup,
paste/Run-box ClickFix, DNS cache, Defender tamper); Web Shield; per-program firewall blocking; Recovery Vault backup/undo; in-app
updater with an end-to-end update test; intel pipeline with daily/6-hourly refresh; tray/background mode.

**Partially implemented:** Guard health reporting (component status exists but the headline ignores failures); network visibility
(IPv4 only, no history); vault (backs up and restores, but no encryption or integrity check on restore — see F-09); intel
integrity (hash-checked, not signed).

**Missing (relative to the 2.0 spec):** privilege separation (service + unelevated UI + IPC); installer / Program Files install;
code signing; signed update and intel manifests; authenticated vault encryption; unit/integration test project; structured
security event log; threat history and reports pages; IPv6 connection checks; static analysis / dependency scanning in CI.

## 3. Security findings

| ID | Severity | Status | Where | Finding |
|---|---|---|---|---|
| F-01 | Critical | Fixed | `Core/AppInfo.cs` `AppPaths` · `Core/AppUpdater.cs` `InstallAsync` | Data folder under ProgramData was writable by every user |
| F-02 | High | Fixed | `SafeOps.RemoveFileAsync`, `Optimizer.CleanAsync`, `RecoveryVault.RestoreFileAsync`, `AppTamperModule` | Quarantine/cleanup/restore followed swapped folder links |
| F-03 | High | Fixed | `Modules/VulnerabilityModule.WingetPath` | Elevated app ran `winget.exe` from a user-writable folder |
| F-04 | High | Fixed | `build.yml` publish flags · runtime | Native DLLs extracted to `%TEMP%\.net` and loaded by the elevated process |
| F-05 | High | Fixed | `ViewModels/GuardViewModel.cs` (sign-in task) | Highest-privilege sign-in task runs the exe from wherever the user saved it |
| F-06 | Medium | Fixed | `Core/Scanning/ArchiveInspector.cs` `ScanFolder` | Elevated archive extraction into the user's `%TEMP%` |
| F-07 | Medium | Fixed | `Core/Util/Shell.cs` `PowerShell.Q` | Typographic quotes could break out of PowerShell literals |
| F-08 | Medium | Fixed (live once the UPDATE_SIGNING_KEY secret is added) | `Core/AppUpdater.cs`, `Core/Security/KovertIntel.UpdateAsync` | Updates and intel are checksummed but not signed |
| F-09 | Medium | Fixed | `Core/Security/RecoveryVault.cs` | Vault uses XOR scrambling and never verifies the stored SHA-256 on restore |
| F-10 | Medium | In progress (stage 2.1 of 5 done — ADR 0001) | whole app | No privilege separation: untrusted-file parsing and UI run elevated |
| F-11 | Medium | Fixed | `Core/Guard/KovertGuard.cs` `StatusText`, watchers | "Kovert Guard is watching" even if a watcher has failed |
| F-12 | Low | Fixed | `RecoveryVault.AddRegistryKeyAsync` | `"` in a registry key name could inject reg.exe arguments |
| F-13 | Low | Fixed | `Core/Security/DataIntel.cs` `TcpTable` | Connection checks are IPv4 only |
| F-14 | Low | Open | 79 `catch { }` blocks across the code | Silent failures |
| F-15 | Info | — | `KovertIntel` rule matcher | Byte-pattern rules, no regex → no ReDoS. Hosts entries are regex-validated and `0.0.0.0`-only. External tools are launched by full System32 path. |

### F-01 · Critical · Fixed — data folder writable by all users
- **Where:** `AppPaths.Root` = `C:\ProgramData\KovertShield`; `AppUpdater.InstallAsync` stages the download in `AppPaths.Temp`.
- **Explanation:** ProgramData gives `BUILTIN\Users` *create files / create folders* on every sub-folder, so a standard user (or
  malware running as the user) could create files and links inside our folders. Concrete path to admin: the staged update name
  is predictable (`KovertShield-<version>.exe`, version published in `version.json`). Pre-creating that file keeps the attacker as
  its owner. `InstallAsync` writes, hashes, *then* moves it, and the attacker can rewrite it between the hash check and the move.
  The app then runs it as administrator, without interaction when auto-update installs from the tray. The same weakness let
  anyone pre-create logs, settings or intel files, or plant junctions in `Temp`.
- **Evidence:** `AppInfo.cs` (`AppPaths`), `AppUpdater.cs` lines ~95–135. Exploit not reproduced; ACL behaviour is standard ProgramData.
- **Fix (done):** `AppPaths.Harden()` (first `Ensure()` call). It moves aside a root folder not owned by SYSTEM/Administrators,
  deletes planted links and non-admin-owned files, sets owner Administrators, protected DACL (SYSTEM/Admins full,
  Users read). Self-test *"Data folder is locked to administrators"* checks the ACL on the CI machine.
- **Complexity:** S. **Risk:** an admin-run older version's files are kept, because their owner is Administrators.

### F-02 · High · Fixed — link-following in destructive file operations
- **Explanation:** checks and actions used the *path* separately: `IsProtectedSystemFile(path)` → copy to vault → `File.Delete(path)`.
  A user-owned folder in that path can be swapped for a junction in between. The admin process then deletes a file elsewhere,
  e.g. in Program Files, which is the classic AV arbitrary-delete-to-SYSTEM primitive. Kovert Guard auto-quarantines Critical
  files with no click, so no user interaction is needed. The same applies to junk cleanup in `%TEMP%`, writes during restore,
  and extension-folder deletion.
- **Fix (done):** new `Core/Native/SecureFile.cs`:
  - Open once (`FILE_FLAG_OPEN_REPARSE_POINT`, `DELETE` access).
  - Compare `GetFinalPathNameByHandle` with the long path; refuse if a link redirects it outside the user's own profile.
  - Back up from that handle.
  - Delete with `FileDispositionInfo`, or move in-use files with `FileRenameInfo` into the locked `pending-delete` folder and
    delete them at reboot.
  - Restore and extension removal verify the folder first.
  - Self-test *"Quarantine can't be redirected through a folder link"* builds a real junction: it is refused and the target survives.
- **Residual:** the last-resort `DeleteOnReboot` for a locked file on another drive still uses the verified path.

### F-03 · High · Fixed — winget run from `%LOCALAPPDATA%\Microsoft\WindowsApps`
- **Explanation:** that folder belongs to the user. Replacing the `winget.exe` alias with any program made Kovert Shield run it as
  administrator during every scan's outdated-app check.
- **Fix (done):** `WingetPath()` resolves the newest `Microsoft.DesktopAppInstaller_*` package under
  `C:\Program Files\WindowsApps`, requires a valid Microsoft signature, never the alias. Covered by a self-test.

### F-04 · High · Fixed (milestone 1) — native libraries extracted to a user-writable folder
- **Explanation:** the release is published with `IncludeNativeLibrariesForSelfExtract=true`. .NET extracts the WPF native DLLs
  (`wpfgfx_cor3.dll`, `PresentationNative_cor3.dll`, `D3DCompiler_47_cor3.dll`, …) to `%TEMP%\.net\KovertShield\<hash>\` and
  reuses an existing extraction. Malware running as the user can plant or replace them, and they then load into the elevated
  process. Combined with F-05 this happens silently at sign-in.
- **Evidence:** `.github/workflows/build.yml` publish arguments; documented .NET single-file behaviour
  (`DOTNET_BUNDLE_EXTRACT_BASE_DIR`). Not reproduced.
- **Fix:**
  - Short term: a custom `Main` relaunches the app with `DOTNET_BUNDLE_EXTRACT_BASE_DIR` pointing at the locked
    `ProgramData\KovertShield\Runtime` before WPF loads.
  - Proper fix: installer to Program Files with the natives beside the exe.
- **Complexity:** S (relaunch) / M (installer). **Risk:** startup changes; CI screenshots/self-test cover it.

### F-05 · High · Fixed (milestone 1) — elevated sign-in task points to a user-writable exe
- **Evidence:** `GuardViewModel` creates `schtasks /Create … /TR "<Environment.ProcessPath>" --background /SC ONLOGON /RL HIGHEST`.
  The exe is usually in Downloads or Desktop.
- **Explanation:** any program running as the user can overwrite the exe. At the next sign-in Windows runs it with highest
  privileges and no UAC prompt, which is a UAC bypass that persists across reboots.
- **Fix:** install to `C:\Program Files\Kovert Shield\` (admin-only) when "Start with Windows" is turned on, or ship a proper
  installer, and point the task and the updater at that copy. **Complexity:** M.

### F-06 · Medium · Fixed — elevated extraction into `%TEMP%`
`ArchiveInspector` extracted ZIP entries to `%TEMP%\KovertShield-archive-scan`. That folder can be pre-created as a junction, which
redirects the elevated write. Now it extracts into the locked `ProgramData\KovertShield\Temp\archive-scan`. The detection corpus
(fake-cheat ZIP) is still detected after a fix to `KnownLocations.IsSelf`.

### F-07 · Medium · Fixed — PowerShell literal escaping
PowerShell also ends single-quoted strings at the typographic quotes U+2018–U+201B (`‘ ’ ‚ ‛`). `PowerShell.Q` only doubled `'`. Inputs that reach it include registry
key names in restore scripts (HKCU is user-controlled), WMI consumer names and Defender exclusion values. All quote characters
are now doubled. The self-test runs a real injection string through PowerShell and confirms it prints as one literal line.

### F-08 · Medium · Fixed (milestone 1) — updates and intel are not signed
`version.json` (with the SHA-256) and the exe come from the same GitHub release. `intel/index.json` and its files come from the
same repo. The checksum catches corruption, not a compromised account or a tampered release asset. Downgrades are refused
(`AppUpdater.IsNewer`).
**Fix:**
- Sign the manifests with an ECDSA P-256 key. The private key lives in a GitHub secret and the public key is embedded in the app.
- Verify the signature before install or activation.
- Later, Authenticode-sign the exe (needs a certificate).
**Complexity:** M.

### F-09 · Medium · Fixed (milestone 1) — Recovery Vault integrity and encryption
`RecoveryVault.ScrambleCopyAsync` XORs with a static key. That is enough to keep AV from re-detecting quarantined files, but it
is not encryption. `VaultRecord.Sha256` is recorded but never checked in `ExtractAsync`/`RestoreFileAsync`, so a corrupted or
altered vault entry would be restored silently. (The vault is now admin-only, per F-01.)
**Fix:**
- Verify the SHA-256 before writing a restored file.
- Move to AES-256-GCM with a per-item random nonce.
- Protect the key with DPAPI (LocalMachine) or a service-held key.
- Add a manifest MAC.
**Complexity:** M.

### F-10 · Medium · Open — no privilege separation
Parsing of untrusted content (PE headers, ZIP, ASAR, browser JSON, intel JSON, Markdown notes) and the whole UI run in the
elevated process. A parser bug becomes admin code execution. Target: a Windows service (LocalSystem) for privileged actions and
real-time monitoring. The UI runs unelevated and talks to the service over a named pipe with an allow-listed command set and
caller verification. **Complexity:** L.

### F-11 · Medium · Fixed (milestone 1) — Guard status can overstate protection
`KovertGuard.StatusText` depends only on `Running`. FileSystemWatcher `Error` events are only logged. If both WMI process
watchers fail, `ProcessMode = "(unavailable)"` but the headline still says "watching". Nothing restarts a stopped WMI watcher.
**Fix:** per-component health, restart with backoff, and a headline that says what is actually active. **Complexity:** S–M.

### F-12 · Low · Fixed — reg.exe argument injection
Registry key names may contain `"`. `AddRegistryKeyAsync` now refuses them, so the fix that needs the backup is refused too.

### F-13 · Low · Fixed — IPv4-only connection table
`TcpTable` reads the `AF_INET6` table too (`MIB_TCP6ROW_OWNER_PID`). The last IPv4-only reader (`NetTable`, used by the memory scan) now uses it as well (milestone 3).

### F-14 · Low · Open — silent exception swallowing
There are 79 empty `catch { }` blocks (215 `catch` total). Many are deliberate best-effort probes, but they hide failures
(spec rule 7). **Fix:** classify each one, and log at Debug at minimum. **Complexity:** M (mechanical).

## 4. Performance

Measured so far:
- Startup work moved off the UI thread (Guard baselines, lazy intel); intel datasets load in 18 ms.
- 494 drivers hashed in 0.2 s on the CI machine.
- Full false-positive audit ≈ 34–45 min on a GitHub runner.

Open issues (not yet benchmarked; benchmarks are part of milestone 3):
- Guard runs several independent polling loops (8 s / 30 s / 60 s / 10 min) instead of one scheduler with backpressure.
- The file-event path has no bounded queue or duplicate suppression beyond per-loop sets.
- There is no hash/result cache between scans: each scan re-hashes unchanged files.
- `SystemMonitor` samples every second while visible (now paused when hidden).

## 5. Technical debt (summary — details in `TECHNICAL_DEBT.md`)

No unit-test project: all tests are self-tests inside the app binary, which also ships test code. `KovertGuard.cs` (920+ lines)
mixes engine, watchers, scoring and actions. Single process / no DI container. There are 79 empty catches. Results are not
standardized: `Finding` and `GuardEvent` overlap. `NvAPIWrapper.Net 0.8.1.101` is an old third-party wrapper; check whether it's
still needed.

## 6. Recommended architecture

See `ARCHITECTURE.md`. In short:
- **Service.** The privileged **Kovert Service** (Guard, remediation, vault, updates) runs separately from an unelevated
  **Kovert UI**, connected over named-pipe IPC with typed, allow-listed requests.
- **Libraries.** Scanning, analysis and intel move into class libraries: Kovert.Detect, Kovert.Analyze, Kovert.Intel and
  Kovert.Vault.
- **Tests.** An xUnit test project covers those libraries.

## 7. Prioritized roadmap and first milestone

See `IMPLEMENTATION_ROADMAP.md`. **Files to change first:**
- `App.xaml.cs` plus a new `Program.cs` (F-04)
- `ViewModels/GuardViewModel.cs` plus a new `Core/Installer.cs` (F-05)
- `Core/AppUpdater.cs`, `Core/Security/KovertIntel.cs`, `tools/intel_build.py`, `build.yml` (F-08)
- `Core/Security/RecoveryVault.cs` (F-09)
- `Core/Guard/KovertGuard.cs` (F-11)
- a new `tests/` xUnit project

**Recommended first milestone — "Trustworthy foundation":** F-04, F-05, F-08 (signed manifests), F-09 (verify-on-restore + AES-GCM),
F-11, and an xUnit project running in CI. The service split (F-10) is milestone 2, because it touches every feature.

## 8. Milestone 1 results (2026-12-02)

| Finding | What changed | Verified by |
|---|---|---|
| F-04 | `Program.Main` relaunches the elevated single-file app with `DOTNET_BUNDLE_EXTRACT_BASE_DIR=C:\ProgramData\KovertShield\Runtime` (admin-only) before WPF loads | Self-test: native DLLs loaded only from the locked folder |
| F-05 | "Start with Windows" installs/refreshes `C:\Program Files\Kovert Shield\KovertShield.exe` and points the task there; existing tasks are migrated | Self-test: install to Program Files |
| F-08 | `version.json` and `intel/index.json` carry ECDSA P-256 signatures; the app verifies them against a compiled-in public key; CI refuses to publish unsigned | Unit tests (good/altered/missing/foreign-key signatures); CI signing step |
| F-09 | AES-256-GCM chunked encryption bound to backup + entry name, DPAPI-wrapped master key, HKDF subkeys, SHA-256 checked before restore, HMAC-signed index; old XOR backups still restore | Unit tests (round-trip, bit flip, swap, truncation); self-test tampers a real backup and the restore is refused |
| F-11 | Per-part health every 30 s, watcher/WMI auto-restart, stalled-loop restart, headline says "only partly working" with the reason | Self-test simulates a failed watcher |
| Tests | `tests/KovertShield.Tests` (xUnit, 30 tests) runs in CI | CI |

## 9. Milestone 3 results (2026-12-07)

| Item | What changed | Verified by |
|---|---|---|
| Detection result type | `Detection` record (id, source, category, severity, score, **confidence**, evidence, **engine version**, action, time, latency) built from both `Finding` and `GuardEvent`. Confidence is Confirmed for matches (known sample, known server, Defender's verdict, LOLDrivers) and from the score otherwise. Every medium-and-up result is appended to `detections.jsonl` (2 MB, one rotation) | Unit tests; self-test reads the Guard alert back from the log with the current engine version |
| Hash/result cache | `FileCache` keys each file's SHA-256 and signature result on a `FileStamp`: size, write and change times, NTFS file ID and **USN**. A program can't put the USN back, so a swapped file is always rechecked. No change journal means no caching. Signature results expire after 7 days (revocation). The cache is saved only in the admin-only state folder | Unit tests; self-test swaps a signed copy for a changed copy of the same size with its timestamps restored: Signed → Unsigned, new hash |
| Fixed: stale signature verdicts | `FileTrust` used to remember results by path alone, so a signed file replaced at the same path stayed "trusted" until restart | Same self-test |
| Bounded queues, duplicate suppression | Guard's file queue is capped at 5,000; drops are counted and shown as a health problem. Identical alerts within 10 minutes are merged. The C2/DNS "already seen" sets are bounded (24 h, 10,000) | Unit tests; self-test: the same pasted command twice raises once, merged = 1 |
| Detection-latency metrics | Median, 95th percentile and worst time to verdict for new files (from the first file event) and new programs (from Windows' process-start time), in the service status, `guard.metrics` and the Guard page | Self-test: download verdict 2.2 s (includes the 1.5 s write-settle wait); new programs 23 ms median, 227 ms p95 on the CI runner |
| Benchmarks | Signature check + SHA-256 of 300 System32 DLLs: **26,001 ms cold, 11 ms warm** (600 cache hits) on the GitHub runner | Self-test "File cache" |
| IPv6 | See F-13 | Self-tests "Live TCP table sees IPv6 connections", "Network history" |
| Network event history | `NetworkHistory`: program → remote address:port, first/last seen, count; 30 days, 5,000 rows, IPv4 and IPv6. **Retro-hunt:** after each intel update (and every 30 min) past connections are checked against the attack-server lists, and each new match raises one alert. Shown on the Network activity card | Unit tests; self-test: a connection recorded, then its server listed: one alert, not repeated |
| Vault commit timing | Each item is written to its own journal file, flushed and decrypted again to check it before the original is deleted. The commit packs the journal into the zip. Interrupted backups are finished at the next start (service or elevated app), and journals still in use are skipped | Self-test: a transaction stopped right after deleting a file; recovery packs it, restore gives back the same bytes |

Still open from the performance notes: Guard still runs several polling loops instead of one scheduler. The result cache covers
hashes and signatures; scores are recomputed each time because they depend on the current intel.

## 10. Milestone 4 results (2026-12-08)

| Item | What changed | Verified by |
|---|---|---|
| Threat history page | New **History** page: incidents from the detection log (scan + Kovert Guard, medium and up), with search and a range of 24 h / 7 / 30 days / all. Running as the user, everything is read through the Kovert Service (`detections.list`, `audit.list`; both read-only), because the state and log folders are admin-only | Self-tests as administrator (21 detections → 20 incidents) and as a basic user through the service (40 detections, 27 audit entries → 25 incidents) |
| Incident timeline | `IncidentBuilder` joins detections that share a file path, hash or alert id within 3 days. It adds Recovery Vault backups of those files, the program's connections from the network history (flagged ones marked), and audit entries for actions on them (fixes, restores, deletions). Status: Contained / Needs review / For information | Unit tests (grouping, time gaps, order, status); self-test finds the quarantined download as one contained incident |
| Reports export | HTML (self-contained, no scripts, CSP `default-src 'none'`, prints to PDF), JSON (incidents, timelines, detections, intel sources) and CSV (one row per detection). All text comes from file names and programs an attacker controls: HTML is encoded everywhere, and CSV cells that start with `= + - @` are made inert (formula injection) | Unit tests with `<script>`/`<img onerror>` titles and `=HYPERLINK`/`=cmd|` cells; self-test writes all three from real detections |
| Intel source reliability | `IntelSources` describes each source (provides, licence, URL, reliability Curated / Community / Automated, why, expiry). A C2 match's confidence comes from its source: Feodo → Confirmed, ThreatFox → High, C2IntelFeeds → Medium. Shown on History → Intel sources and in reports | Unit tests; self-test lists live counts for all 11 sources |
| Indicator expiry | Attack servers now keep their last-seen date. A server not confirmed for 30 days stops matching, even if the local intel is out of date, so an address reassigned to someone else isn't flagged. The Intel sources view shows indicators seen this week, expiring within 7 days and expired, for servers and Web Shield sites | Unit tests; self-test checks that an expired entry never matches |

