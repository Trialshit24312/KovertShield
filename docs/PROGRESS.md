# Progress

## 2026-12-10 — premium: Obsidian & Gold, GPU maker drivers, game settings, false positives, footprint
- False positives (from the clean CI-runner scan):
  - `FileAnalyzer.FilterApiIndicators`: keyboard/injection API names need a matching import, or GetProcAddress in a non-Go program. Packed programs and programs with no import table keep all hits.
  - `KnownLocations.InstalledByAdmin` covers ProgramData files owned by Administrators/SYSTEM/TrustedInstaller.
  - `MemoryModule`: side-loading only for trusted hosts; managed DLLs skipped.
  - `EventLogHunt`: Windows-module 4104 events skipped; `SeverityOf` maps the Sigma level, with path context deciding medium.
  - Covered by FalsePositiveTests (8).
- `Footprint`: EcoQoS and BelowNormal priority when hidden, working-set trim, a one-file-at-a-time scan semaphore while a game is in the foreground, and `WaitForNoGameAsync` for scheduled scans (3 h). Raw input no longer uses RIDEV_INPUTSINK.
- `GpuDrivers`:
  - `tools/intel_build.py fetch_gpu_drivers` → `gpu-drivers.json`. The NVIDIA AjaxDriverService lookup was checked from a GitHub runner (621.47, 2026-12-01); the AMD product page gives 26.11.2. Intel's site answers 403, so Intel stays on Windows Update.
  - URL policy: HTTPS, maker hosts only, and redirects checked.
  - Verify: Authenticode signer NVIDIA Corporation / Advanced Micro Devices, and the FileAnalyzer score < 30 with no KnownBad/BlockedCertificate.
- `HardwareProfile`: system drive free/size, page file, RAM in use, game libraries on HDD (`GameLibraries`: Steam libraryfolders.vdf, Epic manifests, fixed folders). knowledge.json v2: 4 rules (37 in all).
- `GameSettings`:
  - `TierOf` (GPU name + VRAM); profiles for Fortnite (ini), GTA V (settings.xml), Minecraft (options.txt, existing keys only), Roblox (GlobalBasicSettings xml) and CS2 (cs2_video.txt).
  - Backups go to UserState\game-backups (last 5).
  - `Watch` polls every 30 s and offers once when a profiled game closes.
  - Covered by GamePerfTests (18).
- Look: Kovert Shield 2.0 (Kovert Navy), see `docs/DESIGN.md`: top bar with four hubs and sub-tabs instead of a sidebar; Manrope and Space Grotesk embedded (`Assets/Fonts`, OFL); new home layout. Earlier looks: Kovert Carbon (Dec 12), Obsidian & Gold with Inter (Dec 10).
- Self-test "Light footprint, GPU maker drivers, PC checks, game settings".

## 2026-12-09 — performance round 2
- `ResourceUse` (Performance page): per-app CPU (two samples 1 s apart) and private memory in the user's session; `EndAsync` = CloseMainWindow, then Kill after 1.5 s; Windows/security/anti-cheat/game processes can't be closed.
- Tweaks: power-throttling-off (desktop, Gaming), startup-delay-off, delivery-optimization-off (DODownloadMode 0), storage-sense (temp only; 08/32 = 0), recall-off (build ≥ 26100), activity-history-off.
- `GpuInfo.InboxDriver` (date 2006-06-21); power plan `Current` = plan name; `Fmt.Count` replaces "(s)" in 37 strings.
- YaraLite dense Aho-Corasick depth 4 → 3: 111 → 61 MB, matches identical on 779 files / 120 MB (memprobe). Tried a bulk regex pass for busy hex atoms: only ~15% faster and the regex timeout cut matches on 8 MB buffers, so it was dropped.

## 2026-12-09 — vault waves 8-9 in the app, Kovert Midnight look
- `tools/yara_convert.py`: ReversingLabs rules (MIT) are fetched with YARA Forge (`develop` zip, or a local clone), converted the same way; rules whose only `pe` use is `pe.entry_point` are kept (op `["ep"]`). Certificate rules become `certs.json` (serial without leading zeros, `subject contains` text decoded twice: YARA escapes, then the pe module's `\xNN`).
  - Local check: 309 RL rules, 286 convert; 0 hits from yara-x on 142,430 clean files (dotnet SDK, NuGet cache, /usr); `pe.entry_point` mapping identical to yara-x on 3,228 PE files.
- `YaraLite.PeEntryPoint`: YARA's rule (section raw pointer rounded down to min(FileAlignment, 0x200); headers map 1:1).
- `CertIntel` + `FileTrust.SignerCertificate`: signer serial + subject; `SignalKind.BlockedCertificate` (70, leaked 45) isn't discounted by a trusted signature. CI: dotnet.exe scores 0 normally, 70 with its certificate blocklisted.
- `PeImports` + `DriverModule.CapabilitiesOf`: only with `IoCreateSymbolicLink`; physical memory alone isn't enough (device drivers map their own registers). DriverStore and Microsoft drivers skipped.
- `KovertIntel.OpenData`: dated sets (`version`/`built`) use the newer of downloaded and built-in.
- Service `vault.list` filtered per user for non-elevated callers (`ScanHost.VisibleTo`).
- Theme: palette, `KovertEdge`, `Honeycomb`, `CardEdge`, `Eyebrow`; dashboard/status bar/scan layout fixes.

## 2026-12-08 — PowerShell profiles, root certificates, official releases
- `StartupModule.CheckPowerShellProfiles`: 8 locations × 4 host profiles.
  - Flagged: download + run, stealthy script behaviour (hidden or encoded), and Kovert rules, YARA, known-bad, stealer or exfil signals.
  - `init | Invoke-Expression` alone isn't flagged.
- `RootCertificates`:
  - Physical root stores are read from the registry (the user's hive when the service scans).
  - Microsoft's list comes from the AuthRoot `EncodedCtl` via crypt32 `CertCreateCTLContext`, with a managed ASN.1 fallback, plus the AuthRoot store.
  - Classified as known-bad, developer tool, security software, this PC or unknown. Removal deletes the registry key through the vault.
  - On the CI runner: 545 list entries; of 535 installed roots, only the runner's two machine-named certificates are reported.
- `ReleaseIntel` (`releases.json`): `tools/intel_build.py fetch_oss_releases` collects GitHub release asset digests for `intel/static/oss-releases.json` (10 tools, last 15 releases). Assets without a digest are hashed once and reused by asset ID.
  - An exact match adds `OfficialRelease` and scales the score ×0.15, like a trusted signature. KnownBad and Defender detections still score 100.
- New Intel sources entry: "Official open-source releases".
- CI: self-tests cover root certificates (plant, find, remove), profiles (bad flagged, prompt-tool profile not) and an official release (score 54 → 8). 157 unit tests pass.

## 2026-12-08 — Scan limits removed
- `Chunked.Windows`: 16 MB windows with 256 KB overlap and the file's 64 KB header in front (for YARA offset conditions). YARA gets the real file size (`fs` op).
  - Used for unsigned programs beyond the 8 MB head / 4 MB tail, scripts over 8 MB, `app.asar`, editor-extension JavaScript and interpreter startup payloads.
  - The same rule in several chunks counts once.
  - New `SignalKind.Inflated` for files of 64 MB or more that are at least 60% filler (T1027.001).
- **Archives:** no archive, entry or count limits; extraction keeps 2 GB of the disk free.
- **Defender:** verification covers every suspect, with a time limit that grows with size.
- **Full scan:** removable drives, `WinSxS`/`servicing` included (only the vault is skipped), every `.sys` file, all retained event logs.
- **Kovert Guard:** no size limit. A full queue, a watcher-buffer overflow or a watcher restart adds the folder to a catch-up list. Once the queue has room, files changed since then are queued; the metrics show deferred and caught-up counts.
- **Vault:**
  - The journal appends one record per line (linear, any number of files).
  - `SafeOps.RemoveFolderAsync` backs up every file in batches of 256 with one volume flush per batch before deleting through the verified handles. Processes running from the folder are stopped once.
  - Fixed: browser-extension removal backed up only the first 2,000 files, then deleted the folder.
- The content-cache key now includes the indicator strings as well as the rules.
- **CI:**
  - A padded 91 MB program and a 70 MB script are found by markers at their ends, and a 90 MB archive entry is inspected.
  - A 3,502-file extension is removed and restored with every file.
  - Guard catches up on a missed folder in 3 seconds. Removing 3,502 files went from 114 s to 8.4 s with batched flushing.
  - 153 unit tests pass.

## 2026-12-08 — Scan coverage: editor extensions, LSA protection, content cache
- New `EditorExtensionModule`. It checks each extension's JavaScript (cached per file) for:
  - invisible-Unicode runs of 32 or more characters;
  - Solana or Google Calendar command channels;
  - personal-data theft (browser passwords, wallets, Discord);
  - decoding hidden code and running it.

  Developer tokens add only a little to the score, so legitimate git and npm extensions aren't flagged. Removal goes through the vault, one file at a time, up to 3,000 files.
- `PlatformSecurity` reads LSA protection from lsass.exe's protection level, falling back to RunAsPPL/RunAsPPLBoot. A new Low finding opens Core isolation.
- Driver findings note when Memory integrity is off.
- `FileCache.Content`: content signals cached by file stamp plus analyzer, Kovert-rules and YARA version. File cache format 2. The scan log reports contents reused and read.
- CI: self-tests plant a GlassWorm-style extension (found as Critical, removed to the vault), check LSA protection and the Memory-integrity link, and confirm the content cache reuses 151/151 unchanged files with identical verdicts. 148 unit tests pass.

## 2026-12-08 — Fixes from a real Quick scan
- Three bugs found in the user's own scan are fixed: cache numbers in the saved summary, one engine stamp per scan, and SHA-256 on file detections.
- Code Integrity alerts name the blocked file; driver alerts name the vendor and say whether the driver is loaded; phase timings are in the log.
- CI: the scan self-test now checks the saved summary and the logged detection. The driver self-test checks vendor and loaded state. 140 unit tests pass.

## 2026-12-08 — Milestone 4: investigation and reporting
- **History page** (new in the sidebar):
  - Incidents built from scan and Kovert Guard detections, each with a timeline of the detections, Recovery Vault backups, the program's network connections, and the actions taken (fixes, restores).
  - Search, plus a 24 h / 7 d / 30 d / all filter.
  - Running as the user, it reads through the Kovert Service.
- **Export report…** saves HTML (prints to PDF), JSON or CSV. File names and titles are escaped, and CSV formulas are made inert.
- **Intel sources** tab: reliability, freshness and expiry for each source. C2 match confidence now follows the source's reliability, and attack servers not confirmed for 30 days no longer match.
- **CI.**
  - New self-tests: history and reports from real detections, intel sources, `detections.list`/`audit.list` through the service, and the History page as a basic user.
  - 110 unit tests and all self-tests pass.

## 2026-12-07 — Milestone 3: detection and monitoring quality
- **One result shape.** Scan findings and Kovert Guard alerts both map to `Detection`, with a confidence level (Low, Medium, High, Confirmed) and the engine and intel version. Medium and up go to `detections.jsonl` for history and reports (milestone 4).
- **File cache.** Hashes and signature results are reused while a file is provably unchanged (NTFS USN). This also fixes a real gap: signature results used to be remembered by path alone. Benchmark on the CI runner: 300 System32 DLLs in 26.0 s cold, 11 ms warm.
- **Kovert Guard queue and alerts.**
  - The file queue is capped at 5,000, and drops are counted and reported.
  - Repeats within 10 minutes are merged.
  - Time-to-verdict is measured (median, p95, worst) and shown on the Guard page.
  - The service exposes it as `guard.metrics`.
- **Network.** IPv6 everywhere. A 30-day connection history appears on the Network activity card and is available from the service as `network.history`. Retro-hunt alerts when a server listed after the fact was contacted earlier.
- **Recovery Vault.** Items are journaled, flushed and verified before anything is deleted. An interrupted backup is finished at the next start.
- **CI.**
  - 5 new self-tests; the Guard, ransomware, service and user-mode tests also check the metrics, the detection log and the new commands.
  - All self-tests and 92 unit tests pass.

## 2026-12-07 — Running as the user: the rest of the app
- **Defender switches and exclusions.** The switches and exclusion removal on the Protection page are a shared list by ID (`DefenderControls`), and the service runs them. Turning a switch off is protection-lowering, so it gets one UAC prompt through the helper. Exclusions are looked up again by the service, and scripts never cross the pipe.
- **App removal.** The service backs the app up from its own list for the calling user (`apps.backup`, by ID). The app then removes it as the user, the way Windows' Apps page does.
- **Session tweaks** (mouse, pointer speed, refresh rate, FiveM preset, NVIDIA) apply as the user with no prompt. They use a notes-only vault transaction and keep undo data in the user's own tweak record. GPU preference and windowed optimizations are done by the service in the user's hive.
- **Duplicates** go to the Recycle Bin when running as the user.
- **What still asks for administrator:** installing or moving the app, the service itself, and the weekly scan task.
- **CI.**
  - The elevated installed copy drives a Defender switch, removes a planted exclusion and backs up an app through the service. A script sent as a switch ID, an exclusion that isn't set, and an app that isn't installed are all refused.
  - The basic-user copy is refused turning Defender off, applies and reverts mouse acceleration, and recycles a duplicate.
  - All 42 self-tests and 58 unit tests pass.

## 2026-12-03 — Milestone 2, stage 2.5: the app runs without administrator rights
- **When.** The installed copy runs as the user whenever the Kovert Service is installed and answering. Otherwise it asks for administrator rights at startup, as before. A sign-in start never prompts.
- **What the service does for the app.** Settings saves (switching Guard off needs administrator), the vault list, the intel refresh every 6 h, and per-user registry tweaks (written into the caller's own hive).
- **Elevation.** Protection-lowering commands refused for a non-elevated caller are re-sent once through `KovertShield.Elevate.exe`, which shows one UAC prompt. Features not yet moved offer to restart as administrator: app removal, Defender toggles, session tweaks, installing or moving the app, and the service itself.
- **The elevation helper** is a ~40-line .NET Framework program. Its manifest requires administrator, and it only ever starts the `KovertShield.exe` next to it, in "call" or "restart" mode. It's built in CI with Windows' `csc`, embedded in the exe, installed next to it, and scanned by Defender in CI.
  - Why a separate helper: Defender's ML engine flagged the app (`Trojan:MSIL/AgentTesla.JMX!MTB`, a false positive) whenever its own code asked for elevation, through `Process.Start` or `ShellExecuteEx` with the `runas` verb. A four-way bisect in CI pinned it down.
- **Sign-in task** runs at user level when the service is installed, and at highest level only without it.
- **Per-user files.** The log and UI state are per user. The audit log stays admin-only, and the Temp folder is now locked too.
- **Bugs the new basic-user CI step found:**
  - Interactive users couldn't open the service pipe: .NET's `ReadWrite` right omits `SYNCHRONIZE`.
  - The client verified the service by opening its SYSTEM process, which a user can't do. It now uses the pipe's session and its SYSTEM/Administrators owner.
  - A restricted token made from an elevated one counted as "elevated". The check now requires the Administrators group to be active.
  - `settings.set` read the app's camelCase JSON case-sensitively and would have reset settings to defaults.
- **CI.** A workflow step starts the installed copy with a basic-user token (`runas /trustlevel:0x20000`) against the running service. It must read status, run ordinary commands, list the vault and save a harmless setting. It must be refused for `vault.purge` and for switching Guard off, and must be unable to read the vault folder. 42 self-tests and 55 unit tests pass, and Defender scans every binary clean.

## 2026-12-02 — Milestone 2, stage 2.4 + research-vault update
Driven by the research vault's project review (2026-12-02).
- **Runtime.** Moved to .NET 10 LTS, because .NET 8 support ended on 2026-11-10. CI's end-to-end update test still updates an old build to the new one.
- **Stage 2.4: more actions in the service.** Web Shield, per-program firewall blocks, junk cleanup, machine-wide tweaks (HKLM and the power plan) and updates are now Kovert Service commands, named by ID. The app uses them whenever it's connected to the service. Per-user work stays in the app, because it needs the user's session: mouse, display, NVIDIA and HKCU tweaks, plus Store app and program removal.
  - **Updates in the service.** The service swaps the installed exe, then stops with an error code. `sc failureflag 1` makes the service manager restart it on the new version.
- **Pipe hardening.** From the vault note "Kovert Service IPC Hardening":
  - **Read** commands: any verified copy.
  - **Change** commands: only the installed copy.
  - **Reduce** commands (restore, delete or purge backups, Web Shield off, unblock): only the installed copy running as administrator.
  - Also: `PIPE_REJECT_REMOTE_CLIENTS`, the session ID in the audit log, JSON depth 16, unknown request fields refused, and a per-connection rate limit.
  - Vault restores write with the caller's own token, so the AVGater trick fails.
  - Nothing in `X:\Config.msi` is ever deleted or moved.
- **New checks:**
  - Fake antivirus registrations (defendnot). Before this, any registered antivirus made Kovert skip Defender's checks.
  - AMSI provider audit.
  - Secure Boot, TPM 2.0 and Memory Integrity, worded for the anti-cheats installed on the PC.
  - Remote-access tools that are running.
  - DLL sideloading.
  - Known fake game downloads.
  - Corrected Windows platform rules: Windows 10 ESU runs to 2027-10-12, and Windows 11 24H2 Home/Pro is out of support.
  - In the service, Guard re-checks new antivirus and AMSI registrations within a minute.
  - Scans skip cloud placeholders.
- **New data in the intel pipeline (every 6 h):**
  - MalExt Sentry extensions: 9,698 extension IDs in total.
  - Discord/Steam phishing domains, bringing the Web Shield list to 40k.
  - LOLRMM: 281 remote-access tools.
  - HijackLibs: 538 sideloadable DLLs.
  - The vault's own posture and gaming-lure packs.
  - Credits are in `intel/notes/guides/sources-and-licenses.md`.
- **CI.**
  - The service round trip (scan, fix, restore, then every stage 2.4 command) runs from the installed copy.
  - The build-folder copy is confirmed refused.
  - New self-test for the vault checks, with real fixtures on Windows.
  - All 42 self-tests and 53 unit tests pass (v1.0.76).
  - The update test still updates an old build (v1.0.1) to the new one.

## 2026-12-02 — Install location
- **Choosing a location.** The first-run screen and Protection page let you pick the drive (or browse for a folder) for the install. It goes into `<choice>\Kovert Shield`, remembered in `HKLM\SOFTWARE\Kovert Shield\InstallDir`. The default is still `C:\Program Files\Kovert Shield`.
- **Safety rules.** The location must be:
  - on a local fixed NTFS/ReFS drive with room;
  - outside Windows, user profiles and the data folder;
  - under folders that are each owned by SYSTEM/Administrators/TrustedInstaller and that no other account can rename, delete or re-permission.

  The install folder is locked (SYSTEM/Administrators full control, Users read and run) and verified after creation.
- **Moving.** Moving re-points the service and sign-in task, adds shortcuts and deletes the old copy (at restart if it's in use).
- **CI.** The self-test refuses a user-changeable folder, Downloads, Windows and a network path. It installs to `C:\Kovert Shield`, checks the lock and shortcut, then moves back. 41/41 self-tests and 30/30 unit tests pass.

## 2026-12-02 — Milestone 2, stage 2.3: scans, fixes and the vault run in the service
- **Scans.** When the Kovert Service is installed, scans run inside it for the signed-in user who asked (`scan.start` / `scan.poll` / `scan.cancel`). "Current user" folders and HKCU paths point at that user's profile and hive (`UserContext`).
- **Fixes.** The app asks for fixes by finding number only (`scan.fix`). The service creates the restore point once per session.
- **Vault.** Restore, delete and purge go through the service (`vault.*`). The vault folder and key are admin-only.
- **Bugs found on the way:**
  - The pipe identified callers by impersonating them. That left client tokens on thread-pool threads, so later file opens, DLL loads and log writes there failed. Callers are now identified from the verified client process's own token, and work never runs impersonated.
  - The DNS bad-domain check had never worked: its output was JSON-encoded twice.
  - Service and app log lines could silently drop when both wrote one file. The service now has its own `kovert-service-*.log`, and errors record type and stack.
- **CI.** The service self-test runs a Custom scan in the service, fixes the planted file by finding number and restores it through the service. All 40 self-tests and 30 unit tests pass (v1.0.70).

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
