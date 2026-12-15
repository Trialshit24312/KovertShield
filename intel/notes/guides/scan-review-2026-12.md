---
title: Scan review — owner's gaming PC, December 2026
type: guide
tags: [false-positives, testing, review, gaming]
aliases: [fp review 2026-12, scan review]
---
# Scan review — owner's gaming PC, December 2026

A review of every finding Kovert Shield recorded on the owner's own gaming/dev PC (Windows 11 Home) between
**Dec 1 and Dec 12, 2026** (engines 1.0.0 → 1.0.160), checked against the files on disk, Microsoft Defender's
detection history and the research vault. Goal: list what was flagged wrongly, what was missed, and what to change.

Every verdict below was checked on the PC itself (signature, SHA-256, file contents) — nothing was guessed from the
file name. Paths are shown with environment variables; nothing here identifies the PC or its user.

Related: [[legit-software-that-looks-malicious]] · [[kovert-rule-format]] · [[blackbone]] · [[byovd-vulnerable-drivers]]

## Summary
| | Count | Notes |
|---|---|---|
| Findings in the last Quick scan (1.0.160) | 1 critical, 1 high, 16 medium, 35 low | 82,584 files |
| **False positives confirmed** | **6 files** (2 of them removed after the Dec 12 scan) + earlier Dec 1 removals that can't be verified | all from built-in heuristics, none from Kovert Intel rules |
| Real findings | 2 vulnerable drivers, 1 out-of-date set of apps, Code Integrity blocks | correct and useful |
| Threats Defender caught that Kovert Shield had no coverage for | 2 families (PUA bundler, BlackBone driver) | both from before Kovert Shield was installed; files gone |
| Scan coverage failures | Full scans never finished (2 of 2); event-log hunt crashed in Full mode | see *Coverage* |

## False positives (clean files flagged)

### 1. `libcef.dll` in FiveM — "Possible keylogger", Critical 90/100 — **removed**
- Path: `%LOCALAPPDATA%\FiveM\FiveM.app\bin\libcef.dll` (260 MB). SHA-256 `68FEC2010F4F88996194C0AA7FAAC2D4CCEC63C3696D898F9C050AF18A912C52`.
- What fired: injection APIs (`CreateRemoteThread`, `VirtualAllocEx`, `WriteProcessMemory`, `NtUnmapViewOfSection`), "browser
  passwords" strings (`Login Data`, `Local State`, `CryptUnprotectData`, `logins.json`), keyboard APIs, unsigned, user folder.
- Why it's clean: this is the **Chromium Embedded Framework** — a whole Chromium browser in one DLL. `Login Data` and `Local State`
  are the names of Chromium's *own* profile files, `logins.json` is in Chromium's Firefox password importer, the keyboard and
  injection APIs belong to the renderer, sandbox and crash handler. CEF builds are normally unsigned. `FiveM.exe` next to it is
  validly signed (by **Rockstar Games, Inc.**, not "Cfx.re" — see below).
- Impact: removed right after the Dec 12 scan (12:13, backed up to the Recovery Vault); the file is still missing, so FiveM's CEF-based UI
  can't load until FiveM's updater re-downloads it. - Same class of file as already handled for Discord rules (`exclude: "Chromium Embedded Framework"` in [[discord-token-grabber]]),
  but the **built-in capability heuristics don't have that exclusion** — only Kovert Intel rules do.

### 2. `electron-v33.4.11-win32-x64.zip` — "Likely malicious", High 72/100 — **removed**
- Path: `%LOCALAPPDATA%\electron\Cache\<sha256>\electron-v33.4.11-win32-x64.zip` — the download cache of `@electron/get`, used by
  every Electron build tool. SHA-256 `F64C8A5A81D9B420B636FDBA13E180F49D69F2198E1D86A8B01F858B17A9483C`.
- **Verified byte-for-byte against Electron's official `SHASUMS256.txt` for v33.4.11** — it is the genuine release.
- What fired: `electron.exe` inside the zip — same Chromium runtime strings as #1, plus "unsigned" (official `electron.exe` is unsigned).
- Fix in this PR: Electron added to `intel/static/oss-releases.json`, so current official Electron zips are recognised by hash.
  That only covers the latest releases; older cached versions need the code fix below.

### 3. `ml-llm.zip` (JetBrains DataGrip plugin) — "Suspicious file", Medium 44/100
- Path: `%LOCALAPPDATA%\JetBrains\DataGrip<ver>\plugins\ml-llm.zip` (90 MB), flagged in every scan since Dec 8.
- What fired: inside `intellij.ml.llm.inlinePromptDetector.jar` — "executes code built at runtime (IEX)" and "runs PowerShell in a
  hidden window".
- Why it's clean: the jar is compiled Java (`.class` files), a CatBoost model and native `.dylib`/`.dll` libraries. A search of
  every member finds **no** `IEX`, `Invoke-Expression`, `-WindowStyle` or `powershell` text at all — only words like
  `InlinePromptHiddenByUserReason` and C++ symbols such as `__hidden_allocator`. The **script heuristics were run on binary
  members of a jar**, and matched fragments of identifiers.
- Side effect: Defender's check of this file **timed out in all four scans** (90 MB archive), which slows every scan.

### 4. `BetterFormattingRedux.plugin.js` (BetterDiscord plugin) — "Suspicious file", Medium 44/100
- Path: `%APPDATA%\BetterDiscord\plugins\`. Author Zerebos, public source on GitHub.
- What fired: "Windows Script Host script that starts programs" + "stores text backwards".
- Why it's clean: every BetterDiscord plugin starts with the same `/*@cc_on @if (@_jscript) … WScript.CreateObject("WScript.Shell")`
  header. It only runs if a user double-clicks the `.js` file by mistake, and then it copies the plugin into the BetterDiscord
  plugins folder and opens it. The "backwards text" is `split("").reverse()` in the plugin's *text formatting* feature
  (it offers an "upside-down/reverse" style).
- How to recognise it: file in `BetterDiscord\plugins\`, `/** @name … */` meta header, `module.exports` / `BdApi` used throughout.

### 5. `vendors~renderer.<hash>.js` (Streamlabs Desktop) — "Suspicious file", Medium 48/100
- Path: `%APPDATA%\slobs-client\bundles\<version>\`. A 4.9 MB webpack **vendor bundle** (third-party libraries).
- What fired: "builds its text from character codes", "large encoded blob", "downloads content".
- Why it's clean: minified library code routinely uses `String.fromCharCode`, embeds base64 fonts/WASM/images, and has HTTP
  clients. Size alone should push a `vendors~*.js` webpack chunk under an Electron app's data folder into "library code" scoring.

### 6. `VencordInstaller.exe` — "Possible password/token stealer", Medium 44/100 (engine 1.0.114 only)
- Unsigned official Vencord installer in Downloads. Stopped appearing from engine 1.0.127 on — the official-release hash list
  (`oss-releases.json`, Vencord/Installer) now covers it. **Fixed; no action.**
- Note: on Dec 1 (engine 1.0.0) `VencordInstallerCli.exe` was *removed* for the same reason.

### 7. Earlier removals on Dec 1 (engine 1.0.0) — most likely false positives, not verifiable now
`Qt5Core.dll` ("password/token stealer"), `EasyHook64.dll`, 27 small `.ps1` files with random 4-character names and 9
`<guid>__config.js` files were removed by the very first build. Their original paths weren't logged and the Recovery Vault
copies are encrypted, so they can't be checked from the logs. `Qt5Core.dll` and `EasyHook64.dll` are widely used libraries
(Qt apps, overlays/recorders) and very unlikely to be malware.
**Logging gap:** the log line for a removal should include the original path and SHA-256.

## Findings that were right but scored or worded too harshly

### Vendor "local" root certificates — 6 × Medium 50 ("Unknown root certificate is trusted")
| Certificate | What installs it | Note |
|---|---|---|
| Blizzard Battle.net Local Cert | Battle.net app (local HTTPS for the launcher) | valid to 2033 |
| Razer Chroma SDK Local Cert | Razer Synapse / Chroma SDK | valid to 2027 |
| Logitech Inc (2 certs) | Logitech G HUB / Options+ local web service | **both already expired** (2025 and Jan 2026) |
| `USB\VID_xxxx&PID_xxxx (libwdi autogenerated)` (2) | Zadig / libwdi when installing a WinUSB driver for a device | per-device, generated on this PC |

These are worth showing (a trusted root is a real risk if its private key is shipped with the app), but "unknown" is wrong for the
first three and alarming for the libwdi ones. Suggested: classify as **Vendor local certificate** (Low, explain which app) when the
subject matches a known vendor pattern, and **Expired leftover** (Low, "safe to remove") when `NotAfter` is in the past. libwdi
roots: Low, with "created when a USB driver was installed with Zadig". Classification lives in `RootCertificates.Classify` —
code change, not intel data.

### Microsoft's own tasks with missing programs
Three Microsoft tasks under `\Microsoft\Windows\` point at System32 programs that aren't installed on Windows 11 Home
(`LocationNotificationWindows.exe`, `MbaeParserTask.exe`, `UNP\UpdateNotificationMgr.exe`). Kovert Shield correctly did **not**
flag them; keep it that way — a missing target in an admin-only folder is not a hijack risk.

## Missed or uncovered threats

### A. Full scans never finished
Full scans started on Dec 9 and Dec 10 have no "Scan finished" line; both logged
`Event log hunt skipped: startIndex cannot be larger than length of string` first. So everything only a Full scan reaches
(other drives, every `.sys` outside user folders) was **never scanned** on this PC. This is the biggest coverage gap found.

### B. BlackBone kernel driver (Defender: `PUA:Win32/Occamy`)
Defender removed `BlackBoneDrv8.sys` from a developer tools folder on a secondary drive in June 2026. Kovert Shield has no rule for
BlackBone; LOLDrivers doesn't list it (it's an injection tool, not a vulnerable vendor driver), and `.sys` files outside user
folders are only read in a Full scan — see A. **New rules in this PR:** [[blackbone]].

### C. Fake "ROM download" bundlers (Defender: `PUA:Win32/Presenoker`)
Between 2021 and 2024 Defender repeatedly caught installers named like `<game title>_v0.78.128.684.7.exe` in Downloads — the
classic pattern of fake download sites that wrap adware in a "downloader" named after the file you wanted. No sample is left on
the PC, so no string rule is added. **Idea:** a file-name heuristic — an `.exe` named after a ROM/ISO/7z (`[RMCE01]`, `(USA)`,
`.7z_v…`) with a long dotted fake version — would catch the whole family without samples.

### D. GIGABYTE unsigned services running as SYSTEM
`AdjustService.exe` (App Center) and `OcButtonService.exe` (EasyTune) start automatically as LocalSystem and are **unsigned**.
They live in Program Files (admin-only), so it's not a hijack, but it's the same software stack that installed the vulnerable
`gdrv2.sys`. Kovert Shield doesn't mention them; the vault design says "unsigned + SYSTEM service → explain (Medium)". Showing them
next to the gdrv2 finding ("GIGABYTE utilities: 1 vulnerable driver, 2 unsigned SYSTEM services — update or uninstall") would make
the advice clearer.

## What was right (keep)
- **Vulnerable drivers by hash:** `ene.sys` (ENE RGB, LOLDrivers) and `gdrv2.sys` (GIGABYTE, LOLDrivers) — both correct, and the
  CodeIntegrity "Windows blocked gdrv2.sys" finding correctly explains that HVCI + the vulnerable-driver blocklist worked.
- **No other driver flagged** out of 515 checked (the PC also runs anti-cheat kernel drivers).
- Kovert Guard rated signed RunOnce/Run entries (VC++ redist, .NET, Roblox) as "looks fine".

## Recommended code changes (not in this PR — this PR is rules, data and notes only)
1. **Chromium/CEF/Electron runtime recognition in the capability heuristics** (fixes #1, #2): when a PE's version info or strings
   identify it as *Chromium Embedded Framework*, `electron.exe`, `chrome_elf.dll` or `libcef.dll`, skip the
   Stealer/Keyboard/Injection indicator groups — the same exclusion list Kovert Intel rules already use. Hash checks, YARA and
   intel rules still apply, so a trojanised CEF still gets caught.
2. **`@electron/get` cache:** a zip in `%LOCALAPPDATA%\electron\Cache\` whose hash matches the `SHASUMS256.txt` cached next to it
   is the official build.
3. **No script heuristics on binary archive members** (fixes #3): inside `.jar`/`.zip`, only run script checks on members with a
   script extension; never on `.class`, `.dll`, `.dylib`, `.so`, models. Require word boundaries for `IEX`.
4. **BetterDiscord plugin header** (fixes #4): under `BetterDiscord\plugins\`, a file with the `@name` meta block and `BdApi` usage
   should not get the WSH-dropper signal for the standard `@cc_on` self-install block.
5. **Webpack vendor chunks** (fixes #5): `vendors~*.js` / `*.chunk.js` over ~1 MB in an Electron app's data folder → library scoring.
6. **Signer allowlist:** FiveM is now signed by **Rockstar Games, Inc.**; the vault and allowlist still say "Cfx.re".
7. **Removal guardrail:** never offer one-click *Remove* for a file that is loaded by, or sits next to, a validly signed program in
   the same folder (FiveM.exe → FiveM.app\bin\libcef.dll) without a hash/YARA/intel hit. Suggest "Report false positive" first.
8. **Full scan:** fix the event-log hunt `startIndex` crash and make sure a failing phase can't stop the scan.
9. **Defender check on big archives:** skip or extend the timeout over ~50 MB; it timed out on every scan.
10. **FP corpus:** add FiveM, an Electron dev cache, BetterDiscord + 3 popular plugins, Streamlabs Desktop and a JetBrains IDE with
    its bundled plugins to the `bench.yml` clean set, so these regressions are caught in CI.
