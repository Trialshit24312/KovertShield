# Kovert Shield

**Windows security scanner, cleaner and performance tuner — made by kovert7554. Free, for personal use.**

Kovert Shield scans a PC for viruses, keyloggers, token stealers and tampering, hardens Windows'
built-in protections, removes bloatware and junk, and tunes Windows, the mouse, the GPU driver and
FiveM for the exact hardware it's running on. **Every change is backed up to the Recovery Vault first
and can be undone.**

## Install (one step)

You need Windows 10 (version 2004 or newer) or Windows 11, 64-bit. Pick any way:

**Option 1: the installer (easiest).** Download
**[KovertShieldSetup.exe](https://github.com/Trialshit24312/KovertShield/releases/download/latest/KovertShieldSetup.exe)**
from the [latest release](https://github.com/Trialshit24312/KovertShield/releases/tag/latest), open it and press
**Install**. It downloads the newest Kovert Shield, checks its signature and SHA-256 against the signed release
(nothing runs if they don't match), installs to `C:\Program Files\Kovert Shield` with Start menu and desktop
shortcuts, and opens it.

**Option 2: one command.** Open PowerShell (press Start, type `PowerShell`, press Enter) and paste:
```powershell
irm https://raw.githubusercontent.com/Trialshit24312/KovertShield/main/install.ps1 | iex
```
It does the same checks and install as the installer, without a window.

**Option 3: just the app.** Download
**[KovertShield.exe](https://github.com/Trialshit24312/KovertShield/releases/download/latest/KovertShield.exe)** and
double-click it. The first screen asks where to install it and whether you want Simple or Advanced mode.

Either way, Kovert Shield keeps itself up to date from the latest release, and only accepts updates signed by this
project. Windows may show "Windows protected your PC" because the installer and the app aren't code-signed yet:
choose **More info → Run anyway**.

## Features

**Home & Smart Scan** — Security and Performance score rings, one-button Smart Scan (threats + junk + bloatware +
performance) and **Fix everything**. First-run onboarding lets people pick **Simple** or **Advanced** mode (switchable any time).

**Tools** — Game Optimizer (moves background apps to spare cores at lower priority while FiveM/GTA/other games run,
restores them after), webcam & microphone monitor (from Windows' own access records, with block switches), password
leak check (Have I Been Pwned k-anonymity — the password never leaves the PC), duplicate file finder, app uninstaller,
weekly automatic scan.

**Kovert Intel** — our own research vault (`intel/`): Obsidian-style notes with `[[links]]` compiled into detection rules,
hash feeds and an in-app research browser. Updated daily by the Kovert Intel workflow; any scan result can be sent to
the vault as a privacy-safe note.

### Security scan (Quick · Full · Custom folder)
| Phase | What it does |
|---|---|
| Check for updates | New app versions, Microsoft Defender definitions, MalwareBazaar hash feed |
| Pre-scan | Admin rights, Defender/antivirus status, threat intel |
| Defender exclusions | Flags exclusions that hide malware (whole drives, `powershell.exe`, `.exe`, AppData/Temp, stale paths) |
| Vulnerabilities | Outdated apps via winget (one-click update), open/WEP Wi-Fi, unfinished Windows updates, Remote Assistance |
| Windows settings | Real-time/behaviour/download scanning, Tamper Protection, Network Protection, PUA blocking, cloud protection, firewall, UAC, SmartScreen, SMBv1, Windows Update, Remote Desktop, hosts-file hijacks |
| Memory & processes | Every running process: file-less processes, encoded/hidden PowerShell, LOLBin abuse, unsigned DLL side-loading, network activity |
| Startup & persistence | Run keys, Startup folders, scheduled tasks (incl. hidden), services/drivers, Winlogon, IFEO hijacks, AppInit DLLs, WMI event subscriptions |
| Registry | Defender-disabling policies, Task Manager/Regedit lockouts, UAC-bypass hijacks (ms-settings, mscfile), `.exe` association hijacks, broken "show hidden files", proxy hijacks, orphaned uninstall/App Path entries |
| File system | User folders, Temp, AppData, ProgramData, drive roots, **hidden & system folders**, and everything inside Defender exclusions |
| Heuristics | Combines all evidence into a 0–100 threat score: signatures (incl. Windows catalog), masquerading as Windows files, double extensions, right-to-left filename tricks, disguised executables, packers/entropy, keylogger APIs, process injection, browser/Discord/wallet stealer strings, Discord-webhook/Telegram exfiltration, Defender tampering, ransomware commands. Top suspects are double-checked by Microsoft Defender's engine. |

### Looks inside downloads
Downloaded .zip files are opened (never run) and every program/script inside is scored before you extract it;
password-protected archives with programs inside — the usual way fake cheats dodge antivirus — are flagged. Browser
extensions installed outside a web store ("Load unpacked", `--load-extension`) are listed with the permissions they hold.

### Kovert Intel research vault + MITRE ATT&CK and D3FEND
2,400+ notes you can browse and search in the app (Research page) — Kovert's own technique and malware-family notes plus
the full official MITRE ATT&CK® data (699 techniques, 178 groups, 842 malware/tools, 57 campaigns): every technique
note says how to spot it on Windows and which MITRE D3FEND countermeasures defend against it. Every scan finding and
Kovert Guard alert is tagged with the ATT&CK techniques it matches (click a chip to read how attackers use it), and
Defender/Kovert detections show a short "What is …?" explainer for the malware family.

### Detection engines and threat feeds (built in, updated automatically)
- **YARA:** 2,650 rules from YARA Forge (signature-base, ESET, Mandiant, Volexity, CAPE, Google GCTI and more) run on every
  untrusted program and script, in a built-in engine verified rule-for-rule against the official YARA engine.
- **Sigma:** 2,350 SigmaHQ Windows rules — high/critical ones checked live on every process start, all of them over the
  Windows event logs (Sysmon, process creation, PowerShell, service installs, Defender…) in the Threat Hunt scan.
- **Big feeds:** ~1.7 million malware/phishing/scam domains, ~37,000 malicious IPs and a growing malware-hash list
  (HaGeZi TIF, Phishing.Database, Scam-Blocklist, IPsum, abuse.ch, signature-base) checked against DNS lookups,
  live connections and file hashes.
- **App vulnerabilities:** ~7,900 high-severity CVEs for 58 commonly attacked apps (browsers, archivers, PDF readers,
  remote-access and dev tools), with exact vulnerable versions, CISA "exploited in the wild" flags and EPSS scores.

### Kovert Guard (real-time protection)
Runs alongside Microsoft Defender, in the window or quietly in the notification area (optionally from sign-in):
- **Downloads & files** — every program or script that lands in Downloads, Desktop, AppData, Temp, Public or the
  Startup folders is scored by the same engine as the scanner; critical ones are quarantined into the Recovery Vault
  within seconds, less certain ones wait for your decision (Quarantine / Trust it / Restore).
- **New programs** — watches process starts and stops ransomware and stealth commands (shadow-copy deletion,
  recovery disabling, remote scriptlets, hidden encoded PowerShell + Defender tampering); programs started from
  user-writable folders get a full file check.
- **Startup changes** — alerts the moment something adds itself to Run keys or the Startup folder, with one-click undo;
  scripts started through portable Python/Node/LuaJIT/Java interpreters are scored too.
- **Paste-and-run & tampering** — watches the Run box and Explorer address bar for ClickFix/FileFix commands, stops
  .NET Framework tools that were started empty for process hollowing, and alerts when Defender is switched off or an
  exclusion appears (the first step most fake-cheat instructions ask for).
- **Web Shield** — blocks known malware-distribution and C2 domains for every browser and app via a clearly marked,
  removable hosts-file section, refreshed daily through Kovert Intel from abuse.ch URLhaus + ThreatFox and the
  phishing list, via [curbengh/malware-filter](https://github.com/curbengh/malware-filter) (CC0/MIT).

### Protection
Live switches for Defender's real-time shields — including **Network Protection (blocks malicious and
phishing websites in every browser/app)**, PUA blocking (stops harmful downloads), behaviour monitoring,
cloud protection, ransomware protection and the firewall — plus a risk-rated list of Defender exclusions.

### Performance (per-system tuning)
Kovert Shield fingerprints the PC (CPU, cores, RAM amount/sticks/speed vs rated, GPU + real VRAM + driver
age, every monitor's current vs max refresh rate, laptop vs desktop, hybrid graphics, system drive type,
Windows build, FiveM) and matches it against a tuning **knowledge base** (`knowledge/knowledge.json`).
Rules recommend or veto tweaks for that hardware — e.g. dual-CCD Ryzen X3D chips keep the Balanced plan,
RTX 40/50 keep GPU scheduling on for Frame Generation, XMP/EXPO off is detected, Windows 10 end-of-support
is flagged. Goals: Gaming · Streaming · Balanced · Work.

Tweaks (each individually reversible): high-performance power plan · Game Mode · hardware GPU scheduling ·
background recording off · windowed-game optimizations · multimedia scheduler · max monitor refresh rate ·
mouse acceleration off · pointer speed 6/11 · NVIDIA (Prefer max performance, Low Latency, texture filtering)
via the official NVIDIA driver API · FiveM dedicated-GPU pinning · FiveM competitive/balanced graphics presets
matched to VRAM · ads/suggested apps/telemetry off. Includes an eDPI calculator and a mouse polling-rate test.

**Update rules** downloads the newest `knowledge/knowledge.json` from this repo — edit that file to add research.

### Optimizer
- **Bloatware**: preinstalled Store apps (Candy Crush, TikTok, Clipchamp, Cortana, Quick Assist…), OEM tools and
  trialware/PUPs (McAfee/Norton trials, driver "updaters", scareware). "Safe to remove" vs "Optional". Xbox,
  Store, security, drivers and GPU panels are never touched.
- **Junk**: temp files, Windows Update cache, crash dumps, browser/Discord caches, FiveM cache, shader caches, Recycle Bin.
- **Startup apps**: enable/disable exactly like Task Manager (nothing deleted).

### Recovery Vault
Before *anything* is removed or changed — files, registry keys, scheduled tasks, apps, Defender settings,
exclusions — a zip is written to `C:\ProgramData\KovertShield\Vault`. File contents are XOR-scrambled and
renamed `*.kvault`, so nothing inside can run, open or import itself, even if extracted. Press **Restore**
to put an entry back. Backups expire after a configurable number of days (default 30). A Windows restore
point is also created before the first batch of changes each session.

> Store apps can't be zipped (Windows locks their folders). The vault keeps their identity and restores them
> by re-registering the package, or opens the Microsoft Store page if Windows already cleaned it up.
> Desktop programs are removed by their own uninstaller; the vault keeps a scrambled copy of their files and
> registration, but a clean reinstall from the vendor is the reliable way back.

## Download / build

### Developers: build it yourself

Every push builds `KovertShield.exe` (self-contained, no .NET install needed) in **Actions → latest run → Artifacts**,
and every push to `main` replaces the **latest** release. Tag a version (`git tag v1.0.0 && git push --tags`) to
publish a numbered GitHub Release.

Build locally (Windows, .NET 10 SDK):
```
dotnet publish src/KovertShield/KovertShield.csproj -c Release -r win-x64 --self-contained -p:PublishSingleFile=true -o publish
```

Command-line setup, for scripts and admin prompts:
```
KovertShield.exe --install [--no-desktop-shortcut] [--no-launch]
```
It installs into the folder the app already uses (C:\Program Files\Kovert Shield for a new install) without asking
anything, and writes the outcome to `C:\ProgramData\KovertShield\install-result.txt`. Exit code 0 means installed.

## Notes
- **Code signing**: an unsigned exe that needs admin and changes Defender settings will trigger SmartScreen
  ("Windows protected your PC" → More info → Run anyway) and may be flagged by some antivirus engines.
  Sign releases with a code-signing certificate before distributing.
- Kovert Shield works *with* Microsoft Defender rather than replacing its engine. Kovert Guard adds its own real-time
  layer (file, process, startup and web) on top; it runs in user mode, so it reacts within seconds of a file landing or a
  process starting rather than blocking the very first instruction the way a kernel driver can.
- Registry "cleaning" only removes provably orphaned entries; it's tidying, not a speed boost.
- Nothing here disables security features (VBS/HVCI, Defender, mitigations) for FPS.

## Layout
```
src/KovertShield/
  Core/Security     Recovery Vault, SafeOps, Defender bridge, signatures, PE/heuristic analysis, threat intel
  Core/Scanning     Scan engine + modules (updates, pre-scan, exclusions, settings, memory, startup, registry, files, heuristics)
  Core/Tuning       Hardware fingerprint, advisor, tweaks, NVIDIA, bloatware, junk cleaner, startup apps
  ViewModels/       Page logic (no WPF dependency)
  Views/ Themes/    Dark WPF UI
knowledge/knowledge.json   Tuning research rules (downloaded by the app's "Update rules")
```

## Licence
Kovert Shield by kovert7554 is free software, licensed under the **GNU General Public License v3.0** — see [LICENSE](LICENSE).
You can use, study, share and change it; if you share a changed version, share its source under the same licence.
The threat data it ships keeps each source's own licence — see [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
