# Kovert Shield false-positive audit — 2026-12-15 22:35 UTC

Full scan of a clean GitHub Windows runner · 192,492 files · 00:35:09 · v1.0.0
Findings: 4 critical / 4 high / 14 medium / 8 low

## File, startup and registry findings (each one is a false positive unless proven otherwise)

| Score | Severity | Title | Path | Why |
|---:|---|---|---|---|
| 100 | Critical | Trojan:Win32/Gracing.I: provjobd.exe2582438535 | `C:\Users\RUNNER~1\AppData\Local\Temp\provjobd.exe2582438535` | Microsoft Defender detects it as Trojan:Win32/Gracing.I; A program disguised with a ".exe2582438535" extension; Kovert Intel rule "Cryptocurrency miner" (xmrig, randomx) — see note [[xmrig-miner]]; Not digitally signed; Located in a user-writable folder (common malware location); Has 1 active internet connection; Created recently (Dec 15); Currently running |

## Settings and other findings

- **Critical** Risky Defender path exclusion — Excludes an entire drive — Defender can't see anything on it
- **Critical** Risky Defender path exclusion — Excludes an entire drive — Defender can't see anything on it
- **Critical** Real-time protection is OFF — Nothing is scanning files as they're downloaded or run. Malware often turns this off.
- **High** Behavior monitoring is OFF — Defender can't watch programs for malicious behaviour.
- **High** Download scanning is OFF — Files downloaded from the internet aren't scanned.
- **High** Google Chrome 158.0.8127.108 has 3 known high-severity vulnerabilities — These are published security flaws in this version of Google Chrome. Updating to 159.0.8154.58 or newer fixes them. Apps that open web pages, files or remote connections are the usual way attackers get in.
- **High** VoicemeeterSetup.exe is running from a file that was deleted — Malware often deletes its own file after starting to avoid scanners.
- **Medium** Tamper Protection is off — Without it, malware can silently disable Defender. Windows only lets you turn this on yourself.
- **Medium** Network Protection is off — Network Protection blocks connections to malicious and phishing websites in every browser and app.
- **Medium** Potentially unwanted app (PUA) blocking is off — Blocks adware, bundleware, crypto miners and junk installers before they install.
- **Medium** Cloud-delivered protection is off — Cloud protection identifies brand-new threats within seconds.
- **Medium** UAC never prompts administrators — Programs can elevate silently.
- **Medium** Mozilla Firefox (x64 en-US) 161.0.1 has 1 known high-severity vulnerability — These are published security flaws in this version of Mozilla Firefox. Updating to 162.0 or newer fixes them. Apps that open web pages, files or remote connections are the usual way attackers get in.
- **Medium** GIMP 3.2.8 3.2.8.0 has 1 known high-severity vulnerability — These are published security flaws in this version of GIMP. Update to the latest version. Apps that open web pages, files or remote connections are the usual way attackers get in.
- **Medium** Unknown root certificate is trusted: pkrvmevbzvdiohq — Something added this root certificate, which lets whoever holds its key fake any website and read HTTPS traffic on this PC, or sign programs Windows will trust. If you don't recognise it (a work VPN, a school network, a dev tool you use), remove it.
- **Medium** Unknown root certificate is trusted: AutoHotkey — Something added this root certificate, which lets whoever holds its key fake any website and read HTTPS traffic on this PC, or sign programs Windows will trust. If you don't recognise it (a work VPN, a school network, a dev tool you use), remove it.
- **Medium** Event log: Suspicious Service Name — Tries to look for random-looking service names that are often used by malware for persistence. Windows recorded this on this PC recently. If you (or a program you trust) did this on purpose, you can ignore it; otherwise run a Full scan.
- **Medium** Event log: External Remote SMB Logon from Public IP — Detects successful logon from public IP address via SMB. This can indicate a publicly-exposed SMB port. Windows recorded this on this PC recently. If you (or a program you trust) did this on purpose, you can ignore it; otherwise run a Full scan.
- **Medium** Event log: Important Windows Eventlog Cleared — Detects the clearing of one of the Windows Core Eventlogs. e.g. caused by "wevtutil cl" command execution Windows recorded this on this PC recently. If you (or a program you trust) did this on purpose, you can ignore it; otherwise run a Full scan.
- **Medium** Event log: Important Log File Cleared — Somebody cleared an imporant event log. Windows recorded this on this PC recently. If you (or a program you trust) did this on purpose, you can ignore it; otherwise run a Full scan.
- **Medium** Event log: Windows Defender Real-time Protection Disabled — Detects disabling of Windows Defender Real-time Protection. As this event doesn't contain a lot of information on who initiated this action you might want to reduce it to a "medium" level if this occurs too many times in your environment Windows recorded this on this PC recently. If you (or a program you trust) did this on purpose, you can ignore it; otherwise run a Full scan.
- **Low** Kovert Shield v1.0.180 is available — You're on v1.0.0. Updates add new detections, fewer false alarms and tuning rules.
- **Low** Script scanning (AMSI) has a non-standard setting — HKLM\SOFTWARE\Microsoft\AMSI\FeatureBits is set to 1. Windows doesn't set this by default; it changes whether unsigned script-scanning providers may load. If you didn't set it, delete the value.
- **Low** Secure Boot is off — Secure Boot stops boot-level malware (bootkits) from loading before Windows and your antivirus. Turn it on in your PC's BIOS/UEFI setup (usually the Boot or Security tab → Secure Boot → Enabled, with Windows UEFI mode). Kovert Shield never changes firmware settings for you.
- **Low** No TPM 2.0 security chip is turned on — The TPM protects BitLocker keys and Windows Hello, and lets games check your PC hasn't been tampered with. Most PCs from the last few years have one: enable it in the BIOS (often called fTPM on AMD or PTT on Intel).
- **Low** Memory Integrity (core isolation) is off — Memory Integrity stops malicious and vulnerable drivers from taking over Windows' kernel. If Windows refuses to turn it on, it lists the old drivers in the way; update or remove those first.
- **Low** Remote Desktop is turned on — If you don't remote into this PC, turning it off removes a common attack path.
- **Low** A certificate named after this PC is a trusted root: runnervm97w80 — Usually made by a service on this PC (remote desktop, a local web server or a dev tool) for its own HTTPS. It's still trusted for every website, so if you don't know what made it, remove it; the service makes a new one if it needs it.
- **Low** Event log: Execution of Suspicious File Type Extension — Detects whether the image specified in a process creation event doesn't refer to an ".exe" (or other known executable extension) file. This can be caused by process ghosting or other unorthodox methods to start a process. This rule might require some initial baselining to align with some third party tooling in the user environment. Windows recorded this on this PC recently. If you (or a program you trust) did this on purpose, you can ignore it; otherwise run a Full scan.
- **Info** Event log: Process Ran With High Privilege — Malware may generate a 4673 event (A privileged service was called) when dumping hashes or wiping disk.  For example, mimikatz will generate 4 logs using SeTcbPrivilege (Act as part of the OS.)  Disk wipers like bcwipe will also generate this. More legitimate filepaths may have to be added to the filter. This is marked as a medium alert as there is a high possibility for false positives. Windows recorded this on this PC recently. If you (or a program you trust) did this on purpose, you can ignore it; otherwise run a Full scan.
- **Info** Event log: Suspicious PowerShell WindowStyle Option — Adversaries may use hidden windows to conceal malicious activity from the plain sight of users. In some cases, windows that would typically be displayed when an application carries out an operation can be hidden Windows recorded this on this PC recently. If you (or a program you trust) did this on purpose, you can ignore it; otherwise run a Full scan.
- **Info** Event log: Usage Of Web Request Commands And Cmdlets - ScriptBlock — Detects the use of various web request commands with commandline tools and Windows PowerShell cmdlets (including aliases) via PowerShell scriptblock logs Windows recorded this on this PC recently. If you (or a program you trust) did this on purpose, you can ignore it; otherwise run a Full scan.
- **Info** Event log: Suspicious Non PowerShell WSMAN COM Provider — Detects suspicious use of the WSMAN provider without PowerShell.exe as the host application. Windows recorded this on this PC recently. If you (or a program you trust) did this on purpose, you can ignore it; otherwise run a Full scan.
- **Info** Event log: Suspicious Application Installed — Detects suspicious application installed by looking at the added shortcut to the app resolver cache Windows recorded this on this PC recently. If you (or a program you trust) did this on purpose, you can ignore it; otherwise run a Full scan.
- **Info** Event log: Suspicious Remote Logon with Explicit Credentials — Detects suspicious processes logging on with explicit credentials Windows recorded this on this PC recently. If you (or a program you trust) did this on purpose, you can ignore it; otherwise run a Full scan.
- **Info** Event log: Password Reset By Admin — A user accounts password was changed by another account. The current password is not required to reset the password. An adversary might change the password of another account to lock out legitimate users or gain access to the account. This could be done if the account controlled by the attacker has permission to change the password, or as a step in attacks like Pass the Cert. Windows recorded this on this PC recently. If you (or a program you trust) did this on purpose, you can ignore it; otherwise run a Full scan.
- **Info** Event log: Uncommon New Firewall Rule Added In Windows Firewall Exception List — Detects when a rule has been added to the Windows Firewall exception list Windows recorded this on this PC recently. If you (or a program you trust) did this on purpose, you can ignore it; otherwise run a Full scan.
- **Info** Event log: OpenSSH Server Listening On Socket — Detects scenarios where an attacker enables the OpenSSH server and server starts to listening on SSH socket. Windows recorded this on this PC recently. If you (or a program you trust) did this on purpose, you can ignore it; otherwise run a Full scan.
- **Info** Event log: Log File Cleared — Somebody cleared an imporant event log. Windows recorded this on this PC recently. If you (or a program you trust) did this on purpose, you can ignore it; otherwise run a Full scan.
- **Info** Event log: AppX Located in Known Staging Directory Added to Deployment Pipeline — Detects an appx package that was added to the pipeline of the "to be processed" packages that is located in a known folder often used as a staging directory. Windows recorded this on this PC recently. If you (or a program you trust) did this on purpose, you can ignore it; otherwise run a Full scan.
- **Info** Event log: AppX Located in Uncommon Directory Added to Deployment Pipeline — Detects an appx package that was added to the pipeline of the "to be processed" packages that is located in uncommon locations. Windows recorded this on this PC recently. If you (or a program you trust) did this on purpose, you can ignore it; otherwise run a Full scan.

## Speed

00:35:09 · 192,492 files · 91 files/s · 4 logical CPUs · peak memory 4,024 MB · managed heap 351 MB · full GCs 155

Memory: peak private 3,518 MB · private now 1,388 MB · working set now 1,329 MB · GC committed 800 MB · GC fragmented 247 MB · large objects 311 MB · allocated in total 226,269 MB · GCs 10,731/824/155

Cache: hashes/signatures 515 reused, 196,589 worked out; contents 0 reused, 35,685 read; 188,679 entries kept

| Phase | Seconds |
|---|---:|
| File system | 2,072.9 |
| Paste-and-run attacks | 6.4 |
| Check for updates | 5.7 |
| Vulnerabilities | 4.4 |
| Drivers | 4.0 |
| Heuristic analysis | 4.0 |
| Windows security settings | 3.6 |
| Pre-scan checks | 3.6 |
| Memory & processes | 3.0 |
| Startup & persistence | 1.2 |
| App & browser tampering | 0.6 |
| Registry | 0.0 |
| Defender exclusions | 0.0 |
| Code editor extensions | 0.0 |
| ↳ Finding files | 180.2 |
| ↳ Asking Defender | 0.7 |
| ↳ Reading files | 1,892.7 |

Thread time (summed over scan threads):

| Work | Seconds | Calls | ms per call |
|---|---:|---:|---:|
| Stamp | 37.3 | 421,954 | 0.09 |
| Hash | 1,387.7 | 64,598 | 21.48 |
| Signature | 2,526.0 | 132,479 | 19.07 |
| Content | 3,198.2 | 35,697 | 89.59 |
| Archive | 45.1 | 20 | 2,255.09 |
| Defender | 0.7 | 1 | 721.43 |
| Embedded | 1,833.9 | 132,479 | 13.84 |
| Catalog | 484.4 | 13,562 | 35.72 |
| Certificate | 386.6 | 237,834 | 1.63 |
| ProgramRead | 45.2 | 7,019 | 6.44 |
| Yara | 2,513.1 | 36,389 | 69.06 |
| Rules | 196.2 | 37,359 | 5.25 |
| Indicators | 112.5 | 994,743 | 0.11 |

## Second file scan (same files, cache filled by the first)

00:03:11 · 192,503 files · 1,005 files/s · 4 logical CPUs · peak memory 4,155 MB · managed heap 582 MB · full GCs 157

Memory: peak private 3,518 MB · private now 850 MB · working set now 784 MB · GC committed 674 MB · GC fragmented 71 MB · large objects 292 MB · allocated in total 230,277 MB · GCs 10,972/862/157

Cache: hashes/signatures 194,556 reused, 2,040 worked out; contents 35,295 reused, 398 read; 190,339 entries kept

| Phase | Seconds |
|---|---:|
| File system | 191.3 |
| ↳ Finding files | 50.8 |
| ↳ Reading files | 140.5 |

Thread time (summed over scan threads):

| Work | Seconds | Calls | ms per call |
|---|---:|---:|---:|
| Stamp | 22.6 | 191,606 | 0.12 |
| Hash | 0.0 | 410 | 0.10 |
| Signature | 17.7 | 2,117 | 8.37 |
| Content | 17.7 | 410 | 43.24 |
| Archive | 49.8 | 20 | 2,490.99 |
| Defender | 0.0 | 0 | 0.00 |
| Embedded | 12.0 | 2,117 | 5.66 |
| Catalog | 2.2 | 360 | 5.98 |
| Certificate | 432.8 | 120,675 | 3.59 |
| ProgramRead | 1.0 | 383 | 2.59 |
| Yara | 13.6 | 410 | 33.10 |
| Rules | 1.9 | 410 | 4.61 |
| Indicators | 0.8 | 410 | 2.01 |
