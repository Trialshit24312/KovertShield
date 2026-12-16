# Kovert Shield false-positive audit — 2026-12-16 17:12 UTC

Full scan of a clean GitHub Windows runner · 210,184 files · 00:31:33 · v1.0.0
Findings: 5 critical / 4 high / 14 medium / 8 low

## File, startup and registry findings (each one is a false positive unless proven otherwise)

| Score | Severity | Title | Path | Why |
|---:|---|---|---|---|
| 100 | Critical | Trojan:Win32/Gracing.I: provjobd.exe735861603 | `C:\Users\runneradmin\AppData\Local\Temp\provjobd.exe735861603` | Microsoft Defender detects it as Trojan:Win32/Gracing.I; A program renamed to "provjobd.exe735861603" so it doesn't look like one; Kovert Intel rule "Cryptocurrency miner" (xmrig, randomx) — see note [[xmrig-miner]]; Not digitally signed; Located in a user-writable folder (common malware location); Created recently (Dec 16) |
| 100 | Critical | Trojan:Win32/Gracing.I: provjobd.exe735861603 | `C:\Users\RUNNER~1\AppData\Local\Temp\provjobd.exe735861603` | Microsoft Defender detects it as Trojan:Win32/Gracing.I; A program renamed to "provjobd.exe735861603" so it doesn't look like one; Kovert Intel rule "Cryptocurrency miner" (xmrig, randomx) — see note [[xmrig-miner]]; Not digitally signed; Located in a user-writable folder (common malware location); Has 1 active internet connection; Created recently (Dec 16); Currently running |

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
- **Medium** Unknown root certificate is trusted: AutoHotkey — Something added this root certificate, which lets whoever holds its key fake any website and read HTTPS traffic on this PC, or sign programs Windows will trust. If you don't recognise it (a work VPN, a school network, a dev tool you use), remove it.
- **Medium** Unknown root certificate is trusted: pkrvmevbzvdiohq — Something added this root certificate, which lets whoever holds its key fake any website and read HTTPS traffic on this PC, or sign programs Windows will trust. If you don't recognise it (a work VPN, a school network, a dev tool you use), remove it.
- **Medium** Event log: Suspicious Service Name — Tries to look for random-looking service names that are often used by malware for persistence. Windows recorded this on this PC recently. If you (or a program you trust) did this on purpose, you can ignore it; otherwise run a Full scan.
- **Medium** Event log: Uncommon Userinit Child Process — Detects uncommon "userinit.exe" child processes, which could be a sign of uncommon shells or login scripts used for persistence. Windows recorded this on this PC recently. If you (or a program you trust) did this on purpose, you can ignore it; otherwise run a Full scan.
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

00:31:33 · 210,184 files · 111 files/s · 4 logical CPUs · peak memory 2,569 MB · managed heap 414 MB · full GCs 343

Memory: peak private 1,998 MB · private now 1,179 MB · working set now 1,159 MB · GC committed 884 MB · GC fragmented 110 MB · large objects 188 MB · allocated in total 382,754 MB · GCs 4,286/720/343

Cache: hashes/signatures 516 reused, 196,785 worked out; contents 0 reused, 35,688 read; 188,875 entries kept

| Phase | Seconds |
|---|---:|
| File system | 1,844.6 |
| Check for updates | 13.2 |
| Heuristic analysis | 12.6 |
| Paste-and-run attacks | 5.4 |
| Vulnerabilities | 3.9 |
| Drivers | 3.8 |
| Pre-scan checks | 3.4 |
| Windows security settings | 2.6 |
| Memory & processes | 2.3 |
| Startup & persistence | 1.0 |
| App & browser tampering | 0.4 |
| Registry | 0.1 |
| Defender exclusions | 0.0 |
| Code editor extensions | 0.0 |
| ↳ Finding files | 184.5 |
| ↳ Asking Defender | 9.9 |
| ↳ Reading files | 1,660.1 |

Thread time (summed over scan threads):

| Work | Seconds | Calls | ms per call |
|---|---:|---:|---:|
| Stamp | 21.2 | 422,355 | 0.05 |
| Hash | 1,508.3 | 64,797 | 23.28 |
| Signature | 2,365.7 | 132,481 | 17.86 |
| Content | 2,521.7 | 35,705 | 70.63 |
| Archive | 48.8 | 20 | 2,438.66 |
| Defender | 24.7 | 252 | 97.89 |
| Embedded | 1,777.2 | 132,481 | 13.42 |
| Catalog | 463.1 | 13,564 | 34.14 |
| Certificate | 119.0 | 118,917 | 1.00 |
| ProgramRead | 45.4 | 7,020 | 6.47 |
| Yara | 1,821.7 | 36,397 | 50.05 |
| Rules | 218.4 | 37,370 | 5.84 |
| Indicators | 110.8 | 994,751 | 0.11 |

## Second file scan (same files, cache filled by the first)

00:01:05 · 210,185 files · 3,185 files/s · 4 logical CPUs · peak memory 2,569 MB · managed heap 398 MB · full GCs 346

Memory: peak private 1,998 MB · private now 806 MB · working set now 795 MB · GC committed 735 MB · GC fragmented 249 MB · large objects 272 MB · allocated in total 386,021 MB · GCs 4,323/738/346

Cache: hashes/signatures 194,752 reused, 2,027 worked out; contents 35,298 reused, 389 read; 190,526 entries kept

| Phase | Seconds |
|---|---:|
| File system | 65.7 |
| ↳ Finding files | 47.3 |
| ↳ Reading files | 18.4 |

Thread time (summed over scan threads):

| Work | Seconds | Calls | ms per call |
|---|---:|---:|---:|
| Stamp | 10.9 | 191,776 | 0.06 |
| Hash | 0.0 | 406 | 0.07 |
| Signature | 11.7 | 2,113 | 5.54 |
| Content | 13.8 | 406 | 33.95 |
| Archive | 30.9 | 20 | 1,546.19 |
| Defender | 0.0 | 0 | 0.00 |
| Embedded | 8.4 | 2,113 | 3.95 |
| Catalog | 1.5 | 360 | 4.12 |
| Certificate | 1.8 | 1,753 | 1.05 |
| ProgramRead | 0.7 | 379 | 1.88 |
| Yara | 8.9 | 406 | 22.03 |
| Rules | 1.7 | 406 | 4.22 |
| Indicators | 0.7 | 406 | 1.74 |
