# Kovert Shield false-positive audit — 2026-12-20 14:30 UTC

Full scan of a clean GitHub Windows runner · 177,887 files · 00:43:33 · v1.0.0
Findings: 5 critical / 3 high / 11 medium / 8 low

## File, startup and registry findings (each one is a false positive unless proven otherwise)

| Score | Severity | Title | Path | Why |
|---:|---|---|---|---|
| 100 | Critical | Trojan:Win32/Gracing.I: provjobd.exe3442442069 | `C:\Users\RUNNER~1\AppData\Local\Temp\provjobd.exe3442442069` | Microsoft Defender detects it as Trojan:Win32/Gracing.I; A program renamed to "provjobd.exe3442442069" so it doesn't look like one; Kovert Intel rule "Cryptocurrency miner" (xmrig, randomx) — see note [[xmrig-miner]]; Not digitally signed; Located in a user-writable folder (common malware location); Has 1 active internet connection; Created recently (Dec 20); Currently running |
| 100 | Critical | Trojan:Win32/Gracing.I: provjobd.exe3442442069 | `C:\Users\runneradmin\AppData\Local\Temp\provjobd.exe3442442069` | Microsoft Defender detects it as Trojan:Win32/Gracing.I; A program renamed to "provjobd.exe3442442069" so it doesn't look like one; Kovert Intel rule "Cryptocurrency miner" (xmrig, randomx) — see note [[xmrig-miner]]; Not digitally signed; Located in a user-writable folder (common malware location); Created recently (Dec 20) |

## Settings and other findings

- **Critical** Risky Defender path exclusion — Excludes an entire drive — Defender can't see anything on it
- **Critical** Risky Defender path exclusion — Excludes an entire drive — Defender can't see anything on it
- **Critical** Real-time protection is OFF — Nothing is scanning files as they're downloaded or run. Malware often turns this off.
- **High** Behavior monitoring is OFF — Defender can't watch programs for malicious behaviour.
- **High** Download scanning is OFF — Files downloaded from the internet aren't scanned.
- **High** Google Chrome 159.0.8154.59 has 7 known high-severity vulnerabilities — These are published security flaws in this version of Google Chrome. Updating to 159.0.8154.107 or newer fixes them. Apps that open web pages, files or remote connections are the usual way attackers get in.
- **Medium** Tamper Protection is off — Without it, malware can silently disable Defender. Windows only lets you turn this on yourself.
- **Medium** Network Protection is off — Network Protection blocks connections to malicious and phishing websites in every browser and app.
- **Medium** Potentially unwanted app (PUA) blocking is off — Blocks adware, bundleware, crypto miners and junk installers before they install.
- **Medium** Cloud-delivered protection is off — Cloud protection identifies brand-new threats within seconds.
- **Medium** UAC never prompts administrators — Programs can elevate silently.
- **Medium** Unknown root certificate is trusted: pkrvmezex9ujbcy — Something added this root certificate, which lets whoever holds its key fake any website and read HTTPS traffic on this PC, or sign programs Windows will trust. If you don't recognise it (a work VPN, a school network, a dev tool you use), remove it.
- **Medium** Event log: Uncommon Userinit Child Process — Detects uncommon "userinit.exe" child processes, which could be a sign of uncommon shells or login scripts used for persistence. Windows recorded this on this PC recently. If you (or a program you trust) did this on purpose, you can ignore it; otherwise run a Full scan.
- **Medium** Event log: External Remote SMB Logon from Public IP — Detects successful logon from public IP address via SMB. This can indicate a publicly-exposed SMB port. Windows recorded this on this PC recently. If you (or a program you trust) did this on purpose, you can ignore it; otherwise run a Full scan.
- **Medium** Event log: Important Windows Eventlog Cleared — Detects the clearing of one of the Windows Core Eventlogs. e.g. caused by "wevtutil cl" command execution Windows recorded this on this PC recently. If you (or a program you trust) did this on purpose, you can ignore it; otherwise run a Full scan.
- **Medium** Event log: Important Log File Cleared — Somebody cleared an imporant event log. Windows recorded this on this PC recently. If you (or a program you trust) did this on purpose, you can ignore it; otherwise run a Full scan.
- **Medium** Event log: Windows Defender Real-time Protection Disabled — Detects disabling of Windows Defender Real-time Protection. As this event doesn't contain a lot of information on who initiated this action you might want to reduce it to a "medium" level if this occurs too many times in your environment Windows recorded this on this PC recently. If you (or a program you trust) did this on purpose, you can ignore it; otherwise run a Full scan.
- **Low** Kovert Shield v1.0.243 is available — You're on v1.0.0. Updates add new detections, fewer false alarms and tuning rules.
- **Low** Script scanning (AMSI) has a non-standard setting — HKLM\SOFTWARE\Microsoft\AMSI\FeatureBits is set to 1. Windows doesn't set this by default; it changes whether unsigned script-scanning providers may load. If you didn't set it, delete the value.
- **Low** Secure Boot is off — Secure Boot stops boot-level malware (bootkits) from loading before Windows and your antivirus. Turn it on in your PC's BIOS/UEFI setup (usually the Boot or Security tab → Secure Boot → Enabled, with Windows UEFI mode). Kovert Shield never changes firmware settings for you.
- **Low** No TPM 2.0 security chip is turned on — The TPM protects BitLocker keys and Windows Hello, and lets games check your PC hasn't been tampered with. Most PCs from the last few years have one: enable it in the BIOS (often called fTPM on AMD or PTT on Intel).
- **Low** Memory Integrity (core isolation) is off — Memory Integrity stops malicious and vulnerable drivers from taking over Windows' kernel. If Windows refuses to turn it on, it lists the old drivers in the way; update or remove those first.
- **Low** Remote Desktop is turned on — If you don't remote into this PC, turning it off removes a common attack path.
- **Low** A certificate named after this PC is a trusted root: runnervm8z2it — Usually made by a service on this PC (remote desktop, a local web server or a dev tool) for its own HTTPS. It's still trusted for every website, so if you don't know what made it, remove it; the service makes a new one if it needs it.
- **Low** Event log: Execution of Suspicious File Type Extension — Detects whether the image specified in a process creation event doesn't refer to an ".exe" (or other known executable extension) file. This can be caused by process ghosting or other unorthodox methods to start a process. This rule might require some initial baselining to align with some third party tooling in the user environment. Windows recorded this on this PC recently. If you (or a program you trust) did this on purpose, you can ignore it; otherwise run a Full scan.
- **Info** Event log: Process Ran With High Privilege — Malware may generate a 4673 event (A privileged service was called) when dumping hashes or wiping disk.  For example, mimikatz will generate 4 logs using SeTcbPrivilege (Act as part of the OS.)  Disk wipers like bcwipe will also generate this. More legitimate filepaths may have to be added to the filter. This is marked as a medium alert as there is a high possibility for false positives. Windows recorded this on this PC recently. If you (or a program you trust) did this on purpose, you can ignore it; otherwise run a Full scan.
- **Info** Event log: Suspicious Remote Logon with Explicit Credentials — Detects suspicious processes logging on with explicit credentials Windows recorded this on this PC recently. If you (or a program you trust) did this on purpose, you can ignore it; otherwise run a Full scan.
- **Info** Event log: Password Reset By Admin — A user accounts password was changed by another account. The current password is not required to reset the password. An adversary might change the password of another account to lock out legitimate users or gain access to the account. This could be done if the account controlled by the attacker has permission to change the password, or as a step in attacks like Pass the Cert. Windows recorded this on this PC recently. If you (or a program you trust) did this on purpose, you can ignore it; otherwise run a Full scan.
- **Info** Event log: Uncommon New Firewall Rule Added In Windows Firewall Exception List — Detects when a rule has been added to the Windows Firewall exception list Windows recorded this on this PC recently. If you (or a program you trust) did this on purpose, you can ignore it; otherwise run a Full scan.
- **Info** Event log: OpenSSH Server Listening On Socket — Detects scenarios where an attacker enables the OpenSSH server and server starts to listening on SSH socket. Windows recorded this on this PC recently. If you (or a program you trust) did this on purpose, you can ignore it; otherwise run a Full scan.
- **Info** Event log: Usage Of Web Request Commands And Cmdlets - ScriptBlock — Detects the use of various web request commands with commandline tools and Windows PowerShell cmdlets (including aliases) via PowerShell scriptblock logs Windows recorded this on this PC recently. If you (or a program you trust) did this on purpose, you can ignore it; otherwise run a Full scan.
- **Info** Event log: Extracting Information with PowerShell — Adversaries may search local file systems and remote file shares for files containing insecurely stored credentials. These can be files created by users to store their own credentials, shared credential stores for a group of individuals, configuration files containing passwords for a system or service, or source code/binary files containing embedded passwords. Windows recorded this on this PC recently. If you (or a program you trust) did this on purpose, you can ignore it; otherwise run a Full scan.
- **Info** Event log: Powershell Create Scheduled Task — Adversaries may abuse the Windows Task Scheduler to perform task scheduling for initial or recurring execution of malicious code Windows recorded this on this PC recently. If you (or a program you trust) did this on purpose, you can ignore it; otherwise run a Full scan.
- **Info** Event log: Log File Cleared — Somebody cleared an imporant event log. Windows recorded this on this PC recently. If you (or a program you trust) did this on purpose, you can ignore it; otherwise run a Full scan.
- **Info** Event log: Suspicious Non PowerShell WSMAN COM Provider — Detects suspicious use of the WSMAN provider without PowerShell.exe as the host application. Windows recorded this on this PC recently. If you (or a program you trust) did this on purpose, you can ignore it; otherwise run a Full scan.
- **Info** Event log: AppX Located in Known Staging Directory Added to Deployment Pipeline — Detects an appx package that was added to the pipeline of the "to be processed" packages that is located in a known folder often used as a staging directory. Windows recorded this on this PC recently. If you (or a program you trust) did this on purpose, you can ignore it; otherwise run a Full scan.
- **Info** Event log: AppX Located in Uncommon Directory Added to Deployment Pipeline — Detects an appx package that was added to the pipeline of the "to be processed" packages that is located in uncommon locations. Windows recorded this on this PC recently. If you (or a program you trust) did this on purpose, you can ignore it; otherwise run a Full scan.

## Speed

00:43:33 · 177,887 files · 68 files/s · 4 logical CPUs · peak memory 3,426 MB · managed heap 509 MB · full GCs 277

Memory: peak private 2,447 MB · private now 785 MB · working set now 766 MB · GC committed 655 MB · GC fragmented 224 MB · large objects 272 MB · allocated in total 329,833 MB · GCs 3,713/585/277

Cache: hashes/signatures 517 reused, 180,698 worked out; contents 0 reused, 29,932 read; 174,650 entries kept

| Phase | Seconds |
|---|---:|
| File system | 2,545.5 |
| Pre-scan checks | 26.6 |
| Windows security settings | 10.4 |
| Check for updates | 7.2 |
| Heuristic analysis | 5.3 |
| Paste-and-run attacks | 5.3 |
| Drivers | 4.6 |
| Vulnerabilities | 4.0 |
| Memory & processes | 2.0 |
| Startup & persistence | 1.4 |
| App & browser tampering | 0.3 |
| Registry | 0.1 |
| Defender exclusions | 0.0 |
| Code editor extensions | 0.0 |
| ↳ Finding files | 366.1 |
| ↳ Asking Defender | 2.6 |
| ↳ Reading files | 2,179.4 |

Thread time (summed over scan threads):

| Work | Seconds | Calls | ms per call |
|---|---:|---:|---:|
| Stamp | 19.0 | 386,283 | 0.05 |
| Hash | 1,368.2 | 58,955 | 23.21 |
| Signature | 4,603.4 | 122,231 | 37.66 |
| Content | 2,495.9 | 29,944 | 83.35 |
| Archive | 5.9 | 2 | 2,943.92 |
| Defender | 7.3 | 30 | 244.32 |
| Embedded | 4,018.0 | 122,231 | 32.87 |
| Catalog | 482.7 | 11,738 | 41.12 |
| Certificate | 97.1 | 110,493 | 0.88 |
| ProgramRead | 41.9 | 5,156 | 8.12 |
| Yara | 1,596.2 | 30,523 | 52.29 |
| Rules | 194.7 | 31,263 | 6.23 |
| Indicators | 91.6 | 704,236 | 0.13 |

## Second file scan (same files, cache filled by the first)

00:00:52 · 177,896 files · 3,407 files/s · 4 logical CPUs · peak memory 3,426 MB · managed heap 559 MB · full GCs 278

Memory: peak private 2,447 MB · private now 846 MB · working set now 833 MB · GC committed 690 MB · GC fragmented 114 MB · large objects 248 MB · allocated in total 332,277 MB · GCs 3,743/598/278

Cache: hashes/signatures 180,160 reused, 532 worked out; contents 29,891 reused, 40 read; 175,154 entries kept

| Phase | Seconds |
|---|---:|
| File system | 51.9 |
| ↳ Finding files | 41.3 |
| ↳ Reading files | 10.7 |

Thread time (summed over scan threads):

| Work | Seconds | Calls | ms per call |
|---|---:|---:|---:|
| Stamp | 11.1 | 175,702 | 0.06 |
| Hash | 0.0 | 52 | 0.34 |
| Signature | 5.6 | 967 | 5.81 |
| Content | 3.2 | 52 | 61.42 |
| Archive | 8.5 | 2 | 4,245.21 |
| Defender | 0.0 | 0 | 0.00 |
| Embedded | 4.4 | 967 | 4.51 |
| Catalog | 0.2 | 31 | 7.53 |
| Certificate | 1.0 | 936 | 1.08 |
| ProgramRead | 0.1 | 31 | 4.51 |
| Yara | 1.9 | 52 | 35.62 |
| Rules | 0.4 | 52 | 8.60 |
| Indicators | 0.2 | 52 | 3.32 |
