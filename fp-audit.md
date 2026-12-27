# Kovert Shield false-positive audit — 2026-12-27 15:31 UTC

Full scan of a clean GitHub Windows runner · 177,830 files · 00:43:44 · v1.0.0
Findings: 5 critical / 3 high / 10 medium / 8 low

## File, startup and registry findings (each one is a false positive unless proven otherwise)

| Score | Severity | Title | Path | Why |
|---:|---|---|---|---|
| 100 | Critical | Trojan:Win32/Gracing.I: provjobd.exe1889006922 | `C:\Users\RUNNER~1\AppData\Local\Temp\provjobd.exe1889006922` | Microsoft Defender detects it as Trojan:Win32/Gracing.I; A program renamed to "provjobd.exe1889006922" so it doesn't look like one; Kovert Intel rule "Cryptocurrency miner" (xmrig, randomx) — see note [[xmrig-miner]]; Not digitally signed; Located in a user-writable folder (common malware location); Has 1 active internet connection; Created recently (Dec 27); Currently running |
| 100 | Critical | Trojan:Win32/Gracing.I: provjobd.exe1889006922 | `C:\Users\runneradmin\AppData\Local\Temp\provjobd.exe1889006922` | Microsoft Defender detects it as Trojan:Win32/Gracing.I; A program renamed to "provjobd.exe1889006922" so it doesn't look like one; Kovert Intel rule "Cryptocurrency miner" (xmrig, randomx) — see note [[xmrig-miner]]; Not digitally signed; Located in a user-writable folder (common malware location); Created recently (Dec 27) |

## Settings and other findings

- **Critical** Risky Defender path exclusion — Excludes an entire drive — Defender can't see anything on it
- **Critical** Risky Defender path exclusion — Excludes an entire drive — Defender can't see anything on it
- **Critical** Real-time protection is OFF — Nothing is scanning files as they're downloaded or run. Malware often turns this off.
- **High** Behavior monitoring is OFF — Defender can't watch programs for malicious behaviour.
- **High** Download scanning is OFF — Files downloaded from the internet aren't scanned.
- **High** Google Chrome 159.0.8154.59 has 51 known high-severity vulnerabilities — These are published security flaws in this version of Google Chrome. Updating to 159.0.8154.112 or newer fixes them. Apps that open web pages, files or remote connections are the usual way attackers get in.
- **Medium** Tamper Protection is off — Without it, malware can silently disable Defender. Windows only lets you turn this on yourself.
- **Medium** Network Protection is off — Network Protection blocks connections to malicious and phishing websites in every browser and app.
- **Medium** Potentially unwanted app (PUA) blocking is off — Blocks adware, bundleware, crypto miners and junk installers before they install.
- **Medium** Cloud-delivered protection is off — Cloud protection identifies brand-new threats within seconds.
- **Medium** UAC never prompts administrators — Programs can elevate silently.
- **Medium** Unknown root certificate is trusted: pkrvmezex9ujbcy — Something added this root certificate, which lets whoever holds its key fake any website and read HTTPS traffic on this PC, or sign programs Windows will trust. If you don't recognise it (a work VPN, a school network, a dev tool you use), remove it.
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

00:43:44 · 177,830 files · 68 files/s · 4 logical CPUs · peak memory 3,788 MB · managed heap 319 MB · full GCs 263

Memory: peak private 2,908 MB · private now 750 MB · working set now 733 MB · GC committed 686 MB · GC fragmented 166 MB · large objects 205 MB · allocated in total 190,983 MB · GCs 8,619/834/263

Cache: hashes/signatures 511 reused, 180,634 worked out; contents 0 reused, 29,930 read; 174,588 entries kept

| Phase | Seconds |
|---|---:|
| File system | 2,582.2 |
| Paste-and-run attacks | 6.4 |
| Heuristic analysis | 6.3 |
| Windows security settings | 5.8 |
| Pre-scan checks | 5.7 |
| Drivers | 4.9 |
| Vulnerabilities | 4.2 |
| Check for updates | 4.0 |
| Memory & processes | 2.4 |
| Startup & persistence | 1.6 |
| App & browser tampering | 0.4 |
| Registry | 0.1 |
| Defender exclusions | 0.0 |
| Code editor extensions | 0.0 |
| ↳ Finding files | 444.2 |
| ↳ Asking Defender | 3.0 |
| ↳ Reading files | 2,138.0 |

Thread time (summed over scan threads):

| Work | Seconds | Calls | ms per call |
|---|---:|---:|---:|
| Stamp | 32.4 | 386,154 | 0.08 |
| Hash | 1,213.0 | 58,951 | 20.58 |
| Signature | 4,220.0 | 122,171 | 34.54 |
| Content | 2,899.9 | 29,942 | 96.85 |
| Archive | 7.1 | 2 | 3,527.41 |
| Defender | 8.6 | 30 | 286.23 |
| Embedded | 3,621.8 | 122,171 | 29.65 |
| Catalog | 445.7 | 11,737 | 37.97 |
| Certificate | 141.4 | 110,434 | 1.28 |
| ProgramRead | 38.9 | 5,156 | 7.54 |
| Yara | 2,058.1 | 30,521 | 67.43 |
| Rules | 183.2 | 31,261 | 5.86 |
| Indicators | 89.2 | 704,234 | 0.13 |

## Second file scan (same files, cache filled by the first)

00:01:11 · 177,904 files · 2,485 files/s · 4 logical CPUs · peak memory 3,788 MB · managed heap 370 MB · full GCs 264

Memory: peak private 2,908 MB · private now 810 MB · working set now 800 MB · GC committed 698 MB · GC fragmented 226 MB · large objects 241 MB · allocated in total 193,392 MB · GCs 8,761/862/264

Cache: hashes/signatures 180,091 reused, 599 worked out; contents 29,889 reused, 42 read; 175,153 entries kept

| Phase | Seconds |
|---|---:|
| File system | 71.2 |
| ↳ Finding files | 53.1 |
| ↳ Reading files | 18.1 |

Thread time (summed over scan threads):

| Work | Seconds | Calls | ms per call |
|---|---:|---:|---:|
| Stamp | 22.8 | 175,770 | 0.13 |
| Hash | 0.0 | 60 | 0.35 |
| Signature | 9.1 | 1,026 | 8.88 |
| Content | 4.5 | 54 | 83.40 |
| Archive | 10.5 | 2 | 5,244.75 |
| Defender | 0.0 | 0 | 0.00 |
| Embedded | 6.9 | 1,026 | 6.74 |
| Catalog | 0.3 | 31 | 9.84 |
| Certificate | 1.9 | 995 | 1.86 |
| ProgramRead | 0.2 | 31 | 5.23 |
| Yara | 2.8 | 54 | 51.64 |
| Rules | 0.4 | 54 | 7.76 |
| Indicators | 0.2 | 54 | 3.79 |
