# Kovert Shield false-positive audit — 2026-12-14 00:01 UTC

Full scan of a clean GitHub Windows runner · 180,306 files · 00:52:03 · v1.0.0
Findings: 4 critical / 3 high / 9 medium / 7 low

## File, startup and registry findings (each one is a false positive unless proven otherwise)

| Score | Severity | Title | Path | Why |
|---:|---|---|---|---|
| 100 | Critical | Trojan:Win32/Gracing.I: provjobd.exe1824446585 | `C:\Users\RUNNER~1\AppData\Local\Temp\provjobd.exe1824446585` | Microsoft Defender detects it as Trojan:Win32/Gracing.I; A program disguised with a ".exe1824446585" extension; Kovert Intel rule "Cryptocurrency miner" (xmrig, randomx) — see note [[xmrig-miner]]; Not digitally signed; Located in a user-writable folder (common malware location); Created recently (Dec 13); Currently running |
| 44 | Medium | %mypath%\. @0x4D: windeployqt.debug.bat | `C:\vcpkg\ports\qtbase\windeployqt.debug.bat` | YARA rule ELCEEF_BAT_Begin_Substring_Env: Detects suspicious substring syntax at the begining of batch script (by marcin@ulikowski.pl, MIT) — matched @echo off.setlocal enabledelayedexpansio @0x0, :~0,-1%.set BAKCD=!CD!.cd /D "%mypath%\. @0x4D; Created recently (Dec 8) |
| 44 | Medium | %mypath%\. @0x4D: windeployqt.debug.bat | `C:\vcpkg\ports\qttools\windeployqt.debug.bat` | YARA rule ELCEEF_BAT_Begin_Substring_Env: Detects suspicious substring syntax at the begining of batch script (by marcin@ulikowski.pl, MIT) — matched @echo off.setlocal enabledelayedexpansio @0x0, :~0,-1%.set BAKCD=!CD!.cd /D "%mypath%\. @0x4D; Created recently (Dec 8) |

## Settings and other findings

- **Critical** Risky Defender path exclusion — Excludes an entire drive — Defender can't see anything on it
- **Critical** Risky Defender path exclusion — Excludes an entire drive — Defender can't see anything on it
- **Critical** Real-time protection is OFF — Nothing is scanning files as they're downloaded or run. Malware often turns this off.
- **High** Behavior monitoring is OFF — Defender can't watch programs for malicious behaviour.
- **High** Download scanning is OFF — Files downloaded from the internet aren't scanned.
- **High** Google Chrome 158.0.8127.108 has 3 known high-severity vulnerabilities — These are published security flaws in this version of Google Chrome. Updating to 159.0.8154.58 or newer fixes them. Apps that open web pages, files or remote connections are the usual way attackers get in.
- **Medium** Tamper Protection is off — Without it, malware can silently disable Defender. Windows only lets you turn this on yourself.
- **Medium** Network Protection is off — Network Protection blocks connections to malicious and phishing websites in every browser and app.
- **Medium** Potentially unwanted app (PUA) blocking is off — Blocks adware, bundleware, crypto miners and junk installers before they install.
- **Medium** Cloud-delivered protection is off — Cloud protection identifies brand-new threats within seconds.
- **Medium** UAC never prompts administrators — Programs can elevate silently.
- **Medium** Mozilla Firefox (x64 en-US) 161.0.1 has 1 known high-severity vulnerability — These are published security flaws in this version of Mozilla Firefox. Updating to 162.0 or newer fixes them. Apps that open web pages, files or remote connections are the usual way attackers get in.
- **Medium** Unknown root certificate is trusted: pkrvmevbzvdiohq — Something added this root certificate, which lets whoever holds its key fake any website and read HTTPS traffic on this PC, or sign programs Windows will trust. If you don't recognise it (a work VPN, a school network, a dev tool you use), remove it.
- **Low** Kovert Shield v1.0.160 is available — You're on v1.0.0. Updates add new detections, fewer false alarms and tuning rules.
- **Low** Script scanning (AMSI) has a non-standard setting — HKLM\SOFTWARE\Microsoft\AMSI\FeatureBits is set to 1. Windows doesn't set this by default; it changes whether unsigned script-scanning providers may load. If you didn't set it, delete the value.
- **Low** Secure Boot is off — Secure Boot stops boot-level malware (bootkits) from loading before Windows and your antivirus. Turn it on in your PC's BIOS/UEFI setup (usually the Boot or Security tab → Secure Boot → Enabled, with Windows UEFI mode). Kovert Shield never changes firmware settings for you.
- **Low** No TPM 2.0 security chip is turned on — The TPM protects BitLocker keys and Windows Hello, and lets games check your PC hasn't been tampered with. Most PCs from the last few years have one: enable it in the BIOS (often called fTPM on AMD or PTT on Intel).
- **Low** Memory Integrity (core isolation) is off — Memory Integrity stops malicious and vulnerable drivers from taking over Windows' kernel. If Windows refuses to turn it on, it lists the old drivers in the way; update or remove those first.
- **Low** Remote Desktop is turned on — If you don't remote into this PC, turning it off removes a common attack path.
- **Low** A certificate named after this PC is a trusted root: runnervm97w80 — Usually made by a service on this PC (remote desktop, a local web server or a dev tool) for its own HTTPS. It's still trusted for every website, so if you don't know what made it, remove it; the service makes a new one if it needs it.
