# Kovert Shield false-positive audit — 2026-12-06 17:11 UTC

Full scan of a clean GitHub Windows runner · 145,680 files · 00:34:30 · v1.0.0
Findings: 4 critical / 3 high / 6 medium / 8 low

## File, startup and registry findings (each one is a false positive unless proven otherwise)

| Score | Severity | Title | Path | Why |
|---:|---|---|---|---|
| 100 | Critical | Trojan:Win32/Gracing.I: provjobd.exe2890840046 | `C:\Users\RUNNER~1\AppData\Local\Temp\provjobd.exe2890840046` | Microsoft Defender detects it as Trojan:Win32/Gracing.I; A program disguised with a ".exe2890840046" extension; Not digitally signed; Located in a user-writable folder (common malware location); Has 1 active internet connection(s); Created recently (Dec 6); Currently running |
| 73 | High | Likely malicious: hosted-compute-agent | `C:\ProgramData\GitHub\HostedComputeAgent\hosted-compute-agent` | Highly compressed/encrypted code (entropy 8.0); Starts automatically (Scheduled task: \HostedComputeAgent); Not digitally signed; A program with no file extension; Located in a user-writable folder (common malware location); Has 2 active internet connection(s); Can inject code into other processes (WriteProcessMemory, SetThreadContext); Created recently (Nov 30); Currently running |
| 51 | Medium | Suspicious file: primer.exe | `C:\ProgramData\GitHub\Primer\primer.exe` | Highly compressed/encrypted code (entropy 8.0); Starts automatically (Scheduled task: \primer); Not digitally signed; Located in a user-writable folder (common malware location); Created recently (Nov 30) |
| 31 | Low | Suspicious file: dockerd.exe | `C:\Windows\system32\dockerd.exe` | Starts automatically (Service: docker); Not digitally signed; Created recently (Nov 29); Currently running |
| 20 | Low | Remote-access tool running: Teramind | `C:\Windows\System32\dwm.exe` | Teramind is a remote-access tool (RMM, listed by LOLRMM); Running: C:\Windows\System32\dwm.exe |

## Settings and other findings

- **Critical** Risky Defender path exclusion — Excludes an entire drive — Defender can't see anything on it
- **Critical** Risky Defender path exclusion — Excludes an entire drive — Defender can't see anything on it
- **Critical** Real-time protection is OFF — Nothing is scanning files as they're downloaded or run. Malware often turns this off.
- **High** Behavior monitoring is OFF — Defender can't watch programs for malicious behaviour.
- **High** Download scanning is OFF — Files downloaded from the internet aren't scanned.
- **Medium** Tamper Protection is off — Without it, malware can silently disable Defender. Windows only lets you turn this on yourself.
- **Medium** Network Protection is off — Network Protection blocks connections to malicious and phishing websites in every browser and app.
- **Medium** Potentially unwanted app (PUA) blocking is off — Blocks adware, bundleware, crypto miners and junk installers before they install.
- **Medium** Cloud-delivered protection is off — Cloud protection identifies brand-new threats within seconds.
- **Medium** UAC never prompts administrators — Programs can elevate silently.
- **Low** Kovert Shield v1.0.98 is available — You're on v1.0.0. Updates add new detections, fewer false alarms and tuning rules.
- **Low** Script scanning (AMSI) has a non-standard setting — HKLM\SOFTWARE\Microsoft\AMSI\FeatureBits is set to 1. Windows doesn't set this by default; it changes whether unsigned script-scanning providers may load. If you didn't set it, delete the value.
- **Low** Secure Boot is off — Secure Boot stops boot-level malware (bootkits) from loading before Windows and your antivirus. Turn it on in your PC's BIOS/UEFI setup (usually the Boot or Security tab → Secure Boot → Enabled, with Windows UEFI mode). Kovert Shield never changes firmware settings for you.
- **Low** No TPM 2.0 security chip is turned on — The TPM protects BitLocker keys and Windows Hello, and lets games check your PC hasn't been tampered with. Most PCs from the last few years have one: enable it in the BIOS (often called fTPM on AMD or PTT on Intel).
- **Low** Memory Integrity (core isolation) is off — Memory Integrity stops malicious and vulnerable drivers from taking over Windows' kernel. If Windows refuses to turn it on, it lists the old drivers in the way; update or remove those first.
- **Low** Remote Desktop is turned on — If you don't remote into this PC, turning it off removes a common attack path.
