# Kovert Shield false-positive audit — 2026-12-02 13:53 UTC

Full scan of a clean GitHub Windows runner · 145,753 files · 00:32:36 · v1.0.0
Findings: 4 critical / 3 high / 6 medium / 2 low

## File, startup and registry findings (each one is a false positive unless proven otherwise)

| Score | Severity | Title | Path | Why |
|---:|---|---|---|---|
| 100 | Critical | Trojan:Win32/Gracing.I: provjobd.exe1490429455 | `C:\Users\RUNNER~1\AppData\Local\Temp\provjobd.exe1490429455` | Microsoft Defender detects it as Trojan:Win32/Gracing.I; A program disguised with a ".exe1490429455" extension; Not digitally signed; Located in a user-writable folder (common malware location); Has 1 active internet connection(s); Created recently (Dec 2); Currently running |
| 69 | High | Likely malicious: hosted-compute-agent | `C:\ProgramData\GitHub\HostedComputeAgent\hosted-compute-agent` | Highly compressed/encrypted code (entropy 8.0); Starts automatically (Scheduled task: \HostedComputeAgent); Not digitally signed; A program with no file extension; Located in a user-writable folder (common malware location); Has 1 active internet connection(s); Can inject code into other processes (WriteProcessMemory, SetThreadContext); Currently running |
| 47 | Medium | Suspicious file: primer.exe | `C:\ProgramData\GitHub\Primer\primer.exe` | Highly compressed/encrypted code (entropy 8.0); Starts automatically (Scheduled task: \primer); Not digitally signed; Located in a user-writable folder (common malware location) |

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
- **Low** Kovert Shield v1.0.34 is available — You're on v1.0.0. Updates add new detections, fewer false alarms and tuning rules.
- **Low** Remote Desktop is turned on — If you don't remote into this PC, turning it off removes a common attack path.
