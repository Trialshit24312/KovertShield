---
title: ClickFix / fake CAPTCHA
type: technique
tags: [initial-access, social-engineering, powershell]
severity: high
---
# ClickFix (fake "verify you are human")

A web page shows a fake CAPTCHA or error and tells you to press **Win + R**, then **Ctrl + V**, then **Enter**. The page
already copied a malicious command (PowerShell or `mshta`) to your clipboard. Running it downloads a stealer such as
[[lumma-stealer]]. **No real website ever asks you to paste commands into Run.**

## The 2026 family
ClickFix is now the second most common way in after phishing, and it is sold as a service. Variants (all "you run it
yourself", so download protection never sees a file):
- **FileFix** — paste into File Explorer's address bar instead of Win+R (often disguised as a file path).
- **CrashFix** — the page deliberately crashes your browser, then offers a "fix" command; seen abusing the old
  `finger.exe` tool to fetch the next command from a server.
- **TerminalFix / InstallFix / LLMshare** — paste into PowerShell or Terminal, fake installers for AI tools, or
  malicious "shared" chatbot answers.
- Commands end with a comment such as `# I am not a robot - Verification ID 1234` so only the harmless-looking
  part shows in the box; newer ones pad with spaces, or use `conhost --headless` to stay invisible.

## Traces Kovert Shield checks
- Run box history: `HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU`
- Explorer address bar: `...\Explorer\TypedPaths` (FileFix)
- PowerShell history: `%APPDATA%\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt`

The scanner rates every entry ([[encoded-powershell]], [[lolbins]]), and Kovert Guard watches the Run box live:
a dangerous paste raises an alert within seconds, and the command itself is usually stopped by the process watcher.

Sources: Microsoft Security blog (CrashFix, Jan 2026); BleepingComputer "ClickFix has never been bigger" (2026);
Check Point / Acronis on FileFix in the wild (2025).

**MITRE ATT&CK:** [[T1204.004]], [[T1204]]
