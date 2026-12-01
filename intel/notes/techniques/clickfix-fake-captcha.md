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

Traces: the RunMRU registry key (`HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU`) keeps the
pasted command; see [[encoded-powershell]], [[lolbins]].

**MITRE ATT&CK:** [[T1204.004]], [[T1204]]
