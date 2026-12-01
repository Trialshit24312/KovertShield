---
title: Encoded / hidden PowerShell
type: technique
tags: [execution, powershell, evasion]
---
# Encoded and hidden PowerShell

`powershell -w hidden -enc <Base64>` runs a hidden window with an encoded script so nothing readable appears in the
command line. Often combined with `IEX (New-Object Net.WebClient).DownloadString(...)` to run code straight from the internet.
Kovert Shield checks running processes, startup entries and scripts for these patterns. Related: [[amsi-bypass]], [[lolbins]].

**MITRE ATT&CK:** [[T1059.001]], [[T1027]]
