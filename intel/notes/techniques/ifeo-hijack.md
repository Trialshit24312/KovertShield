---
title: IFEO debugger hijack
type: technique
tags: [persistence, defense-evasion]
---
# Image File Execution Options hijack

A `Debugger` value under `HKLM\...\Image File Execution Options\<program>.exe` makes Windows launch something else
whenever that program starts — used to run malware or to block security tools from opening.

**MITRE ATT&CK:** [[T1546.012]]
