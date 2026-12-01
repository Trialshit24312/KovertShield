---
title: DLL side-loading
type: technique
tags: [execution, evasion, persistence]
---
# DLL side-loading

A legitimate signed program is copied next to a malicious DLL with the name it expects; the trusted program loads the
attacker's code. Kovert Shield flags unsigned DLLs loaded from user-writable folders into running programs.

**MITRE ATT&CK:** [[T1574.002]], [[T1574.001]]
