---
title: PowerShell 4104 — Creating Scriptblock text (
type: windows-event
tags:
- windows-event
- powershell
aliases:
- '4104'
- PowerShell 4104
- event 4104
- event id 4104
source: Windows 11 24H2 event manifests via nasbench/EVTX-ETW-Resources (MIT); field
  notes from OTRF OSSEM-DD (MIT)
---
# PowerShell 4104 — Creating Scriptblock text (

**Log:** `Microsoft-Windows-PowerShell/Operational` · **Provider:** Microsoft-Windows-PowerShell · **Level:** Verbose

Script block logging (4104) and module logging (4103) — where malicious PowerShell shows up de-obfuscated.

**What Windows writes:**

> Creating Scriptblock text ({MessageNumber} of {MessageTotal}):
> {ScriptBlockText}
> ScriptBlock ID: {ScriptBlockId}
> Path: {Path}

| Field | Meaning |
|---|---|
| `MessageNumber` |  |
| `MessageTotal` |  |
| `ScriptBlockText` | PowerShell code (de-obfuscated at run time) |
| `ScriptBlockId` | Joins multi-part script blocks |
| `Path` | Script file path |

**Turn it on:** Windows logs suspicious script blocks automatically; turn on *PowerShell Script Block Logging* in Group Policy to log every block.

**Rules that use it:** 177 SigmaHQ and 2 Hayabusa rules in the Kovert Intel vault. Kovert Shield reads this log in the Threat Hunt scan (event-log hunt).

---
*From Microsoft's event manifests (via EVTX-ETW-Resources, MIT) and OSSEM (MIT).*
