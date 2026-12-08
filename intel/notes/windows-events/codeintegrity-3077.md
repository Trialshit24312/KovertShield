---
title: CodeIntegrity 3077 — ValidateSIPolicy
type: windows-event
tags:
- windows-event
- codeintegrity
aliases:
- '3077'
- CodeIntegrity 3077
- event 3077
- event id 3077
source: Windows 11 24H2 event manifests via nasbench/EVTX-ETW-Resources (MIT); field
  notes from OTRF OSSEM-DD (MIT)
---
# CodeIntegrity 3077 — ValidateSIPolicy

**Log:** `Microsoft-Windows-CodeIntegrity/Operational` · **Provider:** Microsoft-Windows-CodeIntegrity · **Level:** Error

Blocked/unsigned driver and image loads, vulnerable-driver blocklist hits, HVCI/WDAC decisions.

**What Windows writes:**

> Code Integrity determined that a process ({Process Name}) attempted to load {File Name} that did not meet the {Requested Signing Level} signing level requirements or violated code integrity policy (Policy ID:{PolicyGUID}).

| Field | Meaning |
|---|---|
| `FileNameLength` |  |
| `File Name` |  |
| `ProcessNameLength` |  |
| `Process Name` |  |
| `Requested Signing Level` |  |
| `Validated Signing Level` |  |
| `Status` | NTSTATUS failure code (e.g. 0xC000006D bad user/password) |
| `SHA1 Hash Size` |  |
| `SHA1 Hash` |  |
| `SHA256 Hash Size` |  |
| `SHA256 Hash` |  |
| `SHA1 Flat Hash Size` |  |
| `SHA1 Flat Hash` |  |
| `SHA256 Flat Hash Size` |  |
| `SHA256 Flat Hash` |  |
| `USN` |  |
| `SI Signing Scenario` |  |
| `PolicyNameLength` |  |
| `PolicyName` |  |
| `PolicyIDLength` |  |
| `PolicyID` |  |
| `PolicyHashSize` |  |
| `PolicyHash` |  |
| `OriginalFileNameLength` |  |
| `OriginalFileName` | Name from the PE version resource - survives renaming |
| `InternalNameLength` |  |
| `InternalName` |  |
| `FileDescriptionLength` |  |
| `FileDescription` |  |
| `ProductNameLength` |  |
| `ProductName` |  |
| `FileVersion` |  |
| `PolicyGUID` |  |
| `UserWriteable` |  |
| `PackageFamilyNameLength` |  |
| `PackageFamilyName` |  |

**Rules that use it:** 1 SigmaHQ and 0 Hayabusa rules in the Kovert Intel vault. Kovert Shield reads this log in the Threat Hunt scan (event-log hunt).

---
*From Microsoft's event manifests (via EVTX-ETW-Resources, MIT) and OSSEM (MIT).*
