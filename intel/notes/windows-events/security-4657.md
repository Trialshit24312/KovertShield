---
title: Security 4657 — Event ID 4657 A registry value was modified
type: windows-event
tags:
- windows-event
- security
aliases:
- '4657'
- Security 4657
- event 4657
- event id 4657
source: Windows 11 24H2 event manifests via nasbench/EVTX-ETW-Resources (MIT); field
  notes from OTRF OSSEM-DD (MIT)
---
# Security 4657 — Event ID 4657 A registry value was modified

**Log:** `Security` · **Provider:** Microsoft-Windows-Security-Auditing · **Level:** Information

Windows' own audit log: logons, process creation (4688), account and policy changes, object access.

This event generates when a registry key value was modified. It doesn't generate when a registry key was modified. This event generates only if "Set Value" auditing is set in registry key's SACL.

**What Windows writes:**

> A registry value was modified.
> Subject:
>  Security ID: {SubjectUserSid}
>  Account Name: {SubjectUserName}
>  Account Domain: {SubjectDomainName}
>  Logon ID: {SubjectLogonId}
> Object:
>  Object Name: {ObjectName}
>  Object Value Name: {ObjectValueName}
>  Handle ID: {HandleId}
>  Operation Type: {OperationType}
> Process Information:
>  Process ID: {ProcessId}
>  Process Name: {ProcessName}
> Change Information:
>  Old Value Type: {OldValueType}
>  Old Value: {OldValue}
>  New Value Type: {NewValueType}
>  New Value: {NewValue}

| Field | Meaning |
|---|---|
| `SubjectUserSid` | SID of account that requested the "modify registry value" operation. |
| `SubjectUserName` | the name of the account that requested the "modify registry value" operation. |
| `SubjectDomainName` | subject's domain or computer name. |
| `SubjectLogonId` | hexadecimal value that can help you correlate this event with recent events that might contain the same Logon ID |
| `ObjectName` | full path and name of the registry key which value was modified. |
| `ObjectValueName` | the name of modified registry key value. |
| `HandleId` | hexadecimal value of a handle to Object Name. |
| `OperationType` | the type of performed operation with registry key value. |
| `OldValueType` | old type of changed registry key value. |
| `OldValue` | old value for changed registry key value. |
| `NewValueType` | new type of changed registry key value. |
| `NewValue` | new value for changed registry key value. |
| `ProcessId` | hexadecimal Process ID of the process through which the registry key value was modified. |
| `ProcessName` | full path and the name of the executable for the process. |

**Rules that use it:** 5 SigmaHQ and 0 Hayabusa rules in the Kovert Intel vault. Kovert Shield reads this log in the Threat Hunt scan (event-log hunt).

---
*From Microsoft's event manifests (via EVTX-ETW-Resources, MIT) and OSSEM (MIT).*
