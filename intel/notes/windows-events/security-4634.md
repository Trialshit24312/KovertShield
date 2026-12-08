---
title: Security 4634 — An account was logged off
type: windows-event
tags:
- windows-event
- security
aliases:
- '4634'
- Security 4634
- event 4634
- event id 4634
source: Windows 11 24H2 event manifests via nasbench/EVTX-ETW-Resources (MIT); field
  notes from OTRF OSSEM-DD (MIT)
---
# Security 4634 — An account was logged off

**Log:** `Security` · **Provider:** Microsoft-Windows-Security-Auditing · **Level:** Information

Windows' own audit log: logons, process creation (4688), account and policy changes, object access.

This event shows that logon session was terminated and no longer exists.

**What Windows writes:**

> An account was logged off.
> Subject:
>  Security ID: {TargetUserSid}
>  Account Name: {TargetUserName}
>  Account Domain: {TargetDomainName}
>  Logon ID: {TargetLogonId}
> Logon Type: {LogonType}
> This event is generated when a logon session is destroyed. It may be positively correlated with a logon event using the Logon ID value. Logon IDs are only unique between reboots on the same computer.

| Field | Meaning |
|---|---|
| `TargetUserSid` | SID of account that was logged off. |
| `TargetUserName` | the name of the account that was logged off |
| `TargetDomainName` | subject's domain or computer name. |
| `TargetLogonId` | hexadecimal value that can help you correlate this event with recent events that might contain the same Logon ID |
| `LogonType` | the type of logon which was performed. |

**Rules that use it:** 1 SigmaHQ and 2 Hayabusa rules in the Kovert Intel vault. Kovert Shield reads this log in the Threat Hunt scan (event-log hunt).

---
*From Microsoft's event manifests (via EVTX-ETW-Resources, MIT) and OSSEM (MIT).*
