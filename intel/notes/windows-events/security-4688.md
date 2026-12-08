---
title: Security 4688 — A new process has been created
type: windows-event
tags:
- windows-event
- security
aliases:
- '4688'
- Security 4688
- event 4688
- event id 4688
source: Windows 11 24H2 event manifests via nasbench/EVTX-ETW-Resources (MIT); field
  notes from OTRF OSSEM-DD (MIT)
---
# Security 4688 — A new process has been created

**Log:** `Security` · **Provider:** Microsoft-Windows-Security-Auditing · **Level:** Information

Windows' own audit log: logons, process creation (4688), account and policy changes, object access.

**What Windows writes:**

> A new process has been created.
> Creator Subject:
>  Security ID: {SubjectUserSid}
>  Account Name: {SubjectUserName}
>  Account Domain: {SubjectDomainName}
>  Logon ID: {SubjectLogonId}
> Target Subject:
>  Security ID: {TargetUserSid}
>  Account Name: {TargetUserName}
>  Account Domain: {TargetDomainName}
>  Logon ID: {TargetLogonId}
> Process Information:
>  New Process ID: {NewProcessId}
>  New Process Name: {NewProcessName}
>  Token Elevation Type: {TokenElevationType}
>  Mandatory Label: {MandatoryLabel}
>  Creator Process ID: {ProcessId}
>  Creator Process Name: {ParentProcessName}
>  Process Command Line: {CommandLine}
> Token Elevation Type indicates the type of token that was assigned to the new process in accordance with User Account Control policy.
> Type 1 is a full token with no privileges removed or groups disabled. A full token is only used if User Account Control is disabled or if the user is the built-in Administrator account or a service account.
> Type 2 is an elevated token with no privileges removed or groups disabled. An elevated token is used when User Account Control is enabled and the user chooses to start the program using Run as administrator. An elevated token is also used when an application is configured to always require administrative privilege or to always require maximum privilege, and the user is a member of the Administrators group.
> Type 3 is a limited token with administrative privileges removed and administrative groups disabled. The limited token is used when User Account Control is enabled, the application does not require administrative privilege, and the user does not choose to start the program using Run as administrator.

| Field | Meaning |
|---|---|
| `SubjectUserSid` | SID of the account that did the action |
| `SubjectUserName` | Account that did the action |
| `SubjectDomainName` | Domain/PC of that account |
| `SubjectLogonId` | Logon session id - joins events from the same logon (matches TargetLogonId of the 4624) |
| `NewProcessId` | PID of the new process (hex) |
| `NewProcessName` | Full path of the program that started |
| `TokenElevationType` | %%1936 full token (UAC off/admin), %%1937 elevated (Run as admin), %%1938 limited |
| `ProcessId` | PID of the process involved (for 4688: the parent) |
| `CommandLine` | Full command line (only when the 'Include command line in process creation events' policy is on) |
| `TargetUserSid` | SID of the account acted on / logged on |
| `TargetUserName` | Account acted on / logged on |
| `TargetDomainName` | Domain/PC of that account |
| `TargetLogonId` | Logon session id of the new logon |
| `ParentProcessName` | Full path of the parent program |
| `MandatoryLabel` | Integrity level SID: S-1-16-4096 low, 8192 medium, 12288 high, 16384 system |

**Turn it on:** Off by default. Turn on *Audit Process Creation* (and *Include command line in process creation events* for command lines) in Local Security Policy, or `auditpol /set /subcategory:"Process Creation" /success:enable`.

**Rules that use it:** 1252 SigmaHQ and 5 Hayabusa rules in the Kovert Intel vault. Kovert Shield reads this log in the Threat Hunt scan (event-log hunt).

---
*From Microsoft's event manifests (via EVTX-ETW-Resources, MIT) and OSSEM (MIT).*
