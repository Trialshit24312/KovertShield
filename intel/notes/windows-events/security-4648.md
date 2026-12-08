---
title: Security 4648 — A logon was attempted using explicit credentials
type: windows-event
tags:
- windows-event
- security
aliases:
- '4648'
- Security 4648
- event 4648
- event id 4648
source: Windows 11 24H2 event manifests via nasbench/EVTX-ETW-Resources (MIT); field
  notes from OTRF OSSEM-DD (MIT)
---
# Security 4648 — A logon was attempted using explicit credentials

**Log:** `Security` · **Provider:** Microsoft-Windows-Security-Auditing · **Level:** Information

Windows' own audit log: logons, process creation (4688), account and policy changes, object access.

This event is generated when a process attempts an account logon by explicitly specifying that account's credentials.

**What Windows writes:**

> A logon was attempted using explicit credentials.
> Subject:
>  Security ID: {SubjectUserSid}
>  Account Name: {SubjectUserName}
>  Account Domain: {SubjectDomainName}
>  Logon ID: {SubjectLogonId}
>  Logon GUID: {LogonGuid}
> Account Whose Credentials Were Used:
>  Account Name: {TargetUserName}
>  Account Domain: {TargetDomainName}
>  Logon GUID: {TargetLogonGuid}
> Target Server:
>  Target Server Name: {TargetServerName}
>  Additional Information: {TargetInfo}
> Process Information:
>  Process ID: {ProcessId}
>  Process Name: {ProcessName}
> Network Information:
>  Network Address: {IpAddress}
>  Port: {IpPort}
> This event is generated when a process attempts to log on an account by explicitly specifying that account’s credentials. This most commonly occurs in batch-type configurations such as scheduled tasks, or when using the RUNAS command.

| Field | Meaning |
|---|---|
| `SubjectUserSid` | SID of account that requested the new logon session with explicit credentials. |
| `SubjectUserName` | the name of the account that requested the new logon session with explicit credentials. |
| `SubjectDomainName` | subject's domain or computer name |
| `SubjectLogonId` | hexadecimal value that can help you correlate this event with recent events that might contain the same Logon ID |
| `LogonGuid` | a GUID that can help you correlate this event with another event that can contain the same Logon GUID |
| `TargetUserName` | the name of the account whose credentials were used |
| `TargetDomainName` | subject's domain or computer name |
| `TargetLogonGuid` | a GUID that can help you correlate this event with another event that can contain the same Logon GUID, "4769(S, F): A Kerberos service ticket was requested… |
| `TargetServerName` | the name of the server on which the new process was run. Has "localhost" value if the process was run locally. |
| `TargetInfo` | there is no detailed information about this field in this document. |
| `ProcessId` | hexadecimal Process ID of the process which was run using explicit credentials. Process ID (PID) is a number used by the operating system to uniquely identify… |
| `ProcessName` | full path and the name of the executable for the process. |
| `IpAddress` | IP address of machine from which logon attempt was performed. |
| `IpPort` | source port which was used for logon attempt from remote machine. |

**Rules that use it:** 2 SigmaHQ and 4 Hayabusa rules in the Kovert Intel vault. Kovert Shield reads this log in the Threat Hunt scan (event-log hunt).

---
*From Microsoft's event manifests (via EVTX-ETW-Resources, MIT) and OSSEM (MIT).*
