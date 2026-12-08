---
title: Security 4625 — An account failed to log on
type: windows-event
tags:
- windows-event
- security
aliases:
- '4625'
- Security 4625
- event 4625
- event id 4625
source: Windows 11 24H2 event manifests via nasbench/EVTX-ETW-Resources (MIT); field
  notes from OTRF OSSEM-DD (MIT)
---
# Security 4625 — An account failed to log on

**Log:** `Security` · **Provider:** Microsoft-Windows-Security-Auditing · **Level:** Information

Windows' own audit log: logons, process creation (4688), account and policy changes, object access.

This event generates if an account logon attempt failed when the account was already locked out. It also generates for a logon attempt after which the account was locked out.

**What Windows writes:**

> An account failed to log on.
> Subject:
>  Security ID: {SubjectUserSid}
>  Account Name: {SubjectUserName}
>  Account Domain: {SubjectDomainName}
>  Logon ID: {SubjectLogonId}
> Logon Type: {LogonType}
> Account For Which Logon Failed:
>  Security ID: {TargetUserSid}
>  Account Name: {TargetUserName}
>  Account Domain: {TargetDomainName}
> Failure Information:
>  Failure Reason: {FailureReason}
>  Status: {Status}
>  Sub Status: {SubStatus}
> Process Information:
>  Caller Process ID: {ProcessId}
>  Caller Process Name: {ProcessName}
> Network Information:
>  Workstation Name: {WorkstationName}
>  Source Network Address: {IpAddress}
>  Source Port: {IpPort}
> Detailed Authentication Information:
>  Logon Process: {LogonProcessName}
>  Authentication Package: {AuthenticationPackageName}
>  Transited Services: {TransmittedServices}
>  Package Name (NTLM only): {LmPackageName}
>  Key Length: {KeyLength}
> This event is generated when a logon request fails. It is generated on the computer where access was attempted.
> The Subject fields indicate the account on the local system which requested the logon. This is most commonly a service such as the Server service, or a local process such as Winlogon.exe or Services.exe.
> The Logon Type field indicates the kind of logon that was requested. The most common types are 2 (interactive) and 3 (network).
> The Process Information fields indicate which account and process on the system requested the logon.
> The Network Information fields indicate where a remote logon request originated. Workstation name is not always available and may be left blank in some cases.
> The authentication information fields provide detailed information about this specific logon request.
>  - Transited services indicate which intermediate services have participated in this logon request.
>  - Package name indicates which sub-protocol was used among the NTLM protocols.
>  - Key length indicates the length of the generated session key. This will be 0 if no session key was requested.

| Field | Meaning |
|---|---|
| `SubjectUserSid` | SID of account that reported information about logon failure. |
| `SubjectUserName` | the name of the account that reported information about logon failure. |
| `SubjectDomainName` | subject's domain or computer name |
| `SubjectLogonId` | hexadecimal value that can help you correlate this event with recent events that might contain the same Logon ID |
| `TargetUserSid` | SID of the account that was specified in the logon attempt |
| `TargetUserName` | the name of the account that was specified in the logon attempt |
| `TargetDomainName` | subject's domain or computer name |
| `Status` | the reason why logon failed. For this event it typically has "0xC0000234" value |
| `FailureReason` | textual explanation of Status field value |
| `SubStatus` | additional information about logon failure. |
| `LogonType` | the type of logon which was performed |
| `LogonProcessName` | the name of the trusted logon process that was used for the logon attempt. See event "4611: A trusted logon process has been registered with the Local… |
| `AuthenticationPackageName` | The name of the authentication package which was used for the logon authentication process. Default packages loaded on LSA startup are located in… |
| `WorkstationName` | machine name from which logon attempt was performed. |
| `TransmittedServices` | the list of transmitted services. Transmitted services are populated if the logon was a result of a S4U (Service For User) logon process. S4U is a Microsoft… |
| `LmPackageName` | The name of the LAN Manager sub-package (NTLM-family protocol name) that was used during logon. Possible values are: NTLM V1, NTLM V2, LM. Only populated if… |
| `KeyLength` | the length of NTLM Session Security key. Typically it has 128 bit or 56 bit length. This parameter is always 0 if "Authentication Package" = "Kerberos",… |
| `ProcessId` | hexadecimal Process ID of the process that attempted the logon. Process ID (PID) is a number used by the operating system to uniquely identify an active… |
| `ProcessName` | full path and the name of the executable for the process. |
| `IpAddress` | IP address of machine from which logon attempt was performed |
| `IpPort` | source port which was used for logon attempt from remote machine. 0 for interactive logons |

**Rules that use it:** 6 SigmaHQ and 5 Hayabusa rules in the Kovert Intel vault. Kovert Shield reads this log in the Threat Hunt scan (event-log hunt).

---
*From Microsoft's event manifests (via EVTX-ETW-Resources, MIT) and OSSEM (MIT).*
