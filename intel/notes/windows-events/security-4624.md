---
title: Security 4624 — An account was successfully logged on
type: windows-event
tags:
- windows-event
- security
aliases:
- '4624'
- Security 4624
- event 4624
- event id 4624
source: Windows 11 24H2 event manifests via nasbench/EVTX-ETW-Resources (MIT); field
  notes from OTRF OSSEM-DD (MIT)
---
# Security 4624 — An account was successfully logged on

**Log:** `Security` · **Provider:** Microsoft-Windows-Security-Auditing · **Level:** Information

Windows' own audit log: logons, process creation (4688), account and policy changes, object access.

**What Windows writes:**

> An account was successfully logged on.
> Subject:
>  Security ID: {SubjectUserSid}
>  Account Name: {SubjectUserName}
>  Account Domain: {SubjectDomainName}
>  Logon ID: {SubjectLogonId}
> Logon Information:
>  Logon Type: {LogonType}
>  Restricted Admin Mode: {RestrictedAdminMode}
>  Remote Credential Guard: {RemoteCredentialGuard}
>  Virtual Account: {VirtualAccount}
>  Elevated Token: {ElevatedToken}
> Impersonation Level: {ImpersonationLevel}
> New Logon:
>  Security ID: {TargetUserSid}
>  Account Name: {TargetUserName}
>  Account Domain: {TargetDomainName}
>  Logon ID: {TargetLogonId}
>  Linked Logon ID: {TargetLinkedLogonId}
>  Network Account Name: {TargetOutboundUserName}
>  Network Account Domain: {TargetOutboundDomainName}
>  Logon GUID: {LogonGuid}
> Process Information:
>  Process ID: {ProcessId}
>  Process Name: {ProcessName}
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
> This event is generated when a logon session is created. It is generated on the computer that was accessed.
> The subject fields indicate the account on the local system which requested the logon. This is most commonly a service such as the Server service, or a local process such as Winlogon.exe or Services.exe.
> The logon type field indicates the kind of logon that occurred. The most common types are 2 (interactive) and 3 (network).
> The New Logon fields indicate the account for whom the new logon was created, i.e. the account that was logged on.
> The network fields indicate where a remote logon request originated. Workstation name is not always available and may be left blank in some cases.
> The impersonation level field indicates the extent to which a process in the logon session can impersonate.
> The authentication information fields provide detailed information about this specific logon request.
>  - Logon GUID is a unique identifier that can be used to correlate this event with a KDC event.
>  - Transited services indicate which intermediate services have participated in this logon request.
>  - Package name indicates which sub-protocol was used among the NTLM protocols.
>  - Key length indicates the length of the generated session key. This will be 0 if no session key was requested.

| Field | Meaning |
|---|---|
| `SubjectUserSid` | SID of the account that did the action |
| `SubjectUserName` | Account that did the action |
| `SubjectDomainName` | Domain/PC of that account |
| `SubjectLogonId` | Logon session id - joins events from the same logon (matches TargetLogonId of the 4624) |
| `TargetUserSid` | SID of the account acted on / logged on |
| `TargetUserName` | Account acted on / logged on |
| `TargetDomainName` | Domain/PC of that account |
| `TargetLogonId` | Logon session id of the new logon |
| `LogonType` | 2 interactive, 3 network, 4 batch, 5 service, 7 unlock, 8 network-cleartext, 9 new credentials (runas /netonly), 10 RDP, 11 cached |
| `LogonProcessName` | Logon process (User32 = interactive, NtLmSsp, Kerberos, Advapi) |
| `AuthenticationPackageName` | NTLM, Kerberos or Negotiate |
| `WorkstationName` | Name the client gave for itself |
| `LogonGuid` |  |
| `TransmittedServices` |  |
| `LmPackageName` | NTLM version used (NTLM V1 is weak) |
| `KeyLength` | Session key length (0 = no NTLM session key) |
| `ProcessId` | PID of the process involved (for 4688: the parent) |
| `ProcessName` | Full path of the process involved |
| `IpAddress` | Source IP of a network logon (- or ::1 for local) |
| `IpPort` | Source port |
| `ImpersonationLevel` |  |
| `RestrictedAdminMode` |  |
| `RemoteCredentialGuard` |  |
| `TargetOutboundUserName` |  |
| `TargetOutboundDomainName` |  |
| `VirtualAccount` |  |
| `TargetLinkedLogonId` |  |
| `ElevatedToken` | %%1842 yes / %%1843 no - admin-capable logon |

**Rules that use it:** 18 SigmaHQ and 17 Hayabusa rules in the Kovert Intel vault. Kovert Shield reads this log in the Threat Hunt scan (event-log hunt).

---
*From Microsoft's event manifests (via EVTX-ETW-Resources, MIT) and OSSEM (MIT).*
