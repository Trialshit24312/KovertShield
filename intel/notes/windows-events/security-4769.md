---
title: Security 4769 — A Kerberos service ticket was requested
type: windows-event
tags:
- windows-event
- security
aliases:
- '4769'
- Security 4769
- event 4769
- event id 4769
source: Windows 11 24H2 event manifests via nasbench/EVTX-ETW-Resources (MIT); field
  notes from OTRF OSSEM-DD (MIT)
---
# Security 4769 — A Kerberos service ticket was requested

**Log:** `Security` · **Provider:** Microsoft-Windows-Security-Auditing · **Level:** Information

Windows' own audit log: logons, process creation (4688), account and policy changes, object access.

This event generates every time Key Distribution Center gets a Kerberos Ticket Granting Service (TGS) ticket request. This event generates only on domain controllers. If TGS issue fails then you will see Failure event with Failure Code field not equal to "0x0". You will typically see many Failure events with Failure Code "0x20", which simply means that a TGS ticket has expired. These are informational messages and have little to no security relevance.

**What Windows writes:**

> A Kerberos service ticket was requested.
> Account Information:
>  Account Name: {TargetUserName}
>  Account Domain: {TargetDomainName}
>  Logon GUID: {LogonGuid}
> Service Information:
>  Service Name: {ServiceName}
>  Service ID: {ServiceSid}
> Network Information:
>  Client Address: {IpAddress}
>  Client Port: {IpPort}
> Additional Information:
>  Ticket Options: {TicketOptions}
>  Ticket Encryption Type: {TicketEncryptionType}
>  Failure Code: {Status}
>  Transited Services: {TransmittedServices}
> Ticket information
>  Request ticket hash: {RequestTicketHash} Response ticket hash: {ResponseTicketHash}
> This event is generated every time access is requested to a resource such as a computer or a Windows service. The service name indicates the resource to which access was requested.
> This event can be correlated with Windows logon events by comparing the Logon GUID fields in each event. The logon event occurs on the machine that was accessed, which is often a different machine than the domain controller which issued the service ticket.
> Ticket options, encryption types, and failure codes are defined in RFC 4120.

| Field | Meaning |
|---|---|
| `TargetUserName` | the User Principal Name (UPN) of the account that requested the ticket. Computer account name ends with $ character in UPN. This field typically has the… |
| `TargetDomainName` | the name of the Kerberos Realm that Account Name belongs to |
| `ServiceName` | the name of the account or computer for which the TGS ticket was requested |
| `ServiceSid` | SID of the account or computer object for which the TGS ticket was requested. Event Viewer automatically tries to resolve SIDs and show the account name. If… |
| `TicketOptions` | this is a set of different Ticket Flags in hexadecimal format. |
| `TicketEncryptionType` | the cryptographic suite that was used for issued TGS. |
| `IpAddress` | IP address of the computer from which the TGS request was received. |
| `IpPort` | source port number of client network connection (TGS request connection). |
| `Status` | hexadecimal result code of TGS issue operation. |
| `LogonGuid` | a GUID that can help you correlate this event (on a domain controller) with other events (on the target computer for which the TGS was issued) that can… |
| `TransmittedServices` | this field contains list of SPNs which were requested if Kerberos delegation was used. |
| `RequestTicketHash` |  |
| `ResponseTicketHash` |  |

**Rules that use it:** 4 SigmaHQ and 2 Hayabusa rules in the Kovert Intel vault. Kovert Shield reads this log in the Threat Hunt scan (event-log hunt).

---
*From Microsoft's event manifests (via EVTX-ETW-Resources, MIT) and OSSEM (MIT).*
