---
title: Security 4768 — A Kerberos authentication ticket (TGT) was requested
type: windows-event
tags:
- windows-event
- security
aliases:
- '4768'
- Security 4768
- event 4768
- event id 4768
source: Windows 11 24H2 event manifests via nasbench/EVTX-ETW-Resources (MIT); field
  notes from OTRF OSSEM-DD (MIT)
---
# Security 4768 — A Kerberos authentication ticket (TGT) was requested

**Log:** `Security` · **Provider:** Microsoft-Windows-Security-Auditing · **Level:** Information

Windows' own audit log: logons, process creation (4688), account and policy changes, object access.

This event generates every time Key Distribution Center issues a Kerberos Ticket Granting Ticket (TGT). This event generates only on domain controllers. If TGT issue fails then you will see Failure event with Result Code field not equal to "0x0". This event doesn't generate for Result Codes: 0x10, 0x17 and 0x18. Event "4771: Kerberos pre-authentication failed." generates instead.

**What Windows writes:**

> A Kerberos authentication ticket (TGT) was requested.
> Account Information:
>  Account Name: {TargetUserName}
>  Supplied Realm Name: {TargetDomainName}
>  User ID: {TargetSid}
> Service Information:
>  Service Name: {ServiceName}
>  Service ID: {ServiceSid}
> Network Information:
>  Client Address: {IpAddress}
>  Client Port: {IpPort}
> Additional Information:
>  Ticket Options: {TicketOptions}
>  Result Code: {Status}
>  Ticket Encryption Type: {TicketEncryptionType}
>  Pre-Authentication Type: {PreAuthType}
> Certificate Information:
>  Certificate Issuer Name: {CertIssuerName}
>  Certificate Serial Number: {CertSerialNumber}
>  Certificate Thumbprint: {CertThumbprint}
> Ticket information
>  Response ticket hash: {ResponseTicket}
> Certificate information is only provided if a certificate was used for pre-authentication.
> Pre-authentication types, ticket options, encryption types and result codes are defined in RFC 4120.

| Field | Meaning |
|---|---|
| `TargetUserName` | the name of account, for which (TGT) ticket was requested. Computer account name ends with $ character. |
| `TargetDomainName` | the name of the Kerberos Realm that Account Name belongs to. This can appear in a variety of formats |
| `TargetSid` | SID of account for which (TGT) ticket was requested. Event Viewer automatically tries to resolve SIDs and show the account name. If the SID cannot be… |
| `ServiceName` | the name of the service in the Kerberos Realm to which TGT request was sent. Typically has value "krbtgt" for TGT requests, which means Ticket Granting Ticket… |
| `ServiceSid` | SID of the service account in the Kerberos Realm to which TGT request was sent. Event Viewer automatically tries to resolve SIDs and show the account name. If… |
| `TicketOptions` | this is a set of different ticket flags in hexadecimal format. |
| `Status` | hexadecimal result code of TGT issue operation. |
| `TicketEncryptionType` | the cryptographic suite that was used for issued TGT |
| `PreAuthType` | the code number of pre-Authentication type which was used in TGT request. |
| `IpAddress` | IP address of the computer from which the TGT request was received |
| `IpPort` | source port number of client network connection (TGT request connection). |
| `CertIssuerName` | the name of the Certification Authority that issued the smart card certificate. Populated in Issued by field in certificate. |
| `CertSerialNumber` | smart card certificate's serial number. Can be found in Serial number field in the certificate. |
| `CertThumbprint` | smart card certificate's thumbprint. Can be found in Thumbprint field in the certificate. |
| `ResponseTicket` |  |

**Rules that use it:** 4 SigmaHQ and 3 Hayabusa rules in the Kovert Intel vault. Kovert Shield reads this log in the Threat Hunt scan (event-log hunt).

---
*From Microsoft's event manifests (via EVTX-ETW-Resources, MIT) and OSSEM (MIT).*
