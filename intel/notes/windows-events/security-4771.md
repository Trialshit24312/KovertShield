---
title: Security 4771 — Kerberos pre-authentication failed
type: windows-event
tags:
- windows-event
- security
aliases:
- '4771'
- Security 4771
- event 4771
- event id 4771
source: Windows 11 24H2 event manifests via nasbench/EVTX-ETW-Resources (MIT); field
  notes from OTRF OSSEM-DD (MIT)
---
# Security 4771 — Kerberos pre-authentication failed

**Log:** `Security` · **Provider:** Microsoft-Windows-Security-Auditing · **Level:** Information

Windows' own audit log: logons, process creation (4688), account and policy changes, object access.

This event generates every time the Key Distribution Center fails to issue a Kerberos Ticket Granting Ticket (TGT). This can occur when a domain controller doesn't have a certificate installed for smart card authentication (for example, with a "Domain Controller" or "Domain Controller Authentication" template), the user's password has expired, or the wrong password was provided. This event generates only on domain controllers. This event is not generated if "Do not require Kerberos preauthentication" option is set for the account.

**What Windows writes:**

> Kerberos pre-authentication failed.
> Account Information:
>  Security ID: {TargetSid}
>  Account Name: {TargetUserName}
> Service Information:
>  Service Name: {ServiceName}
> Network Information:
>  Client Address: {IpAddress}
>  Client Port: {IpPort}
> Additional Information:
>  Ticket Options: {TicketOptions}
>  Failure Code: {Status}
>  Pre-Authentication Type: {PreAuthType}
> Certificate Information:
>  Certificate Issuer Name: {CertIssuerName}
>  Certificate Serial Number: {CertSerialNumber}
>  Certificate Thumbprint: {CertThumbprint}
> Certificate information is only provided if a certificate was used for pre-authentication.
> Pre-authentication types, ticket options and failure codes are defined in RFC 4120.
> If the ticket was malformed or damaged during transit and could not be decrypted, then many fields in this event might not be present.

| Field | Meaning |
|---|---|
| `TargetUserName` | the name of account, for which (TGT) ticket was requested. Computer account name ends with $ character. |
| `TargetSid` | SID of account object for which (TGT) ticket was requested. Event Viewer automatically tries to resolve SIDs and show the account name. If the SID cannot be… |
| `ServiceName` | the name of the service in the Kerberos Realm to which TGT request was sent. Typically has one of the following formats: krbtgt/DOMAIN_NETBIOS_NAME. Example:… |
| `TicketOptions` | this is a set of different Ticket Flags in hexadecimal format |
| `Status` | hexadecimal failure code of failed TGT issue operation |
| `PreAuthType` | the code of pre-Authentication type which was used in TGT request. |
| `IpAddress` | IP address of the computer from which the TGT request was received. |
| `IpPort` | source port number of client network connection (TGT request connection). |
| `CertIssuerName` | the name of the Certification Authority that issued the smart card certificate. Populated in Issued by field in certificate. |
| `CertSerialNumber` | smart card certificate's serial number. Can be found in Serial number field in the certificate. |
| `CertThumbprint` | smart card certificate's thumbprint. Can be found in Thumbprint field in the certificate. |

**Rules that use it:** 2 SigmaHQ and 0 Hayabusa rules in the Kovert Intel vault. Kovert Shield reads this log in the Threat Hunt scan (event-log hunt).

---
*From Microsoft's event manifests (via EVTX-ETW-Resources, MIT) and OSSEM (MIT).*
