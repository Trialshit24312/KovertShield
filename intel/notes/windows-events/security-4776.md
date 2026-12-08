---
title: Security 4776 — The computer attempted to validate the credentials for an account
type: windows-event
tags:
- windows-event
- security
aliases:
- '4776'
- Security 4776
- event 4776
- event id 4776
source: Windows 11 24H2 event manifests via nasbench/EVTX-ETW-Resources (MIT); field
  notes from OTRF OSSEM-DD (MIT)
---
# Security 4776 — The computer attempted to validate the credentials for an account

**Log:** `Security` · **Provider:** Microsoft-Windows-Security-Auditing · **Level:** Information

Windows' own audit log: logons, process creation (4688), account and policy changes, object access.

This event generates every time that a credential validation occurs using NTLM authentication.This event occurs only on the computer that is authoritative for the provided credentials. For domain accounts, the domain controller is authoritative. For local accounts, the local computer is authoritative.

**What Windows writes:**

> The computer attempted to validate the credentials for an account.
> Authentication Package: {PackageName}
> Logon Account: {TargetUserName}
> Source Workstation: {Workstation}
> Error Code: {Status}

| Field | Meaning |
|---|---|
| `PackageName` | The name of Authentication Package which was used for credential validation. It is always "MICROSOFT_AUTHENTICATION_PACKAGE_V1_0" for 4776 event. |
| `TargetUserName` | the name of the account that had its credentials validated by the Authentication Package. Can be user name, computer account name or well-known security… |
| `Workstation` | The name of the computer from which the logon attempt originated. |
| `Status` | Contains error code for Failure events. For Success events this parameter has "0x0" value. |

**Rules that use it:** 3 SigmaHQ and 1 Hayabusa rules in the Kovert Intel vault. Kovert Shield reads this log in the Threat Hunt scan (event-log hunt).

---
*From Microsoft's event manifests (via EVTX-ETW-Resources, MIT) and OSSEM (MIT).*
