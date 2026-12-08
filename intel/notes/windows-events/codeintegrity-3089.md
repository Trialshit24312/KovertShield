---
title: CodeIntegrity 3089 — CreateSection
type: windows-event
tags:
- windows-event
- codeintegrity
aliases:
- '3089'
- CodeIntegrity 3089
- event 3089
- event id 3089
source: Windows 11 24H2 event manifests via nasbench/EVTX-ETW-Resources (MIT); field
  notes from OTRF OSSEM-DD (MIT)
---
# CodeIntegrity 3089 — CreateSection

**Log:** `Microsoft-Windows-CodeIntegrity/Operational` · **Provider:** Microsoft-Windows-CodeIntegrity · **Level:** Information

Blocked/unsigned driver and image loads, vulnerable-driver blocklist hits, HVCI/WDAC decisions.

**What Windows writes:**

> Signature information for another event. Match using the Correlation Id.

| Field | Meaning |
|---|---|
| `TotalSignatureCount` |  |
| `Signature` | Signer |
| `CacheState` |  |
| `Hash Size` |  |
| `Hash` |  |
| `PageHash` |  |
| `SignatureType` |  |
| `ValidatedSigningLevel` |  |
| `VerificationError` |  |
| `Flags` |  |
| `PolicyBits` |  |
| `NotValidBefore` |  |
| `NotValidAfter` |  |
| `PublisherNameLength` |  |
| `PublisherName` |  |
| `IssuerNameLength` |  |
| `IssuerName` |  |
| `PublisherTBSHashSize` |  |
| `PublisherTBSHash` |  |
| `IssuerTBSHashSize` |  |
| `IssuerTBSHash` |  |
| `OPUSInfoLength` |  |
| `OPUSInfo` |  |
| `EKUsSize` |  |
| `EKUs` |  |
| `KnownRoot` |  |

**Rules that use it:** 0 SigmaHQ and 0 Hayabusa rules in the Kovert Intel vault. Kovert Shield reads this log in the Threat Hunt scan (event-log hunt).

---
*From Microsoft's event manifests (via EVTX-ETW-Resources, MIT) and OSSEM (MIT).*
