---
title: Sysmon 7 — Image loaded
type: windows-event
tags:
- windows-event
- sysmon
aliases:
- '7'
- Sysmon 7
- event 7
- event id 7
source: Windows 11 24H2 event manifests via nasbench/EVTX-ETW-Resources (MIT); field
  notes from OTRF OSSEM-DD (MIT)
---
# Sysmon 7 — Image loaded

**Log:** `Microsoft-Windows-Sysmon/Operational` · **Provider:** Microsoft-Windows-Sysmon · **Level:** Information

Sysinternals Sysmon (free, Microsoft): the richest process, network, file and registry telemetry Windows can give a home PC.

The **image loaded** event logs when a module is loaded in a specific process. This event is disabled by default and needs to be configured with the -l option. It indicates the process in which the module is loaded, hashes and signature information. The signature is created asynchronously for performance reasons and indicates if the file was removed after loading. This event should be configured carefully, as monitoring all image load events will generate a large number of events.

**What Windows writes:**

> Image loaded:
> RuleName: {RuleName}
> UtcTime: {UtcTime}
> ProcessGuid: {ProcessGuid}
> ProcessId: {ProcessId}
> Image: {Image}
> ImageLoaded: {ImageLoaded}
> FileVersion: {FileVersion}
> Description: {Description}
> Product: {Product}
> Company: {Company}
> OriginalFileName: {OriginalFileName}
> Hashes: {Hashes}
> Signed: {Signed}
> Signature: {Signature}
> SignatureStatus: {SignatureStatus}
> User: {User}

| Field | Meaning |
|---|---|
| `RuleName` | custom tag mapped to event. i.e ATT&CK technique ID |
| `UtcTime` | Time in UTC when event was created |
| `ProcessGuid` | Process Guid of the process that loaded the image |
| `ProcessId` | Process ID used by the os to identify the process that loaded the image |
| `Image` | File path of the process that loaded the image |
| `ImageLoaded` | full path of the image loaded |
| `FileVersion` | Version of the image loaded |
| `Description` | Description of the image loaded |
| `Product` | Product name the image loaded belongs to |
| `Company` | Company name the image loaded belongs to |
| `OriginalFileName` | original file name |
| `Hashes` | hash is a full hash of the file with the algorithms in the HashType field |
| `Signed` | is the image loaded signed |
| `Signature` | The signer |
| `SignatureStatus` | status of the signature (i.e valid) |
| `User` | Name of the account that loaded the image. |

**Rules that use it:** 111 SigmaHQ and 0 Hayabusa rules in the Kovert Intel vault. Kovert Shield reads Sysmon's log in the Threat Hunt scan when Sysmon is installed.

---
*From Microsoft's event manifests (via EVTX-ETW-Resources, MIT) and OSSEM (MIT).*
