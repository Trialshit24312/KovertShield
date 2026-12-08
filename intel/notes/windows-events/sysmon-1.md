---
title: Sysmon 1 — Process creation
type: windows-event
tags:
- windows-event
- sysmon
aliases:
- '1'
- Sysmon 1
- event 1
- event id 1
source: Windows 11 24H2 event manifests via nasbench/EVTX-ETW-Resources (MIT); field
  notes from OTRF OSSEM-DD (MIT)
---
# Sysmon 1 — Process creation

**Log:** `Microsoft-Windows-Sysmon/Operational` · **Provider:** Microsoft-Windows-Sysmon · **Level:** Information

Sysinternals Sysmon (free, Microsoft): the richest process, network, file and registry telemetry Windows can give a home PC.

The **process creation** event provides extended information about a newly created process. The full command line provides context on the process execution. The ProcessGUID field is a unique value for this process across a domain to make event correlation easier. The hash is a full hash of the file with the algorithms in the HashType field.

**What Windows writes:**

> Process Create:
> RuleName: {RuleName}
> UtcTime: {UtcTime}
> ProcessGuid: {ProcessGuid}
> ProcessId: {ProcessId}
> Image: {Image}
> FileVersion: {FileVersion}
> Description: {Description}
> Product: {Product}
> Company: {Company}
> OriginalFileName: {OriginalFileName}
> CommandLine: {CommandLine}
> CurrentDirectory: {CurrentDirectory}
> User: {User}
> LogonGuid: {LogonGuid}
> LogonId: {LogonId}
> TerminalSessionId: {TerminalSessionId}
> IntegrityLevel: {IntegrityLevel}
> Hashes: {Hashes}
> ParentProcessGuid: {ParentProcessGuid}
> ParentProcessId: {ParentProcessId}
> ParentImage: {ParentImage}
> ParentCommandLine: {ParentCommandLine}
> ParentUser: {ParentUser}

| Field | Meaning |
|---|---|
| `RuleName` | custom tag mapped to event. i.e ATT&CK technique ID |
| `UtcTime` | Time in UTC when event was created |
| `ProcessGuid` | Process Guid of the process that got spawned/created (child) |
| `ProcessId` | Process ID used by the os to identify the created process (child) |
| `Image` | File path of the process being spawned/created. Considered also the child or source process |
| `FileVersion` | Version of the image associated with the main process (child) |
| `Description` | Description of the image associated with the main process (child) |
| `Product` | Product name the image associated with the main process (child) belongs to |
| `Company` | Company name the image associated with the main process (child) belongs to |
| `OriginalFileName` | original file name |
| `CommandLine` | Arguments which were passed to the executable associated with the main process |
| `CurrentDirectory` | The path without the name of the image associated with the process |
| `User` | Name of the account who created the process (child) . It usually contains domain name and user name (Parsed to show only username without the domain) |
| `LogonGuid` | Logon GUID of the user who created the new process. Value that can help you correlate this event with others that contain the same Logon GUID (Sysmon Events) |
| `LogonId` | Login ID of the user who created the new process. Value that can help you correlate this event with others that contain the same Logon ID |
| `TerminalSessionId` | ID of the session the user belongs to |
| `IntegrityLevel` | Integrity label assigned to a process |
| `Hashes` | Hashes captured by sysmon driver |
| `ParentProcessGuid` | ProcessGUID of the process that spawned/created the main process (child) |
| `ParentProcessId` | Process ID of the process that spawned/created the main process (child) |
| `ParentImage` | File path that spawned/created the main process |
| `ParentCommandLine` | Arguments which were passed to the executable associated with the parent process |
| `ParentUser` | Name of the account who created the process that spawned/created the main process (child) |

**Rules that use it:** 1252 SigmaHQ and 0 Hayabusa rules in the Kovert Intel vault. Kovert Shield reads Sysmon's log in the Threat Hunt scan when Sysmon is installed.

---
*From Microsoft's event manifests (via EVTX-ETW-Resources, MIT) and OSSEM (MIT).*
