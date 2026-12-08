---
title: Sysmon 3 — Network connection
type: windows-event
tags:
- windows-event
- sysmon
aliases:
- '3'
- Sysmon 3
- event 3
- event id 3
source: Windows 11 24H2 event manifests via nasbench/EVTX-ETW-Resources (MIT); field
  notes from OTRF OSSEM-DD (MIT)
---
# Sysmon 3 — Network connection

**Log:** `Microsoft-Windows-Sysmon/Operational` · **Provider:** Microsoft-Windows-Sysmon · **Level:** Information

Sysinternals Sysmon (free, Microsoft): the richest process, network, file and registry telemetry Windows can give a home PC.

The **network connection** event logs TCP/UDP connections on the machine. It is disabled by default. Each connection is linked to a process through the ProcessId and ProcessGUID fields. The event also contains the source and destination host names IP addresses, port numbers and IPv6 status.

**What Windows writes:**

> Network connection detected:
> RuleName: {RuleName}
> UtcTime: {UtcTime}
> ProcessGuid: {ProcessGuid}
> ProcessId: {ProcessId}
> Image: {Image}
> User: {User}
> Protocol: {Protocol}
> Initiated: {Initiated}
> SourceIsIpv6: {SourceIsIpv6}
> SourceIp: {SourceIp}
> SourceHostname: {SourceHostname}
> SourcePort: {SourcePort}
> SourcePortName: {SourcePortName}
> DestinationIsIpv6: {DestinationIsIpv6}
> DestinationIp: {DestinationIp}
> DestinationHostname: {DestinationHostname}
> DestinationPort: {DestinationPort}
> DestinationPortName: {DestinationPortName}

| Field | Meaning |
|---|---|
| `RuleName` | custom tag mapped to event. i.e ATT&CK technique ID |
| `UtcTime` | Time in UTC when event was created |
| `ProcessGuid` | Process Guid of the process that made the network connection |
| `ProcessId` | Process ID used by the os to identify the process that made the network connection |
| `Image` | File path of the process that made the network connection |
| `User` | Name of the account who made the network connection. It usually containes domain name and user name |
| `Protocol` | Protocol being used for the network connection |
| `Initiated` | Indicated process initiated tcp connection |
| `SourceIsIpv6` | is the source ip an Ipv6 |
| `SourceIp` | source ip address that made the network connection |
| `SourceHostname` | name of the host that made the network connection |
| `SourcePort` | source port number |
| `SourcePortName` | name of the source port being used (i.e. netbios-dgm) |
| `DestinationIsIpv6` | is the destination ip an Ipv6 |
| `DestinationIp` | ip address destination |
| `DestinationHostname` | name of the host that received the network connection |
| `DestinationPort` | destination port number |
| `DestinationPortName` | name of the destination port |

**Rules that use it:** 61 SigmaHQ and 0 Hayabusa rules in the Kovert Intel vault. Kovert Shield reads Sysmon's log in the Threat Hunt scan when Sysmon is installed.

---
*From Microsoft's event manifests (via EVTX-ETW-Resources, MIT) and OSSEM (MIT).*
