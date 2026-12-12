---
title: ValleyRAT
type: family
tags: [rat, loader, dll-sideloading]
aliases: [Winos, Winos4.0, Silver Fox]
severity: high
source: Public threat reports on ValleyRAT / Silver Fox (2023-2025) and abuse.ch sightings, 2026-12
---
# ValleyRAT

Remote-access trojan tied to the "Silver Fox" group, active since 2023 and very common in MalwareBazaar uploads in
2025-2026. Mostly spread through fake installers for popular Chinese-language software, VPNs and games, and through
phishing. The installer often drops a legitimate signed program next to a malicious DLL so the trusted program loads
it ([[dll-sideloading]]); the RAT then runs from memory, adds autostart ([[scheduled-task-persistence]]) and can turn
off security tools.

Detection in Kovert Shield: the SEKOIA YARA rules for ValleyRAT's strings and config, the DLL side-loading checks
(HijackLibs), invalid or blocklisted signatures, and the known-malware hash list.

Related: [[malware-families]], [[defender-tampering]]
