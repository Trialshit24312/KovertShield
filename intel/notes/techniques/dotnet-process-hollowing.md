---
title: Process hollowing into .NET Framework tools
type: technique
tags: [defense-evasion, injection, stealer, rat]
aliases: [regasm hollowing, msbuild hollowing, applaunch, process hollowing]
severity: critical
---
# Process hollowing into .NET Framework tools

Loaders for AgentTesla, Snake Keylogger, XWorm, Lumma and many others start a **signed Microsoft program** from
`C:\Windows\Microsoft.NET\Framework(64)\v4.0.30319\` — `RegAsm.exe`, `RegSvcs.exe`, `MSBuild.exe`, `InstallUtil.exe`,
`AppLaunch.exe`, `aspnet_compiler.exe`, `vbc.exe`, `CasPol.exe` — suspended, replace its code with the malware, and let it
run. Task Manager then shows a Microsoft tool, signed and in a Windows folder. Kaspersky found about a third of 2026
stealer infections executing from that folder.

## The tell
These are developer/installer tools. Real use always passes arguments (a project, an assembly), and they don't talk to
the internet. A copy **started with no arguments**, especially by a program in Downloads/AppData/Temp, and with network
connections, is a hollowed husk.

## What Kovert Shield does
- Memory scan: flags bare .NET Framework tools as process hollowing (critical with network or a user-folder parent) and
  scores the parent loader.
- Kovert Guard: stops the husk the moment it starts if the loader lives in a user folder, kills the loader and sends its
  file to the full check (quarantined when critical).

**MITRE ATT&CK:** [[T1055]], [[T1218]]
