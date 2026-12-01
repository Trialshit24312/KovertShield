---
title: "vsls-agent.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, execute]
---
# vsls-agent.exe

Agent for Visual Studio Live Share (Code Collaboration)

## How attackers use it
- **Execute** (T1218): Load a library payload using the --agentExtensionPath parameter (32-bit)
  `vsls-agent.exe --agentExtensionPath {PATH_ABSOLUTE:.dll}`

## Normal locations
- `c:\Program Files (x86)\Microsoft Visual Studio\2019\Professional\Common7\IDE\Extensions\Microsoft\LiveShare\Agent\vsls-agent.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
