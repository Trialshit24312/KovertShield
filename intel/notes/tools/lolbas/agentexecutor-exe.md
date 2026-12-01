---
title: "AgentExecutor.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, execute]
---
# AgentExecutor.exe

Intune Management Extension included on Intune Managed Devices

## How attackers use it
- **Execute** (T1218): Spawns powershell.exe and executes a provided powershell script with ExecutionPolicy Bypass argument
  `AgentExecutor.exe -powershell "{PATH_ABSOLUTE:.ps1}" "{PATH_ABSOLUTE:.1.log}" "{PATH_ABSOLUTE:.2.log}" "{PATH_ABSOLUTE:.3.log}" 60000 "C:\Windows\SysWOW64\WindowsPowerShell\v1.0" 0 1`
- **Execute** (T1218): If we place a binary named powershell.exe in the specified folder path, agentexecutor.exe will execute it successfully
  `AgentExecutor.exe -powershell "{PATH_ABSOLUTE:.ps1}" "{PATH_ABSOLUTE:.1.log}" "{PATH_ABSOLUTE:.2.log}" "{PATH_ABSOLUTE:.3.log}" 60000 "{PATH_ABSOLUTE:folder}" 0 1`

## Normal locations
- `C:\Program Files (x86)\Microsoft Intune Management Extension\AgentExecutor.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
