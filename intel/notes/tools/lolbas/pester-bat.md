---
title: "Pester.bat (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, execute]
---
# Pester.bat

Used as part of the Powershell pester

## How attackers use it
- **Execute** (T1216): Execute code using Pester. The third parameter can be anything. The fourth is the payload.
  `Pester.bat [/help|?|-?|/?] "$null; {CMD}"`
- **Execute** (T1216): Execute code using Pester. Example here executes specified executable.
  `Pester.bat ;{PATH:.exe}`

## Normal locations
- `c:\Program Files\WindowsPowerShell\Modules\Pester\<VERSION>\bin\Pester.bat`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
