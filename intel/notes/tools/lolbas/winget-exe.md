---
title: "winget.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, awl-bypass, download, execute]
---
# winget.exe

Windows Package Manager tool

## How attackers use it
- **Execute** (T1105): Downloads a file from the web address specified in .yml file and executes it on the system. Local manifest setting must be enabled in winget for it to work: `winget settings --enable LocalManifestFiles`
  `winget.exe install --manifest {PATH:.yml}`
- **Download** (T1105): Download and install any software from the Microsoft Store using its name or Store ID, even if the Microsoft Store App itself is blocked on the machine. For example, use "Sysinternals Suite" or `9p7knl5rwt25` for obtaining ProcDump, PsExec via the Sysinternals Suite. Note: a Microsoft account is required for this.
  `winget.exe install --accept-package-agreements -s msstore {name or ID}`
- **AWL Bypass** (T1105): Download and install any software from the Microsoft Store using its name or Store ID, even if the Microsoft Store App itself is blocked on the machine, and even if AppLocker is active on the machine. For example, use "Sysinternals Suite" or `9p7knl5rwt25` for obtaining ProcDump, PsExec via the Sysinternals Suite. Note: a Microsoft account is required for this.
  `winget.exe install --accept-package-agreements -s msstore {name or ID}`
- **Execute** (T1218): Apply a WinGet Configuration (DSC) file. A PowerShell DSC Script resource in the file runs its `SetScript` value as a child process of the signed Microsoft binary `ConfigurationRemotingServer.exe`, not `powershell.exe`. The `configure` command also accepts the aliases `configuration` and `dsc`, a positional file argument, and any file extension. Remote files are supported with a URL in place of the path, in which case winget downloads the file itself.
  `winget.exe configure -f {PATH} --accept-configuration-agreements --disable-interactivity`

## Normal locations
- `C:\Users\<username>\AppData\Local\Microsoft\WindowsApps\winget.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
