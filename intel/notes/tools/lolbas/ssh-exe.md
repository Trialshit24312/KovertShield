---
title: "ssh.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, execute]
---
# ssh.exe

Ssh.exe is the OpenSSH compatible client can be used to connect to Windows 10 (build 1809 and later) and Windows Server 2019 devices.

## How attackers use it
- **Execute** (T1202): Executes specified command on host machine. The prompt for password can be eliminated by adding the host's public key in the user's authorized_keys file. Adversaries can do the same for execution on remote machines.
  `ssh localhost "{CMD}"`
- **Execute** (T1202): Executes specified command from ssh.exe
  `ssh -o ProxyCommand="{CMD}" .`
- **Execute** (T1202): Executes a DLL from an SMB share by abusing the PKCS11Provider option. The payload executes upon DLL load (DllMain) and requires exporting C_GetFunctionList to prevent premature termination by `ssh.exe`. Note that all backslashes should be escaped (i.e. every `\` should be turned into `\\`).
  `ssh -o PKCS11Provider="\\\\127.0.0.1\\Temp\\example.dll" win@github.com`
- **Execute** (T1202): Executes a local command via the `LocalCommand` option (enabled by `PermitLocalCommand=yes`) after the SSH session is successfully established and authenticated.
  `ssh.exe -o "StrictHostKeyChecking=no" -o "PermitLocalCommand=yes" -o "LocalCommand={CMD}" user@host`
- **Execute** (T1202): Executes a local command through the `KnownHostsCommand` option, which OpenSSH invokes to retrieve host keys during key exchange prior to user authentication. Does not require `PermitLocalCommand` and executes before authentication completes.
  `ssh.exe -o "StrictHostKeyChecking=no" -o "KnownHostsCommand=C:\Windows\System32\cmd.exe /c {CMD}" win@github.com`

## Normal locations
- `c:\windows\system32\OpenSSH\ssh.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
