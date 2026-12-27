---
title: "Sftp.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, execute]
---
# Sftp.exe

sftp.exe is a Windows command-line utility that uses the Secure File Transfer Protocol (SFTP) to securely transfer files between a local machine and a remote server.

## How attackers use it
- **Execute** (T1202): Spawns ssh.exe which in turn spawns the specified command line. See also this project's entry for ssh.exe.
  `sftp -o ProxyCommand="{CMD}" .`
- **Execute** (T1202): Spawns ssh.exe which in turn spawns the specified command line. See also this project's entry for ssh.exe.
  `sftp -D "{CMD}"`
- **Execute** (T1202): Executes a command via the `-S` transport-program option. `sftp.exe` spawns the specified program directly (not through `ssh.exe`) using `CreateProcessW`, which does not search `%PATH%`, so an absolute path is required.
  `sftp.exe -S "C:\Windows\System32\cmd.exe /c {CMD}" localhost`
- **Execute** (T1202): Executes a local command through the `KnownHostsCommand` option. `sftp.exe` forwards `-o` options to its child `ssh.exe` process, which invokes `KnownHostsCommand` to retrieve host keys during key exchange prior to user authentication. Does not require `PermitLocalCommand` and executes before authentication completes.
  `sftp.exe -o "StrictHostKeyChecking=no" -o "KnownHostsCommand=C:\Windows\System32\cmd.exe /c {CMD}" win@github.com`

## Normal locations
- `C:\Windows\System32\OpenSSH\sftp.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
