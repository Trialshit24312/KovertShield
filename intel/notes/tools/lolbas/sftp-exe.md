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

## Normal locations
- `C:\Windows\System32\OpenSSH\sftp.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
