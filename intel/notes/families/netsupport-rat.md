---
title: NetSupport RAT
type: family
tags: [rat, rmm-abuse, loader]
aliases: [NetSupport, NetSupport Manager RAT, NetSupportRAT]
severity: high
source: Public threat reports on NetSupport Manager abuse (fake browser updates, ClickFix) and abuse.ch sightings, 2026-12
---
# NetSupport RAT

NetSupport Manager is a real, commercially signed remote-support product. Criminals install an old or cracked copy on
victims' PCs and use it as a remote-access trojan. It arrives through fake browser-update pages, fake CAPTCHA pages
([[clickfix-fake-captcha]]) and phishing attachments: a small PowerShell, JScript or VBScript downloads a zip with the
NetSupport client (`client32.exe` plus `client32.ini`, `NSM.LIC`, `PCICL32.DLL`, `HTCTL32.DLL`, `TCCTL32.DLL`,
`remcmdstub.exe`), unpacks it into AppData and adds it to autostart ([[run-key-persistence]]).

Because the client itself is validly signed, Kovert Shield treats it as a remote-access tool (see the RMM list) and
looks harder at how it got there. The rule below catches the downloader scripts: a script in a user folder that
names two or more of the client's own files is setting NetSupport up behind the user's back. IT departments that
deploy NetSupport do it from admin tools, not from scripts in someone's Downloads or Temp folder.

```kovert-rule
id: netsupport-rat-loader
title: Script that secretly installs the NetSupport remote-access client
kind: Rat
weight: 50
min: 2
files: [script]
user_writable_only: true
strings:
  - text: "client32.exe"
    nocase: true
  - text: "client32.ini"
    nocase: true
  - text: "NSM.LIC"
    nocase: true
  - text: "PCICL32.DLL"
    nocase: true
  - text: "HTCTL32.DLL"
    nocase: true
  - text: "TCCTL32.DLL"
    nocase: true
  - text: "remcmdstub.exe"
    nocase: true
```

Related: [[malware-families]], [[lolbins]], [[encoded-powershell]]
