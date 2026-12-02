---
title: Script loaders with their own interpreter
type: technique
tags: [persistence, defense-evasion, loader]
aliases: [portable python malware, luajit loader, java rat, node loader]
severity: high
---
# Script loaders with their own interpreter

Instead of an `.exe` that antivirus can fingerprint, newer loaders drop a portable interpreter plus a script into
AppData and register it to start at sign-in: `pythonw.exe stealer.py`, `luajit.exe` with a `.txt`/`.lua` script
(TroyDen's fake GitHub repos), `javaw.exe -jar` (the Powercat Java RAT behind fake Xeno), `node.exe` or AutoIt.
The interpreter is often signed, so a signature check alone says "fine".

## What Kovert Shield does
Startup entries and Kovert Guard's startup watch look at *what* the interpreter runs: a script in a user folder started at
every sign-in scores high, more if the interpreter itself was dropped in a user folder, and the script text is checked
against Kovert Intel rules. See [[gaming-malware-2026]].

**MITRE ATT&CK:** [[T1547.001]], [[T1059]]
