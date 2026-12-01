---
title: Run key persistence
type: technique
tags: [persistence]
---
# Run / RunOnce keys and Startup folder

The simplest persistence: an entry in `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` (or HKLM, RunOnce,
WOW6432Node) or a shortcut in the Startup folder. Kovert Shield combines "starts automatically" with where the program
lives and whether it's signed — an unsigned program in AppData that starts at login scores much higher than one in Program Files.

```kovert-rule
id: self-installing-autorun
title: Copies itself and adds an autostart entry
kind: Persistence
weight: 20
min: 3
strings:
  - "Software\\Microsoft\\Windows\\CurrentVersion\\Run"
  - text: "schtasks"
    nocase: true
  - "/create"
  - text: "attrib +h"
    nocase: true
```

**MITRE ATT&CK:** [[T1547.001]]
