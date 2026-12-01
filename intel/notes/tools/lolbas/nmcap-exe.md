---
title: "Nmcap.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, reconnaissance]
---
# Nmcap.exe

Command-line packet capture utility from Microsoft Network Monitor 3.x.

## How attackers use it
- **Reconnaissance** (T1040): Start capture on all network adapters and save to specified .cap (circular) file.
Optionally, one can add:
- `/TerminateWhen /TimeAfter 30 seconds` to auto-terminate after a relative times (e.g. 30 seconds);
- `/TerminateWhen /Time 04:52:00 AM 9/17/2025` to auto-terminate after a specific date/time;
- `/TerminateWhen /KeyPress x` to terminate when a specific key is pressed.
  `nmcap.exe /network * /capture /file {PATH_ABSOLUTE:.cap}`

## Normal locations
- `C:\Program Files\Microsoft Network Monitor 3\nmcap.exe`
- `C:\Program Files (x86)\Microsoft Network Monitor 3\nmcap.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
