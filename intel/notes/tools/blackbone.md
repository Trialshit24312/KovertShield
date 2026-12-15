---
title: BlackBone (process/kernel injection library)
type: tool
tags: [injection, kernel, cheats, hacktool, pua]
aliases: [BlackBoneDrv, Xenos injector, PUA:Win32/Occamy]
severity: medium
---
# BlackBone (process/kernel injection library)

**BlackBone** (github.com/DarthTon/Blackbone, MIT) is an open-source Windows library for memory hacking: manual-mapping DLLs,
injecting code, and — through its kernel driver `BlackBoneDrv*.sys` — reading/writing any process's memory, changing page
protection, hiding memory regions (VAD hiding), granting handle access and mapping unsigned drivers. It is popular with
**game cheats, cheat loaders and injectors** (Xenos is the best-known front end) and shows up in malware loaders too.

Microsoft Defender detects the driver as a potentially unwanted app (seen as `PUA:Win32/Occamy` on the owner's PC, June 2026).
It isn't a *vulnerable* vendor driver, so it isn't in LOLDrivers and the [[byovd-vulnerable-drivers]] hash check doesn't see it.

**Why it matters on a gaming PC:** anti-cheats ban for it, and a cheat that installs it has full kernel access to the machine.
Developers (anti-cheat research, modding) may have it on purpose — so it's shown as a Medium "explain" finding, not malware.

## What identifies it
From the public source (`src/BlackBoneDrv/BlackBoneDef.h`, `BlackBoneDrv.h`):
- The driver creates the device `\Device\BlackBone` and the link `\DosDevices\BlackBone` (UTF-16 in the binary).
- Programs that use the library open `\\.\BlackBone` and load the driver by its versioned file names
  `BlackBoneDrv7.sys`, `BlackBoneDrv8.sys`, `BlackBoneDrv81.sys`, `BlackBoneDrv10.sys`.
- Renamed forks change the device name; these rules then won't fire (the injection-API heuristics still apply to the loader).

Note: `.sys` files outside user folders are only read in a **Full scan**; in Downloads/Desktop/AppData they're read in every scan.

```kovert-rule
id: blackbone-kernel-driver
title: BlackBone memory-hacking driver (used by game cheats and injectors)
kind: Injection
weight: 45
min: 2
files: [pe]
unsigned_only: false
strings:
  - "\\Device\\BlackBone"
  - "\\DosDevices\\BlackBone"
```

```kovert-rule
id: blackbone-driver-loader
title: Program that loads the BlackBone driver (cheat/injector)
kind: Injection
weight: 35
min: 2
files: [pe]
unsigned_only: true
strings:
  - "\\\\.\\BlackBone"
  - "BlackBoneDrv7.sys"
  - "BlackBoneDrv8.sys"
  - "BlackBoneDrv81.sys"
  - "BlackBoneDrv10.sys"
```

**If it's on your PC and you didn't put it there:** treat the cheat/tool that brought it as untrusted, uninstall it, and check
[[fake-game-cheats-lure]] — cheat loaders are a common way stealers arrive.

Related: [[process-injection]] · [[byovd-vulnerable-drivers]] · [[scan-review-2026-12]]
