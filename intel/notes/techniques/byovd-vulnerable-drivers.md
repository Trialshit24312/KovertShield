---
title: Bring your own vulnerable driver (BYOVD)
type: technique
tags: [evasion, privilege-escalation, kernel, cheats, ransomware]
severity: high
aliases: [byovd, vulnerable driver, kdmapper]
---
# Bring your own vulnerable driver (BYOVD)

Windows only loads kernel drivers that are signed, so attackers bring a **legitimate, signed driver that has a known hole**
and load it as a service. The hole lets them read and write kernel memory, which they use to kill antivirus and EDR
processes, hide files, or map their own unsigned driver.

Real-world examples:
- **kdmapper** (used by many game cheats and spoofers) maps unsigned drivers through Intel's `iqvw64e.sys` network-diagnostics driver (CVE-2015-2291).
- **BlackByte** ransomware abused MSI Afterburner's `RTCore64.sys` (CVE-2019-16098) to switch off security tools.
- **RobbinHood** ransomware loaded Gigabyte's `gdrv.sys` (CVE-2018-19320) to load its own driver.
- "Terminator"/AV-killer tools abuse anti-malware vendors' own old drivers (e.g. Zemana's `zam64.sys`).

## How Kovert Shield checks it
- The **Drivers** scan phase hashes every registered kernel driver and every file in `System32\drivers` and compares them with
  the LOLDrivers catalogue (~2,200 hashes, refreshed daily). Malicious drivers are Critical; vulnerable ones are Medium
  (High when loaded from a user folder such as `%TEMP%`, where kdmapper-style tools drop them).
- Kovert Guard re-checks the driver list every minute and alerts on new matches.
- It flags `VulnerableDriverBlocklistEnable = 0` — Microsoft's built-in blocklist (on by default in Windows 11 22H2+) switched off,
  something cheat and "anti-cheat bypass" guides tell people to do.

## What to do
A vulnerable driver usually comes from a real app (fan/RGB/overclocking tools, old hardware utilities). Update or uninstall that
app; if you don't recognise it, disable the driver and restart.

Related: [[defender-tampering]], [[fake-game-cheats-lure]], [[T1068]], [[T1562]]

_Data: LOLDrivers (https://www.loldrivers.io), Apache-2.0._
