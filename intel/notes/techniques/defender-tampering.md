---
title: Defender tampering
type: technique
tags: [defense-evasion]
severity: critical
---
# Defender tampering

Malware (and many "loader" scripts) adds Defender exclusions for its own folder or for `powershell.exe`, or turns off
real-time protection via `Set-MpPreference` or registry policies. Kovert Shield audits every exclusion and policy and keeps
the originals in the Recovery Vault when it removes them. Turning on **Tamper Protection** blocks most of this.

```kovert-rule
id: defender-tamper-script
title: Tries to switch off or blind Microsoft Defender
kind: DefenderTamper
weight: 50
min: 2
# Policy names alone appear in Windows Security and admin tools; the PowerShell parameters are what tampering carries.
strings:
  - text: "Add-MpPreference"
    nocase: true
  - text: "Set-MpPreference"
    nocase: true
  - text: "-ExclusionPath"
    nocase: true
  - text: "-ExclusionProcess"
    nocase: true
  - text: "-DisableRealtimeMonitoring"
    nocase: true
  - text: "-DisableBehaviorMonitoring"
    nocase: true
  - text: "-DisableIOAVProtection"
    nocase: true
```

**MITRE ATT&CK:** [[T1562.001]]
