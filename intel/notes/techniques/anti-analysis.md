---
title: Anti-analysis checks
type: technique
tags: [evasion]
---
# Anti-analysis

Malware checks for virtual machines, sandboxes and debuggers (VirtualBox/VMware tools, Sandboxie, Wine) and stays dormant
if it finds them. Legit software rarely checks for all of these at once.

```kovert-rule
id: sandbox-evasion
title: Checks for virtual machines and sandboxes
kind: AntiAnalysis
weight: 20
min: 3
strings:
  - "VBoxService"
  - "VBoxTray"
  - "vmtoolsd"
  - "SbieDll.dll"
  - "wine_get_unix_file_name"
  - "CheckRemoteDebuggerPresent"
```

**MITRE ATT&CK:** [[T1497]], [[T1622]]
