---
title: Shadow copy deletion
type: technique
tags: [impact, ransomware]
severity: critical
---
# Deleting backups before encrypting

Ransomware deletes Volume Shadow Copies and disables recovery so files can't be restored:
`vssadmin delete shadows /all /quiet`, `wmic shadowcopy delete`, `bcdedit /set {default} recoveryenabled no`,
`wbadmin delete catalog`. Turn on **Ransomware protection** (Controlled Folder Access) in Kovert Shield's Protection page.

```kovert-rule
id: ransomware-backup-wipe
title: Deletes backups like ransomware
kind: Ransom
weight: 55
min: 2
strings:
  - text: "delete shadows"
    nocase: true
  - text: "shadowcopy delete"
    nocase: true
  - text: "recoveryenabled no"
    nocase: true
  - text: "delete catalog"
    nocase: true
  - text: "YOUR FILES HAVE BEEN ENCRYPTED"
    nocase: true
```

**MITRE ATT&CK:** [[T1490]]
