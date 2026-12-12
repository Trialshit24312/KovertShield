---
title: WannaCry
type: family
tags: [ransomware, worm]
aliases: [WannaCrypt, WanaCrypt0r, WannaCryptor, Wana Decrypt0r]
severity: critical
source: Public incident reports (May 2017 outbreak) and abuse.ch MalwareBazaar sightings, 2026-12
---
# WannaCry

Ransomware worm from May 2017 that spread on its own through the SMBv1 flaw EternalBlue (MS17-010), encrypting files
with the `.WNCRY` extension and showing the "Wana Decrypt0r" ransom window. It is still uploaded to MalwareBazaar every
week in 2026, because infected, unpatched machines keep re-spreading old copies; see [[wannacryptor]] for the feed's other
name for it.

How it is built: a worm part (installed as the `mssecsvc2.0` service, "Microsoft Security Center (2.0) Service",
file `mssecsvc.exe`) scans for SMB hosts and drops the encryptor `tasksche.exe`, which unpacks its resources from a zip
whose password is `WNcry@2ol7`. Many recent samples are the small loader DLL from the exploit's payload stage, which
carries the same file names. It deletes shadow copies ([[shadow-copy-deletion]]) and grants everyone access to the
folder with `icacls . /grant Everyone:F /T /C /Q`.

Protection: Windows updates since March 2017 close the SMB hole; SMBv1 is off by default on Windows 10 1709 and later.

Kovert Shield's own detection comes from the rule below, the ReversingLabs YARA rule `Win32_Ransomware_WannaCry`, and the
known-malware hash list. The strings below are the worm's own file, service and password names, which no legitimate
program uses.

```kovert-rule
id: wannacry-ransomware
title: WannaCry ransomware
kind: Ransom
weight: 85
min: 2
files: [pe]
strings:
  - "tasksche.exe"
  - "mssecsvc.exe"
  - "mssecsvc2.0"
  - "Microsoft Security Center (2.0) Service"
  - "WNcry@2ol7"
  - "WanaCrypt0r"
  - "WANACRY!"
  - "@WanaDecryptor@"
  - ".WNCRY"
  - "qeriuwjhrf"
```

Related: [[malware-families]], [[shadow-copy-deletion]]
