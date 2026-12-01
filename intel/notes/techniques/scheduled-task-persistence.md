---
title: Scheduled task persistence
type: technique
tags: [persistence]
---
# Scheduled tasks

Tasks can start at logon, every few minutes, or when idle, and can be marked `Hidden`. Malware names them after
Windows or browser updaters. Kovert Shield reads the task XML files directly and checks what each task runs.

**MITRE ATT&CK:** [[T1053.005]]
