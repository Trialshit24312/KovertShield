---
title: AMSI bypass
type: technique
tags: [evasion, powershell]
severity: high
---
# AMSI bypass

AMSI lets Defender inspect scripts right before they run. Attack scripts patch it out — classically by overwriting
`AmsiScanBuffer` in memory or flipping the `amsiInitFailed` flag — before loading their real payload. Legit scripts have
no reason to do this.

```kovert-rule
id: amsi-bypass
title: Disables Windows script scanning (AMSI bypass)
kind: DefenderTamper
weight: 55
min: 2
files: [script, pe]
strings:
  - text: "AmsiScanBuffer"
  - text: "amsiInitFailed"
    nocase: true
  - text: "amsi.dll"
    nocase: true
  - text: "VirtualProtect"
```

**MITRE ATT&CK:** [[T1562.001]]
