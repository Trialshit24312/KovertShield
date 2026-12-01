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
# AmsiScanBuffer alone is normal: .NET and script hosts call it to get scanned. Bypasses name the internals they patch.
strings:
  - text: "amsiInitFailed"
    nocase: true
  - text: "AmsiUtils"
    nocase: true
  - text: "amsiContext"
    nocase: true
  - text: "AmsiScanBuffer"
  - text: "[Ref].Assembly.GetType"
    nocase: true
  - "0x80070057"
```

**MITRE ATT&CK:** [[T1562.001]]
