---
title: Clipboard hijacking (crypto clipper)
type: technique
tags: [stealer, crypto]
---
# Clipboard hijacking

"Clippers" watch the clipboard and swap any crypto address you copy for the attacker's, so payments go to them.
They combine clipboard APIs with address-format patterns.

```kovert-rule
id: crypto-clipper
title: Swaps crypto addresses in your clipboard
kind: Stealer
weight: 40
min: 4
strings:
  - "GetClipboardData"
  - "SetClipboardData"
  - "AddClipboardFormatListener"
  - "^(bc1|[13])"
  - "^0x[a-fA-F0-9]{40}"
```

**MITRE ATT&CK:** [[T1115]]
