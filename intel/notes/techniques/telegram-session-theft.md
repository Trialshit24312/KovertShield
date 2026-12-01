---
title: Telegram session theft
type: technique
tags: [stealer]
---
# Telegram session theft

Copying `Telegram Desktop\tdata` gives an attacker a logged-in Telegram session without the password.

```kovert-rule
id: telegram-session-stealer
title: Steals Telegram Desktop sessions
kind: Stealer
weight: 30
min: 2
strings:
  - "Telegram Desktop"
  - "tdata"
  - "key_datas"
```

**MITRE ATT&CK:** [[T1539]]
