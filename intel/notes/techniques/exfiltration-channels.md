---
title: Exfiltration channels
type: technique
tags: [exfiltration]
severity: high
---
# How stolen data leaves the PC

- **Discord webhooks** — free, anonymous, and look like normal Discord traffic
- **Telegram bot API** (`api.telegram.org/bot<token>/sendDocument`)
- **SMTP email** with hard-coded credentials ([[agent-tesla]], [[snake-keylogger]])
- **File-sharing / paste sites** (gofile, transfer.sh, pastebin raw)

A hard-coded webhook or bot token inside a downloaded program is a very strong signal.

```kovert-rule
id: hardcoded-exfil-endpoint
title: Contains a hard-coded data-exfiltration endpoint
kind: Exfil
weight: 35
min: 1
user_writable_only: true
strings:
  - "discord.com/api/webhooks/"
  - "discordapp.com/api/webhooks/"
  - "api.telegram.org/bot"
```

**MITRE ATT&CK:** [[T1567]], [[T1041]]
