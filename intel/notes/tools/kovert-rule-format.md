---
title: Kovert rule format
type: tool
tags: [rules, spec]
---
# Kovert rule format

Rules live inside notes in a fenced block labelled `kovert-rule` (YAML):

```
id: discord-token-grabber          # unique
title: Discord token grabber        # shown in scan results
kind: Stealer                       # Keylogger, Stealer, Exfil, Injection, DefenderTamper, Ransom, AntiAnalysis,
                                    # Downloader, Persistence, Rat, Miner, Loader, Generic
weight: 45                          # 1-100, added to the file's threat score
min: 3                              # how many strings must match
files: [pe, script]                 # pe = programs/DLLs, script = .ps1/.js/.vbs/.bat/...
unsigned_only: true                 # skip validly signed files (default true)
user_writable_only: false           # only fire in AppData/Temp/Downloads/... (default false)
strings:
  - "discord.com/api/webhooks"
  - text: "dQw4w9WgXcQ:"
  - text: "local storage\\leveldb"
    nocase: true
```

Strings are matched as ASCII and UTF-16 (so .NET string tables match too). Keep `min` high enough that a single
common API name can't trigger the rule — legit software uses the same Windows APIs. Score bands: 30 = low, 40 = medium,
60 = high, 85 = critical.
