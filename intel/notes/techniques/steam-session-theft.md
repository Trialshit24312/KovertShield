---
title: Steam and game account theft
type: technique
tags: [stealer, gaming]
---
# Steam / game account theft

Stealers grab Steam's `config\loginusers.vdf`, `ssfn*` sentry files and browser cookies for Steam, Epic, Roblox and
Riot to hijack accounts and sell skins/items. See [[discord-token-grabber]], [[fake-game-cheats-lure]].

```kovert-rule
id: game-account-stealer
title: Steals game account sessions
kind: Stealer
weight: 35
min: 3
strings:
  - "loginusers.vdf"
  - "ssfn"
  - ".ROBLOSECURITY"
  - text: "\\Epic Games\\"
  - text: "Riot Games"
```

**MITRE ATT&CK:** [[T1539]]
