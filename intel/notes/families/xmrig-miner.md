---
title: XMRig miners
type: family
tags: [miner, crypto]
severity: high
---
# XMRig-based coin miners

XMRig is a legitimate open-source Monero miner, but most copies found on gamers' PCs were dropped by malware: they burn
your GPU/CPU (lower FPS, higher temps, higher power bill) and often hide when Task Manager opens. Bundled with cracked
games and fake cheats ([[fake-game-cheats-lure]]).

```kovert-rule
id: hidden-coin-miner
title: Cryptocurrency miner
kind: Miner
weight: 40
min: 2
strings:
  - "stratum+tcp://"
  - "stratum+ssl://"
  - "--donate-level"
  - text: "xmrig"
    nocase: true
  - "randomx"
```
