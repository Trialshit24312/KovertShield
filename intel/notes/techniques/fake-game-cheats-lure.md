---
title: Fake cheats, mod menus and cracks
type: technique
tags: [initial-access, gaming, fivem, social-engineering]
severity: critical
---
# Fake cheats, mod menus and cracks

The #1 way gamers get infected. "Free" FiveM/GTA mod menus, executors, aimbots, spoofers, "FPS unlockers" and cracked
games are shared on YouTube, TikTok, Discord servers and forums. Common tricks:
- **"Turn off your antivirus, it's a false positive"** — real cheat makers say this too, which is exactly why it works.
- **Password-protected zip/rar** so scanners can't look inside.
- **Huge padded files** (hundreds of MB of zeros) to exceed upload/scan limits.
- **Fake download pages** that look like the real project.

Payloads: [[discord-token-grabber]], [[redline-stealer]], [[lumma-stealer]], [[xworm]], [[xmrig-miner]].

Kovert Shield signals: unsigned program in Downloads/Temp, [[double-extension-and-rtlo]], stealer rules, Defender exclusions
added right before launch ([[defender-tampering]]).

**MITRE ATT&CK:** [[T1204.002]]
