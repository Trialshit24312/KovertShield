---
title: Packed loaders
type: technique
tags: [packer, loader, evasion]
severity: medium
source: Kovert Shield detection benchmark, 2026-12-12 (338 recent MalwareBazaar samples)
---
# Packed loaders

Most stealers and RATs reach a PC as a "packed" program: the real malware is compressed or encrypted inside a small
loader that unpacks it in memory. Nothing readable is left in the file, so string rules and most YARA rules can't see
what it is. In Kovert Shield's benchmark of 338 recent samples, almost every miss looked like this: only "highly
compressed code", "not signed", "in a user folder" and "created recently". Games, installers and anti-cheat software
are often packed too, so packing alone can't be treated as malware.

What still works on packed files:
- **Known-malware hashes**: an exact copy of a sample someone already reported. The hash list is rebuilt daily from
  MalwareBazaar (newest samples per family and file type) and ThreatFox.
- **Blocklisted signers**: criminals sign loaders with bought or stolen certificates ([[darkgate]]); ReversingLabs'
  and abuse.ch's blocklists name them.
- **The delivery**: lure names, archives opened in Temp, double extensions ([[double-extension-and-rtlo]]), fake
  cheat downloads ([[fake-game-cheats-lure]]).
- **Behaviour once it runs**: Kovert Guard sees the unpacked program's actions (autostart, injection, Defender changes).

Families that mostly arrive packed: [[rhadamanthys]], [[lumma-stealer]], [[darkgate]], [[valleyrat]], [[guloader]].

Related: [[anti-analysis]], [[process-injection]]
