---
title: Botnet command-and-control connections
type: technique
tags: [network, c2, botnet]
severity: critical
aliases: [c2, command and control, feodo]
---
# Botnet command-and-control connections

Once malware runs it "phones home" to a command-and-control (C2) server to receive orders, download more malware and send
stolen data. Many families talk to a raw IP address instead of a domain, so a hosts-file block list (Web Shield) can't stop them.

## How Kovert Shield checks it
- Reads the PC's live TCP connection table (like `netstat -ano`) with the process that owns each connection.
- Matches remote addresses against **abuse.ch Feodo Tracker** (botnet C2s such as Emotet, QakBot, Dridex, Pikabot) and, when the
  intel workflow has an abuse.ch key, **ThreatFox** IP:port indicators. **C2IntelFeeds** adds Cobalt Strike, Sliver and similar
  attack servers found by internet scanning (a match there is High rather than Critical). Entries are kept for 30 days after they were last seen.
- A Feodo/ThreatFox match is Critical: the scan offers **Stop and quarantine**, and Kovert Guard (checking every 30 s) stops unsigned programs in
  user folders automatically when auto-block is on.

A legitimate, signed program connected to a C2 address usually means it was injected into — run a Full scan.

Related: [[exfiltration-channels]], [[process-injection]], [[T1071]]

_Data: abuse.ch Feodo Tracker and ThreatFox (CC0); C2IntelFeeds by drb-ra (CC BY-NC-SA 4.0)._
