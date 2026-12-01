---
title: RedLine Stealer
type: family
tags: [stealer, maas, dotnet]
aliases: [RedLine]
severity: critical
---
# RedLine Stealer

A .NET information stealer sold as malware-as-a-service since around 2020 and one of the most widespread stealers of
the early 2020s. Spread through fake cracks, game cheats, YouTube "free software" videos and malicious ads
([[fake-game-cheats-lure]]).

Steals saved browser passwords, cookies and autofill ([[browser-credential-theft]]), crypto wallets
([[crypto-wallet-theft]]), Telegram sessions ([[telegram-session-theft]]), Discord tokens, VPN and FTP credentials, plus
system information. In October 2024 an international law-enforcement action ("Operation Magnus") disrupted RedLine and
the related META stealer, but copies and clones still circulate.

Detection in Kovert Shield comes from the combined stealer rules (browser + wallet + exfil) rather than one family string.
