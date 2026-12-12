---
title: Rhadamanthys
type: family
tags: [stealer, maas, loader]
aliases: [Rhadamanthys Stealer]
severity: critical
source: Public threat reports on Rhadamanthys (2022-2025) and abuse.ch sightings, 2026-12
---
# Rhadamanthys

Information stealer sold as malware-as-a-service since late 2022, written in C++ with a custom loader and plugin
system. Spread through malicious ads for popular software, fake game cheats and cracks ([[fake-game-cheats-lure]]),
and phishing. Steals browser passwords and cookies ([[browser-credential-theft]]), crypto wallets
([[crypto-wallet-theft]]), Discord, Telegram and Steam sessions, and can run further payloads.

Its first stage is heavily packed: almost nothing readable is left in the file, so content rules rarely match the
download itself. Kovert Shield finds it through the known-malware hash list (refreshed every day from MalwareBazaar,
per family), the CAPE YARA rules for the loader, and behaviour once it runs (Kovert Guard). A packed, unsigned program
freshly downloaded into a user folder is reported only as "worth a look" on its own; see [[packed-loaders]].

Related: [[malware-families]], [[steam-session-theft]], [[telegram-session-theft]]
