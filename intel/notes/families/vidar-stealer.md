---
title: Vidar Stealer
type: family
tags: [stealer, maas]
aliases: [Vidar]
severity: high
---
# Vidar

Commodity info-stealer (derived from the older Arkei stealer) seen since 2018. Known for hiding its command-server
address inside public profile pages (for example gaming or messaging profiles) so the address can change without a new
build. Steals browser data, wallets and files, then often deletes itself. See [[browser-credential-theft]], [[crypto-wallet-theft]].

## 2026: Vidar 2.0
Vidar was rewritten in C with multithreading (Vidar 2.0, late 2025) and in early 2026 became the single most common
stealer by infected devices, as Lumma activity fell after law-enforcement disruption. Typical lures: fake game cheats
(Counter-Strike 2, Fortnite) advertised on Reddit, GitHub and Discord, often shipped as `Bootstrapper.exe` inside a ZIP
and with instructions to turn off antivirus first.

What helps against it in Kovert Shield: lure-name and run-from-archive signals ([[fake-game-cheats-lure]]), Kovert
Guard's alert when Defender is switched off or an exclusion appears ([[defender-tampering]]), and the stealer rules in
[[browser-credential-theft]].

Sources: SecurityWeek / Flashpoint midyear 2026; Kaspersky (June 2026); SC Media on Vidar 2.0 gaming campaigns.
