---
title: StealC
type: family
tags: [stealer, maas, loader]
aliases: [Stealc, StealC v2]
severity: high
---
# StealC

Malware-as-a-service stealer rented on forums and Telegram, one of the three highest-volume stealers of 2026 with
[[vidar-stealer]] and [[lumma-stealer]]. Often delivered by the Amadey loader, through fake/cracked software pushed by
SEO poisoning and ads, ClickFix/FileFix pages ([[clickfix-fake-captcha]]) and fake GitHub repositories.

Names seen in the wild mix meaningful lures such as `Licence_Version_Loader.exe` with random file names. It steals
browser passwords and cookies, crypto wallets, messaging sessions and can download further malware.

**What to do after an infection:** from a clean device, change passwords, revoke sessions (Google, Discord, Steam,
Microsoft), move crypto to a new wallet, then clean the PC.

Sources: Microsoft Security blog "StealC and Amadey" (June 2026); Kaspersky (June 2026); Acronis FileFix report (2025).
