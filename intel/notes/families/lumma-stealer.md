---
title: Lumma Stealer
type: family
tags: [stealer, maas]
aliases: [LummaC2, Lumma]
severity: critical
---
# Lumma Stealer (LummaC2)

Malware-as-a-service stealer active since 2022, written in C/C++. Heavily spread through fake CAPTCHA pages that trick
people into pasting a PowerShell command ([[clickfix-fake-captcha]]), cracked software and fake game downloads.
Steals browser data, crypto wallets and 2FA browser extensions. In May 2025 Microsoft and the US Justice Department
seized a large part of its infrastructure (thousands of domains); variants continued afterwards.

Watch for: [[encoded-powershell]] launched from the Run dialog, `mshta` fetching remote content ([[lolbins]]).
