---
title: DarkGate
type: family
tags: [loader, rat, stealer, autoit, maas]
aliases: [DarkGate Loader, MehCrypter]
severity: critical
source: Public threat reports on DarkGate (2023-2025) and abuse.ch sightings, 2026-12
---
# DarkGate

Malware-as-a-service loader and remote-access trojan written in Delphi, sold on criminal forums since 2023. Spread
through Teams and Skype phishing, malicious ads, fake software and ZIP/MSI attachments. A typical chain drops a copy of
the real AutoIt interpreter (`Autoit3.exe`) next to a compiled AutoIt script (`.a3x`) that decrypts and runs the
payload in memory ([[interpreter-loaders]], [[process-injection]]). It steals browser data, logs keys, mines crypto
and gives the operator a remote desktop.

Many DarkGate programs are signed with valid code-signing certificates that criminals bought or stole. A valid
signature only says who signed a file; Kovert Shield checks signers against ReversingLabs' and abuse.ch's certificate
blocklists, so a blocklisted signer is reported even when the signature itself is valid.

Detection in Kovert Shield: the ditekSHen and CAPE YARA rules for DarkGate (for unpacked copies), the certificate
blocklists, and the known-malware hash list. The packed loaders show little in their content; see [[packed-loaders]].

Related: [[malware-families]], [[keylogging-apis]], [[browser-credential-theft]]
