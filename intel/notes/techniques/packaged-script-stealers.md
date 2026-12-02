---
title: Packaged-script stealers (PyInstaller, Discord injection)
type: technique
tags: [stealer, python, discord, fake-cheats]
aliases: [pyinstaller stealer, python grabber, discord injection, index.js injection]
severity: critical
---
# Packaged-script stealers (PyInstaller, Discord injection)

Most stealers that spread in gaming and FiveM communities are not written in C++ — they're Python (or Node.js) scripts
turned into an `.exe` with **PyInstaller**, **Nuitka** or **pkg**, then shared as a "cheat", "executor", "spoofer",
"mod menu" or "FPS booster" on Discord, MediaFire, Mega or GoFile. Open-source builders make them in a minute.

## How to recognise them
- **The bundle**: PyInstaller programs carry a table of contents at the end of the file listing every Python module
  inside. Stealers give themselves away by the modules they bundle: `browser_cookie3` (browser cookies),
  `win32crypt` (decrypting saved passwords), `discord_webhook` / `dhooks` (sending loot to Discord), `pynput`
  (keylogging), `telebot` (Telegram exfiltration). Legit Python apps almost never combine two of these.
- **Where it came from**: Windows remembers the download site in the file's Mark-of-the-Web. A program from
  `cdn.discordapp.com` or a file-sharing site that isn't signed deserves a closer look ([[fake-game-cheats-lure]]).
- **Discord injection**: many grabbers don't just steal the token once — they rewrite Discord's own
  `discord_desktop_core\index.js` so every future login, password change or new payment card is sent to the attacker.
  The clean file is a single line, `module.exports = require('./core.asar');`. Anything else (that isn't a known
  client mod such as Vencord or BetterDiscord) is an infection. Changing your password doesn't help until the file is
  fixed, because the injected code reports the new password too.

## What Kovert Shield does
- Flags programs bundled with PyInstaller/Nuitka/AutoIt/pkg in user folders, and scores bundles whose module list
  matches the rule below.
- Reads the Mark-of-the-Web and adds weight for programs and scripts from chat/file-sharing CDNs.
- Checks every installed Discord client (Stable, PTB, Canary) for an injected `index.js` and restores the clean
  one (the injected file goes to the Recovery Vault as evidence).

After cleaning a Discord injection: log out of Discord everywhere, change the password, turn on 2FA, and check
Authorized Apps — the stolen token stops working when the password changes.

```kovert-rule
id: python-stealer-modules
title: Python stealer modules bundled in an .exe
kind: Stealer
weight: 50
min: 2
files: [pe, script]
strings:
  - "browser_cookie3"
  - "win32crypt"
  - "discord_webhook"
  - "dhooks"
  - "pynput.keyboard"
  - "telebot"
  - "robloxpy"
  - "browser_history"
```

**MITRE ATT&CK:** [[T1555.003]], [[T1539]], [[T1567]], [[T1056.001]], [[T1204.002]]
