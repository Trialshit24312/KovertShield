---
title: Discord token grabber
type: family
tags: [stealer, discord, gaming]
aliases: [token logger, Discord grabber]
severity: critical
---
# Discord token grabber

The most common malware in gaming communities. Usually a small Python (packed with PyInstaller), Node.js or .NET
program disguised as a cheat, mod menu, "FPS booster" or game asset — see [[fake-game-cheats-lure]].

**What it does**
- Reads Discord's local storage (`%APPDATA%\discord\Local Storage\leveldb`) to steal the login token — a token is
  as good as your password + 2FA.
- Decrypts tokens and browser passwords using the key in Chromium's `Local State` file ([[browser-credential-theft]]).
- Often also grabs Roblox/Steam cookies ([[steam-session-theft]]), crypto wallets ([[crypto-wallet-theft]]) and screenshots.
- Sends everything to a Discord webhook or Telegram bot ([[exfiltration-channels]]).
- Some "inject" into Discord's own JavaScript so the token is re-stolen after every password change.

**If you were hit:** change your Discord password (this invalidates old tokens), turn on 2FA, check
`%LOCALAPPDATA%\Discord\app-*\modules\discord_desktop_core-*\discord_desktop_core\index.js` is the original
one-liner, and review other accounts saved in your browser.

```kovert-rule
id: discord-token-grabber
title: Discord token grabber
kind: Stealer
weight: 50
min: 4
strings:
  - text: "local storage"
    nocase: true
  - "leveldb"
  - "dQw4w9WgXcQ:"
  - "encrypted_key"
  - "discord.com/api/webhooks"
  - "discordapp.com/api/webhooks"
  - "discord_desktop_core"
exclude:
  - "electron.asar"
  - "Chromium Embedded Framework"
  - "v8_context_snapshot"
  - "CefSharp"
  - "chrome_elf.dll"
```
