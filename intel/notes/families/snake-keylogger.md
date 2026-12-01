---
title: Snake Keylogger
type: family
tags: [keylogger, stealer, dotnet]
aliases: [404 Keylogger]
severity: high
---
# Snake Keylogger

.NET keylogger/stealer (also sold as "404 Keylogger"). Captures keystrokes, clipboard and screenshots and steals browser
credentials; exfiltrates via SMTP, FTP or Telegram. See [[agent-tesla]], [[keylogging-apis]].

```kovert-rule
id: smtp-keylogger
title: Keylogger that emails what you type
kind: Keylogger
weight: 45
min: 3
files: [pe]
strings:
  - "SetWindowsHookEx"
  - "GetAsyncKeyState"
  - "smtp."
  - "Keystrokes"
  - "Clipboard"
```
