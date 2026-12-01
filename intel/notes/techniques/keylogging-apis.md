---
title: How keyloggers capture keys
type: technique
tags: [keylogger]
---
# Keylogging APIs

- `SetWindowsHookEx` with a low-level keyboard hook (`WH_KEYBOARD_LL`)
- polling `GetAsyncKeyState` / `GetKeyboardState`
- Raw Input (`RegisterRawInputDevices`)

Games, overlays, macro tools, terminals and anti-cheats use these too — so on their own they mean little. A keylogger
**also has to send what it captured somewhere** ([[exfiltration-channels]]). Kovert Shield only scores heavily when both appear.

**MITRE ATT&CK:** [[T1056.001]]
