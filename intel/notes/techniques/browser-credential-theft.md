---
title: Browser credential theft
type: technique
tags: [stealer, credentials]
severity: critical
---
# Browser password and cookie theft

Chromium browsers store saved passwords in `Login Data` and cookies in `Cookies`, encrypted with a key kept in
`Local State` (`encrypted_key`, protected by DPAPI). Stealers read all three and call `CryptUnprotectData`. Newer
Chrome versions add app-bound encryption, so stealers increasingly inject into the browser instead.

**Protect yourself:** use a password manager with a master password instead of browser-saved passwords, and enable 2FA
everywhere — stolen cookies can bypass passwords but session alerts help.

```kovert-rule
id: chromium-credential-stealer
title: Steals saved browser passwords and cookies
kind: Stealer
weight: 45
min: 4
strings:
  - "Login Data"
  - "Local State"
  - "encrypted_key"
  - "CryptUnprotectData"
  - text: "Web Data"
  - text: "\\Network\\Cookies"
  - "logins.json"
# Every Electron/CEF app embeds Chromium's own password/cookie code — that's the browser, not a thief.
exclude:
  - "electron.asar"
  - "Chromium Embedded Framework"
  - "v8_context_snapshot"
  - "CefSharp"
  - "chrome_elf.dll"
```

**MITRE ATT&CK:** [[T1555.003]], [[T1539]]
