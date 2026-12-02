---
title: Malicious browser extensions
type: technique
tags: [browser, adware, data-theft, hijacking]
severity: high
aliases: [bad extension, browser hijacker, extension malware]
---
# Malicious browser extensions

Extensions can read every page you open, change what you see and talk to the internet, so a bad one is a quiet way to steal
cookies and logins, inject ads or affiliate links, and redirect searches. Common routes in:
- **Fake utilities** — video downloaders, PDF converters, "AI" helpers, VPNs and ad blockers that do the job *and* harvest data.
- **Bought extensions** — a popular, honest extension is sold and the new owner pushes a malicious update to every user.
- **Sideloading** — malware forces an extension in with "Load unpacked" or `--load-extension` (see [[browser-credential-theft]]).

## How Kovert Shield checks it
- Every installed Chrome, Edge, Brave, Vivaldi and Chromium extension ID is matched against **chrome-mal-ids**
  (~9,600 IDs reported by researchers, refreshed daily). Confirmed ones are High, reported-only ones Medium.
- **Block and remove** adds the ID to the browser's `ExtensionInstallBlocklist` policy, so the browser removes it on restart and
  can't reinstall it through sync. (The browser then shows "managed by your organization" — that's the block rule.)
- Kovert Guard re-checks installed extensions every 10 minutes.
- Extensions installed outside a web store are flagged separately, whatever their ID.

After removing one, change the passwords for sites you used while it was installed and sign out of other sessions.

Related: [[browser-credential-theft]], [[exfiltration-channels]], [[T1176]]

_Data: chrome-mal-ids by Mallory Bowes (https://github.com/mallorybowes/chrome-mal-ids), CC BY 4.0._
