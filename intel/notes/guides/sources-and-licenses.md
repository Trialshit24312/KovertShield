---
title: Sources and licenses
type: guide
tags: [index, legal]
---
# Sources and licenses

Kovert Shield is a free, personal-use project (no sales). That means data released for **non-commercial** use is fine
to use here, as long as each source is credited and its license terms are followed.

| Source | What we use | License / terms |
|---|---|---|
| abuse.ch ThreatFox | SHA-256 hashes + family names of recent malware | CC0. Needs a free Auth-Key (repo secret `ABUSECH_AUTH_KEY`). |
| abuse.ch MalwareBazaar | Recent sample hashes + family names | Free for non-commercial use with an Auth-Key (see abuse.ch terms of use). |
| LOLBAS Project | Windows binaries/scripts attackers abuse, with example commands and MITRE IDs (`tools/lolbas/`) | GPL-3.0 — notes keep the attribution; fine for this free, open project. |
| SCOUT / CIPHER vault (kcyerrid) | 473 ATT&CK technique, 160 malware/tool, 118 threat-actor and 56 campaign notes (`attack/`), imported by `tools/import_scout.py` | MIT (per the project README) — https://github.com/kcyerrid/SCOUT |
| MITRE ATT&CK® | Technique, software, group and campaign ids and names behind those notes | Free to use with attribution — © The MITRE Corporation |
| curbengh/malware-filter | URLhaus malware domains + phishing domains for Web Shield (`web/blocklist.txt`) | CC0 / MIT |
| LOLDrivers | Malicious and vulnerable driver hashes (`build/drivers.json`) | Apache-2.0 — https://www.loldrivers.io |
| chrome-mal-ids (Mallory Bowes) | Malicious browser extension IDs (`build/extensions.json`) | CC BY 4.0 — https://github.com/mallorybowes/chrome-mal-ids |
| MalExt Sentry (toborrm9) | Extensions removed from the Chrome/Edge stores for malware, spyware, search hijacking, adware or unwanted software (`build/extensions.json`); store-policy removals are left out | Data CC BY 4.0 — https://github.com/toborrm9/malicious_extension_sentry |
| abuse.ch Feodo Tracker, C2IntelFeeds | Botnet / C2 server IPs (`build/network.json`) | CC0 (Feodo); CC BY-NC-SA 4.0 (C2IntelFeeds, drb-ra) |
| nikolaischunk/discord-phishing-links | Discord, Steam and NFT phishing domains for Web Shield (`web/blocklist.txt`) | MIT — https://github.com/nikolaischunk/discord-phishing-links |
| LOLRMM | Remote monitoring & management tools and their program names (`build/rmm.json`) | Apache-2.0 — https://lolrmm.io |
| HijackLibs (Wietze Beukema) | DLLs that signed programs load from their own folder (`build/sideload.json`) | GPL-3.0 — https://hijacklibs.net; attributed like LOLBAS above |
| Kovert Shield research vault | Anti-cheat platform requirements, known security-provider registrations, Q4 2026 gamer lures (`static/posture.json`, `static/gaming.json`) | © kovert7554; requirement facts from Riot, Activision, EA, FACEIT and Easy Anti-Cheat pages, defendnot indicators from Huntress |
| Our own notes | Everything else in this vault, including `attack-kovert/` | © kovert7554 |

**Considered and not bundled:** the HaGeZi threat-intelligence domain list (GPL-3.0, ~850k domains — too large for a hosts
file) and Discord-AntiScam's scam-links (no licence stated). Both could be checked at runtime instead.

**Good candidates to add later** (all allow non-commercial use with credit): Florian Roth's signature-base YARA rules
(CC BY-NC 4.0), Elastic's protections-artifacts behaviour rules (Elastic License 2.0 — read before reusing),
YARA rules would need a converter into [[kovert-rule-format]]
or a YARA engine in the app.

If the project ever becomes paid or commercial, re-check every row of this table first.
