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
| Our own notes | Everything else in this vault, including `attack-kovert/` | © kovert7554 |

**Good candidates to add later** (all allow non-commercial use with credit): Florian Roth's signature-base YARA rules
(CC BY-NC 4.0), Elastic's protections-artifacts behaviour rules (Elastic License 2.0 — read before reusing),
YARA rules would need a converter into [[kovert-rule-format]]
or a YARA engine in the app.

If the project ever becomes paid or commercial, re-check every row of this table first.
