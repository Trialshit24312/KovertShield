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
| Our own notes | Everything else in this vault | © kovert7554 |

**Good candidates to add later** (all allow non-commercial use with credit): Florian Roth's signature-base YARA rules
(CC BY-NC 4.0), Elastic's protections-artifacts behaviour rules (Elastic License 2.0 — read before reusing),
MITRE ATT&CK technique descriptions (free with attribution). YARA rules would need a converter into [[kovert-rule-format]]
or a YARA engine in the app.

If the project ever becomes paid or commercial, re-check every row of this table first.
