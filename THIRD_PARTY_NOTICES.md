# Third-party notices

Kovert Shield by kovert7554 is free and non-commercial. It ships (embedded in the app, and as signed updates from `intel/`)
data from the projects below. Each keeps its own licence; full texts are in [`intel/licenses/`](intel/licenses/).
Licences were checked against each project's own LICENSE/README on 2026-12-02.

## Data shipped in the app

| Data (file in `intel/`) | Source | Licence | Changes we make |
|---|---|---|---|
| Vulnerable / malicious driver hashes (`build/drivers.json`) | [LOLDrivers](https://www.loldrivers.io) — MagicSword | Apache-2.0 ([text](intel/licenses/LOLDrivers-Apache-2.0.txt)) | Reduced to hash, name, product, id |
| Remote-access tools (`build/rmm.json`) | [LOLRMM](https://lolrmm.io) — MagicSword | Apache-2.0 ([text](intel/licenses/LOLRMM-Apache-2.0.txt)) | Reduced to tool and program names |
| Sideloadable DLLs (`build/sideload.json`) | [HijackLibs](https://hijacklibs.net) — Wietze Beukema | GPL-3.0 ([text](intel/licenses/HijackLibs-GPL-3.0.txt)) | Reduced to DLL, vulnerable program, expected folder |
| LOLBin notes (`notes/tools/lolbas/`) | [LOLBAS Project](https://lolbas-project.github.io) | GPL-3.0 ([text](intel/licenses/LOLBAS-GPL-3.0.txt)) | Converted to vault notes |
| Malicious browser extensions (`build/extensions.json`) | [chrome-mal-ids](https://github.com/mallorybowes/chrome-mal-ids) — Mallory Bowes; [MalExt Sentry](https://github.com/toborrm9/malicious_extension_sentry) — toborrm9 | CC BY 4.0 ([1](intel/licenses/chrome-mal-ids-CC-BY-4.0.md), [2](intel/licenses/malicious_extension_sentry-CC-BY-4.0.md)) | Merged, store-policy removals left out |
| C2 servers (`build/network.json`) | [abuse.ch](https://abuse.ch) Feodo Tracker and ThreatFox; [C2IntelFeeds](https://github.com/drb-ra/C2IntelFeeds) — drb-ra | CC0 (abuse.ch, [terms](intel/licenses/abuse.ch-terms.txt)); **CC BY-NC-SA 4.0** (C2IntelFeeds, [note](intel/licenses/C2IntelFeeds-CC-BY-NC-SA-4.0.txt)) | Merged; kept 30 days; known-good addresses removed. C2IntelFeeds entries are shared under CC BY-NC-SA 4.0 |
| Malware hashes (`feeds/abusech-sha256.txt`) | abuse.ch MalwareBazaar and ThreatFox | abuse.ch terms ([note](intel/licenses/abuse.ch-terms.txt)) | Hashes only |
| Web Shield block list (`web/blocklist.txt`) | URLhaus via [curbengh/malware-filter](https://github.com/curbengh/malware-filter) (© 2023 Ming Di Leom); [nikolaischunk/discord-phishing-links](https://github.com/nikolaischunk/discord-phishing-links) (© 2021 nikolaischunk); [Infoblox Threat Intel](https://github.com/infobloxopen/threat-intelligence) | MIT ([1](intel/licenses/malware-filter-MIT.txt), [2](intel/licenses/discord-phishing-links-MIT.txt)); CC BY 4.0 ([Infoblox](intel/licenses/Infoblox-threat-intelligence-CC-BY-4.0.txt)) | Merged, 30-day expiry, known-good domains removed (MISP warninglists, CC0, used at build time only) |
| Known-exploited CVEs (`build/kev.json`) | [CISA KEV catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | CC0 1.0 ([text](intel/licenses/CISA-KEV-CC0-1.0.txt)) | Reduced to CVE, vendor, product, name, dates, ransomware flag |
| ATT&CK notes (`notes/attack/`) | SCOUT/CIPHER vault — kcyerrid; ids/names © MITRE | **No licence file yet** ([status](intel/licenses/SCOUT-status.txt)); MITRE ATT&CK® Terms of Use ([text](intel/licenses/MITRE-ATTACK-Terms.txt)) | Imported by `tools/import_scout.py`; licence-clean alternative: `tools/import_attack.py` |
| Anti-cheat requirements, security-provider registrations, gamer lures (`static/posture.json`, `static/gaming.json`) | Kovert Shield research vault | © kovert7554 (facts from Riot, Activision, EA, FACEIT, Easy Anti-Cheat and Huntress public pages) | — |

Used at **build time only** (not shipped): MISP warninglists (CC0 1.0) — https://github.com/MISP/misp-warninglists

## Libraries

| Library | Licence | Note |
|---|---|---|
| NvAPIWrapper.Net 0.8.1.101 — falahati | LGPL-3.0 ([text](intel/licenses/NvAPIWrapper-LGPL-3.0.txt)) | LGPL lets users swap the library. Inside a single-file exe that's hard — ship `NvAPIWrapper.dll` as a separate file (`ExcludeFromSingleFile`) or replace it with direct NVAPI calls |
| .NET runtime, System.Management, System.ServiceProcess.ServiceController — Microsoft | MIT | |

## Attribution lines (for the About page)
Data: LOLDrivers & LOLRMM (Apache-2.0) · HijackLibs & LOLBAS (GPL-3.0) · chrome-mal-ids, MalExt Sentry, Infoblox Threat Intel (CC BY 4.0) ·
abuse.ch (CC0) · C2IntelFeeds by drb-ra (CC BY-NC-SA 4.0) · malware-filter, discord-phishing-links (MIT) · CISA KEV (CC0) ·
MITRE ATT&CK® (© The MITRE Corporation) · MISP warninglists (CC0).

If Kovert Shield ever becomes paid or commercial, remove C2IntelFeeds (non-commercial) and re-check every row.
