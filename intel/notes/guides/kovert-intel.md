---
title: Kovert Intel — start here
type: guide
tags: [index]
---
# Kovert Intel

Kovert Shield's own research vault. Every note is plain Markdown with `[[links]]` between notes, so it reads
like an Obsidian vault — but it's built for the app: the build script compiles the ```kovert-rule``` blocks in
these notes into detection rules that every copy of Kovert Shield downloads.

## Map
- [[malware-families]] — the malware we track (stealers, RATs, keyloggers, miners)
- [[techniques]] — how malware gets in, hides, persists and steals
- [[kovert-rule-format]] — how to write a detection rule
- [[how-to-add-research]] — the workflow for adding notes and data
- [[sources-and-licenses]] — where data comes from and what we're allowed to use

## How data flows
1. Research goes into a note (by hand, or as a submission from the app's **Send to Intel** button).
2. `tools/intel_build.py` validates notes, compiles rules, and builds `intel/index.json`.
3. The **Kovert Intel** GitHub workflow runs daily: pulls fresh malware hashes and family sightings
   (when an abuse.ch key is configured), creates stub notes for trending families, rebuilds, commits.
4. Kovert Shield's **Update intel** downloads the new rules, hashes and notes.
