---
title: How to add research
type: guide
tags: [index, workflow]
---
# How to add research

1. Create a note in `intel/notes/families/` or `intel/notes/techniques/` (file name = note id, e.g. `lumma-stealer.md`).
2. Front matter: `title`, `type` (family/technique/tool/guide), `tags`, optional `aliases` and `severity`.
3. Link related notes with `[[note-id]]`. A link to a note that doesn't exist yet is fine — it marks a research gap.
4. If you can describe the threat with strings, add a ```kovert-rule``` block — see [[kovert-rule-format]].
5. Run `python tools/intel_build.py`. It fails loudly on mistakes. Commit and push; the app picks it up on **Update intel**.

**From the app:** on any scan result, **Send to Intel** writes a ready-made note (hash, path type, the warning signs that
fired — no usernames or file contents) to `Documents\Kovert Intel Submissions`. Review it, then drop it in the vault.

**Testing a rule:** put a harmless text file containing the rule's strings in Downloads and run a Quick scan.
