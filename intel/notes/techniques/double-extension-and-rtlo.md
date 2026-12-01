---
title: Double extensions and RTLO
type: technique
tags: [initial-access, disguise]
---
# Double extensions and right-to-left override

- `invoice.pdf.exe` — Windows hides known extensions by default, so this shows as `invoice.pdf`.
- RTLO (U+202E) reverses the text after it: `photo‮gpj.exe` displays as `photoexe.jpg`.
- Programs given a document icon and a `.scr`/`.com`/`.pif` extension.

Kovert Shield flags all three (double extension, hidden right-to-left character, program disguised with a document extension).

**MITRE ATT&CK:** [[T1036.007]], [[T1036.002]]
