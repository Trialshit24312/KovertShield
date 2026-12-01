---
title: WMI event subscription persistence
type: technique
tags: [persistence, fileless]
---
# WMI event subscriptions

A `__EventFilter` + `CommandLineEventConsumer`/`ActiveScriptEventConsumer` bound together runs code on a trigger (e.g.
every startup) with no file in any startup folder. Rare in legit consumer software, so Kovert Shield flags any it finds.

**MITRE ATT&CK:** [[T1546.003]]
