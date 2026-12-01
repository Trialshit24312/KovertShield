# Kovert Intel

Kovert Shield's research vault — Obsidian-style Markdown notes with `[[links]]`, compiled into the detection
rules, hash feeds and research notes the app downloads.

- Start reading: [`notes/guides/kovert-intel.md`](notes/guides/kovert-intel.md)
- Rule syntax: [`notes/tools/kovert-rule-format.md`](notes/tools/kovert-rule-format.md)
- Adding research: [`notes/guides/how-to-add-research.md`](notes/guides/how-to-add-research.md)
- Data sources & licenses: [`notes/guides/sources-and-licenses.md`](notes/guides/sources-and-licenses.md)

## Build
```
pip install pyyaml
python tools/intel_build.py            # validate + compile
python tools/intel_build.py --fetch    # also pull abuse.ch data (needs ABUSECH_AUTH_KEY env var)
```
Outputs `build/rules.json`, `build/notes.json` and `index.json` (with SHA-256 of every file, checked by the app).

## Daily feed
The **Kovert Intel** workflow runs every day. To turn on the abuse.ch feeds, create a free Auth-Key at
https://auth.abuse.ch/ and add it as a repository secret named `ABUSECH_AUTH_KEY`
(Settings → Secrets and variables → Actions). Without it the workflow still validates and rebuilds the vault.
