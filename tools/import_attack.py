#!/usr/bin/env python3
"""
Build the ATT&CK notes (intel/notes/attack/...) straight from MITRE's official STIX data — a licence-clean
alternative to tools/import_scout.py (SCOUT has no LICENSE file yet; see intel/licenses/SCOUT-status.txt).

  python tools/import_attack.py                 # download enterprise-attack.json from mitre-attack/attack-stix-data
  python tools/import_attack.py path/to/enterprise-attack.json

Same note ids, folders and front-matter keys as import_scout.py, so links and the app keep working.
Hand-written notes in intel/notes/attack-kovert/ win over generated ones. MITRE ATT&CK® Terms of Use:
royalty-free with attribution (intel/licenses/MITRE-ATTACK-Terms.txt).
"""
import json
import os
import re
import shutil
import sys
import urllib.request

import yaml

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from import_scout import KOVERT_TECHNIQUES  # noqa: E402  (our own technique notes <-> ATT&CK ids)

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(ROOT, "intel", "notes", "attack")
URL = "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json"
SOURCE = "MITRE ATT&CK® Enterprise (official STIX data) — © The MITRE Corporation, used under the ATT&CK Terms of Use"


def eid(o):
    return next((r["external_id"] for r in o.get("external_references", []) if r.get("source_name") == "mitre-attack"), None)


def url(o):
    return next((r.get("url") for r in o.get("external_references", []) if r.get("source_name") == "mitre-attack"), "")


def clean(text):
    text = re.sub(r"\(Citation:[^)]*\)", "", text or "")
    text = re.sub(r"<[^>]+>", "", text)
    text = text.replace("[[", "[").replace("]]", "]")
    return re.sub(r"\n{3,}", "\n\n", text).strip()


def main(path=None):
    if path:
        bundle = json.load(open(path, encoding="utf-8"))
    else:
        with urllib.request.urlopen(urllib.request.Request(URL, headers={"User-Agent": "KovertIntel"}), timeout=180) as r:
            bundle = json.load(r)
    objs = [o for o in bundle["objects"] if not o.get("revoked") and not o.get("x_mitre_deprecated")]
    by = {o["id"]: o for o in objs}
    version = next((o.get("x_mitre_version") for o in objs if o["type"] == "x-mitre-collection"), "?")
    uses = {}
    for r in objs:
        if r["type"] == "relationship" and r.get("relationship_type") in ("uses", "attributed-to") and r["source_ref"] in by and r["target_ref"] in by:
            uses.setdefault(r["source_ref"], []).append(by[r["target_ref"]])
            uses.setdefault("rev:" + r["target_ref"], []).append(by[r["source_ref"]])
    folders = {"attack-pattern": ("techniques", "attack-technique"), "malware": ("software", "attack-software"),
               "tool": ("software", "attack-software"), "intrusion-set": ("actors", "actor"), "campaign": ("campaigns", "campaign")}
    own_dir = os.path.join(ROOT, "intel", "notes", "attack-kovert")
    own = {os.path.splitext(f)[0] for f in os.listdir(own_dir)} if os.path.isdir(own_dir) else set()
    known = {eid(o) for o in objs if o["type"] in folders and eid(o)} | own
    if os.path.isdir(OUT):
        shutil.rmtree(OUT)
    counts = {}
    link = lambda o: f"[[{eid(o)}|{eid(o)} {o['name']}]]" if eid(o) in known else f"{eid(o)} {o['name']}"
    for o in objs:
        if o["type"] not in folders or not eid(o) or eid(o) in own:
            continue
        folder, typ = folders[o["type"]]
        nid, name = eid(o), o["name"]
        tags = ["mitre-attack"]
        aliases = [nid, name]
        if typ == "attack-technique":
            title = f"{nid} · {name}"
            tags += [p["phase_name"] for p in o.get("kill_chain_phases", []) if p.get("kill_chain_name") == "mitre-attack"]
            tags += [p.lower().replace(" ", "-") for p in o.get("x_mitre_platforms", [])]
        else:
            title = f"{name} ({nid})"
            aliases += [a for a in (o.get("aliases") or o.get("x_mitre_aliases") or []) if a not in aliases]
            tags.append({"attack-software": o["type"], "actor": "threat-actor", "campaign": "campaign"}[typ])
        body = [f"# {title}\n", clean(o.get("description", "")), ""]
        if typ == "attack-technique":
            kv = [k for k, v in KOVERT_TECHNIQUES.items() if nid in v]
            if kv:
                body.append("**How Kovert Shield detects it:** " + ", ".join(f"[[{k}]]" for k in kv) + "\n")
            users = sorted({link(x) for x in uses.get("rev:" + o["id"], []) if x["type"] in ("intrusion-set", "malware", "tool", "campaign")})
            if users:
                body.append("**Used by:** " + ", ".join(users[:60]) + (" …" if len(users) > 60 else "") + "\n")
        else:
            techs = sorted({link(x) for x in uses.get(o["id"], []) if x["type"] == "attack-pattern"})
            soft = sorted({link(x) for x in uses.get(o["id"], []) if x["type"] in ("malware", "tool")})
            if techs:
                body.append("**ATT&CK techniques:** " + ", ".join(techs) + "\n")
            if soft:
                body.append("**Software used:** " + ", ".join(soft) + "\n")
        body.append(f"ATT&CK page: {url(o)}\n\n---\n*Generated from {SOURCE} (v{version}).*\n")
        fm = {"title": title, "type": typ, "tags": list(dict.fromkeys(tags)), "aliases": list(dict.fromkeys(aliases))[:20], "source": SOURCE}
        os.makedirs(os.path.join(OUT, folder), exist_ok=True)
        with open(os.path.join(OUT, folder, nid + ".md"), "w", encoding="utf-8") as f:
            f.write("---\n" + yaml.safe_dump(fm, allow_unicode=True, sort_keys=False) + "---\n" + "\n".join(body))
        counts[folder] = counts.get(folder, 0) + 1
    print(f"ATT&CK v{version}:", counts)


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else None)
