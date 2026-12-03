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


def load_d3fend():
    """ATT&CK id -> [(D3FEND id, name, tactic)] plus D3FEND definitions; empty if the ontology can't be fetched."""
    try:
        import rdflib  # noqa: F401
        from d3fend_map import build_map, fetch_ttl
        ttl = os.environ.get("D3FEND_TTL") or fetch_ttl(os.environ.get("TMPDIR", "/tmp"))
        import rdflib as _r
        from rdflib.namespace import RDFS
        g = _r.Graph(); g.parse(ttl, format="turtle")
        D3 = _r.Namespace("http://d3fend.mitre.org/ontologies/d3fend.owl#")
        defs = {}
        for s, did in g.subject_objects(D3["d3fend-id"]):
            defs[str(did).strip()] = (str(g.value(s, RDFS.label) or ""), str(g.value(s, D3["definition"]) or ""),
                                      str(s).split("#")[-1])
        return build_map(ttl), defs
    except Exception as e:  # D3FEND is an extra; ATT&CK notes still build without it
        print("D3FEND skipped:", e)
        return {}, {}


D3_TACTIC_ORDER = ["Model", "Harden", "Detect", "Isolate", "Deceive", "Evict", "Restore"]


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
    mitig = {}
    for r in objs:
        if r["type"] == "relationship" and r.get("relationship_type") == "mitigates" and r["source_ref"] in by and r["target_ref"] in by:
            mitig.setdefault(r["target_ref"], []).append((by[r["source_ref"]], clean(r.get("description", ""))))
            mitig.setdefault("rev:" + r["source_ref"], []).append(by[r["target_ref"]])
    detects = {}
    for r in objs:
        if r["type"] == "relationship" and r.get("relationship_type") == "detects" and r["source_ref"] in by and r["target_ref"] in by:
            detects.setdefault(r["target_ref"], []).append(by[r["source_ref"]])
    d3map, d3defs = load_d3fend()
    folders = {"attack-pattern": ("techniques", "attack-technique"), "malware": ("software", "attack-software"),
               "course-of-action": ("mitigations", "mitigation"),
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
            tags.append({"attack-software": o["type"], "actor": "threat-actor", "campaign": "campaign", "mitigation": "mitigation"}[typ])
        body = [f"# {title}\n", clean(o.get("description", "")), ""]
        if typ == "attack-technique":
            kv = [k for k, v in KOVERT_TECHNIQUES.items() if nid in v]
            if kv:
                body.append("**How Kovert Shield detects it:** " + ", ".join(f"[[{k}]]" for k in kv) + "\n")
            users = sorted({link(x) for x in uses.get("rev:" + o["id"], []) if x["type"] in ("intrusion-set", "malware", "tool", "campaign")})
            if users:
                body.append("**Used by:** " + ", ".join(users[:60]) + (" …" if len(users) > 60 else "") + "\n")
            ms = sorted(mitig.get(o["id"], []), key=lambda x: eid(x[0]) or "")
            if ms:
                body.append("## How to defend against it\n")
                for m, why in ms:
                    body.append(f"- {link(m)}" + (f" — {why[:400]}" if why else ""))
                body.append("")
            d3 = d3map.get(nid) or d3map.get(nid.split(".")[0]) or []
            if d3:
                body.append("## D3FEND countermeasures\n")
                for tac in D3_TACTIC_ORDER + [""]:
                    items = [f"[[{d}|{d} {n}]]" for d, n, t in d3 if (t or "") == tac]
                    if items:
                        body.append(f"- **{tac or 'Other'}:** " + ", ".join(items[:12]))
                body.append("")
            strategies = detects.get(o["id"], [])
            if strategies:
                body.append("## How to spot it\n")
                for st in strategies[:6]:
                    body.append(f"- {st['name']} ({eid(st)})")
                    for ref in st.get("x_mitre_analytic_refs", []):
                        an = by.get(ref)
                        if an and "Windows" in an.get("x_mitre_platforms", []) and an.get("description"):
                            body.append(f"  - On Windows: {clean(an['description'])[:500]}")
                body.append("")
        elif typ == "mitigation":
            techs = sorted({link(x) for x in mitig.get("rev:" + o["id"], [])})
            if techs:
                body.append("**Mitigates:** " + ", ".join(techs) + "\n")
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
    # Revoked techniques keep a short note that points to their replacement, so older ids (in Sigma tags, YARA meta,
    # research notes) still open something useful.
    allobj = {o["id"]: o for o in bundle["objects"]}
    for r in bundle["objects"]:
        if r["type"] != "relationship" or r.get("relationship_type") != "revoked-by":
            continue
        old, new = allobj.get(r["source_ref"]), allobj.get(r["target_ref"])
        if not old or not new or old["type"] != "attack-pattern" or not eid(old) or not eid(new) or eid(old) in known:
            continue
        oid, nid2 = eid(old), eid(new)
        title = f"{oid} · {old['name']} (now {nid2})"
        fm = {"title": title, "type": "attack-technique", "tags": ["mitre-attack", "revoked"], "aliases": [oid, old["name"]],
              "source": SOURCE, "replaced_by": nid2}
        body = [f"# {title}\n", f"MITRE replaced this technique with [[{nid2}|{nid2} {new['name']}]] — see that note.\n",
                f"---\n*Generated from {SOURCE} (v{version}).*\n"]
        os.makedirs(os.path.join(OUT, "techniques"), exist_ok=True)
        with open(os.path.join(OUT, "techniques", oid + ".md"), "w", encoding="utf-8") as f:
            f.write("---\n" + yaml.safe_dump(fm, allow_unicode=True, sort_keys=False) + "---\n" + "\n".join(body))
        counts["revoked"] = counts.get("revoked", 0) + 1
    used = {d for v in d3map.values() for d, _, _ in v}
    d3dir = os.path.join(OUT, "d3fend")
    for did in sorted(used):
        name, definition, frag = d3defs.get(did, ("", "", ""))
        users = sorted(k for k, v in d3map.items() if any(x[0] == did for x in v) and k in known)
        title = f"{did} · {name}" if name else did
        fm = {"title": title, "type": "defense", "tags": ["d3fend", "defense"], "aliases": [did, name] if name else [did],
              "source": "MITRE D3FEND (MIT licence) — © The MITRE Corporation"}
        body = [f"# {title}\n", definition, ""]
        if users:
            body.append("**Counters ATT&CK techniques:** " + ", ".join(f"[[{u}]]" for u in users[:80]) + (" …" if len(users) > 80 else "") + "\n")
        body.append(f"D3FEND page: https://d3fend.mitre.org/technique/d3f:{frag}/\n\n---\n*Generated from MITRE D3FEND (MIT licence).*\n")
        os.makedirs(d3dir, exist_ok=True)
        with open(os.path.join(d3dir, did + ".md"), "w", encoding="utf-8") as f:
            f.write("---\n" + yaml.safe_dump(fm, allow_unicode=True, sort_keys=False) + "---\n" + "\n".join(body))
        counts["d3fend"] = counts.get("d3fend", 0) + 1
    print(f"ATT&CK v{version}:", counts)


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else None)
