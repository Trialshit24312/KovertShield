#!/usr/bin/env python3
"""
Import the SCOUT / CIPHER Obsidian vault (https://github.com/kcyerrid/SCOUT, MIT) into Kovert Intel.

  python tools/import_scout.py /path/to/SCOUT/SCOUT-FINAL

Writes intel/notes/attack/{techniques,software,actors,campaigns}/<ID>.md with Kovert front matter.
Note ids are the MITRE ATT&CK ids (T1547.001, S0013, G0096, C0047) so the app can link findings to them.
Re-running replaces the imported notes; hand-written notes elsewhere are never touched.
"""
import glob
import os
import re
import shutil
import sys

import yaml

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(ROOT, "intel", "notes", "attack")
ID_RX = re.compile(r"^(T\d{4}(?:\.\d{3})?|S\d{4}|G\d{4}|C\d{4})\b")
WIKI_RX = re.compile(r"\[\[([^\]|]+?)(?:\|([^\]]*))?\]\]")
SOURCE = "SCOUT/CIPHER vault by kcyerrid (MIT) — content derived from MITRE ATT&CK®"

# Our own technique notes and the ATT&CK ids they cover (cross-links both ways).
KOVERT_TECHNIQUES = {
    "run-key-persistence": ["T1547.001"],
    "scheduled-task-persistence": ["T1053.005"],
    "wmi-persistence": ["T1546.003"],
    "ifeo-hijack": ["T1546.012"],
    "dll-sideloading": ["T1574.002", "T1574.001"],
    "uac-bypass-fodhelper": ["T1548.002"],
    "keylogging-apis": ["T1056.001"],
    "process-injection": ["T1055"],
    "encoded-powershell": ["T1059.001", "T1027"],
    "defender-tampering": ["T1562.001"],
    "amsi-bypass": ["T1562.001"],
    "shadow-copy-deletion": ["T1490"],
    "double-extension-and-rtlo": ["T1036.007", "T1036.002"],
    "browser-credential-theft": ["T1555.003", "T1539"],
    "crypto-wallet-theft": ["T1005"],
    "steam-session-theft": ["T1539"],
    "telegram-session-theft": ["T1539"],
    "clipboard-hijacking": ["T1115"],
    "exfiltration-channels": ["T1567", "T1041"],
    "lolbins": ["T1218"],
    "anti-analysis": ["T1497", "T1622"],
    "clickfix-fake-captcha": ["T1204.004", "T1204"],
    "fake-game-cheats-lure": ["T1204.002"],
}


def split(path):
    raw = open(path, encoding="utf-8", errors="replace").read()
    if raw.startswith("---"):
        end = raw.find("\n---", 3)
        if end > 0:
            try:
                meta = yaml.safe_load(raw[3:end]) or {}
            except yaml.YAMLError:
                meta = {}
            return meta, raw[end + 4:].lstrip("\n")
    return {}, raw


def link_id(target):
    base = os.path.basename(target.strip())
    m = ID_RX.match(base)
    return m.group(1) if m else None


def clean_text(s):
    return str(s).strip().strip('"')


def rewrite_links(body, known):
    def sub(m):
        target, display = m.group(1), m.group(2)
        lid = link_id(target)
        shown = (display or os.path.basename(target)).strip()
        if lid and lid in known:
            return f"[[{lid}|{shown}]]"
        return shown
    return WIKI_RX.sub(sub, body)


def ids_in(values):
    out = []
    for v in values or []:
        lid = link_id(WIKI_RX.sub(lambda m: m.group(1), clean_text(v)))
        if lid:
            out.append(lid)
    return out


def bullets(title, items):
    items = [clean_text(i) for i in (items or []) if clean_text(i)]
    if not items:
        return ""
    return f"**{title}**\n" + "\n".join(f"- {i}" for i in items) + "\n\n"


def main(src):
    groups = {
        "techniques": ("20_Entities/07_TTPs", "attack-technique"),
        "software": ("30_CIPHER/05_Malware", "attack-software"),
        "actors": ("30_CIPHER/03_Threat_Actors", "actor"),
        "campaigns": ("30_CIPHER/04_Campaigns", "campaign"),
    }
    files = {}
    for folder, (sub, typ) in groups.items():
        for p in sorted(glob.glob(os.path.join(src, sub, "*.md"))):
            nid = link_id(os.path.basename(p))
            if nid:
                files[nid] = (folder, typ, p)
    known = set(files)

    if os.path.isdir(OUT):
        shutil.rmtree(OUT)
    counts = {}
    own = {os.path.splitext(f)[0] for f in os.listdir(os.path.join(ROOT, "intel", "notes", "attack-kovert"))} \
        if os.path.isdir(os.path.join(ROOT, "intel", "notes", "attack-kovert")) else set()
    known |= own
    for nid, (folder, typ, path) in sorted(files.items()):
        if nid in own:
            continue  # our hand-written note wins
        meta, body = split(path)
        body = rewrite_links(body, known)
        aliases = [nid]
        tags = ["mitre-attack"]
        severity = None
        facts = ""

        if typ == "attack-technique":
            name = clean_text(meta.get("ttp_name") or os.path.basename(path)[len(nid) + 3:-3])
            title = f"{nid} · {name}"
            aliases.append(name)
            for t in str(meta.get("tactic") or "").split(","):
                if t.strip():
                    tags.append(t.strip().lower().replace(" ", "-"))
            for p in meta.get("platforms") or []:
                tags.append(clean_text(p).lower().replace(" ", "-"))
            sev = str(meta.get("impact_severity") or "").lower()
            severity = sev if sev in ("low", "medium", "high", "critical") else None
            kovert = [k for k, v in KOVERT_TECHNIQUES.items() if nid in v]
            if kovert:
                facts += "**How Kovert Shield detects it:** " + ", ".join(f"[[{k}]]" for k in kovert) + "\n\n"
        elif typ == "attack-software":
            name = clean_text(meta.get("malware_name") or os.path.basename(path)[len(nid) + 3:-3])
            title = f"{name} ({nid})"
            aliases += [name] + [clean_text(a) for a in (meta.get("aliases") or []) if clean_text(a)]
            mtype = clean_text(meta.get("malware_type") or "")
            if mtype:
                tags.append(re.sub(r"[^a-z0-9]+", "-", mtype.lower()).strip("-"))
            try:
                score = int(meta.get("threat_score") or 0)
            except (TypeError, ValueError):
                score = 0
            severity = {5: "critical", 4: "high", 3: "medium"}.get(score, "low" if score else None)
            facts += bullets("What it can do", meta.get("malware_capabilities"))
            facts += bullets("How it gets in", meta.get("delivery_vectors"))
            facts += bullets("How it stays", meta.get("persistence_mechanisms"))
            facts += bullets("How it hides", meta.get("defense_evasion"))
            ttps = ids_in(meta.get("associated_ttps"))
            if ttps:
                facts += "**ATT&CK techniques:** " + ", ".join(f"[[{t}]]" for t in dict.fromkeys(ttps) if t in known) + "\n\n"
        elif typ == "actor":
            name = clean_text(meta.get("actor_name") or meta.get("threat_actor_name") or meta.get("name") or os.path.basename(path)[len(nid) + 3:-3])
            title = f"{name} ({nid})"
            aliases += [name] + [clean_text(a) for a in (meta.get("aliases") or []) if clean_text(a)]
            tags.append("threat-actor")
        else:
            name = clean_text(meta.get("campaign_name") or meta.get("name") or os.path.basename(path)[len(nid) + 3:-3])
            title = f"{name} ({nid})"
            aliases.append(name)
            tags.append("campaign")

        # drop the vault's own H1 (the app shows the title) and template-only sections
        body = re.sub(r"^# .*\n+", "", body, count=1)
        text = f"# {title}\n\n{facts}{body.rstrip()}\n\n---\n*Imported from the {SOURCE}.*\n"
        fm = {
            "title": title,
            "type": typ,
            "tags": list(dict.fromkeys(t for t in tags if t)),
            "aliases": list(dict.fromkeys(a for a in aliases if a))[:20],
            "source": SOURCE,
        }
        if severity:
            fm["severity"] = severity
        os.makedirs(os.path.join(OUT, folder), exist_ok=True)
        with open(os.path.join(OUT, folder, nid + ".md"), "w", encoding="utf-8") as f:
            f.write("---\n" + yaml.safe_dump(fm, allow_unicode=True, sort_keys=False) + "---\n" + text)
        counts[folder] = counts.get(folder, 0) + 1

    # cross-link our own technique notes to ATT&CK
    for slug_, ids in KOVERT_TECHNIQUES.items():
        p = os.path.join(ROOT, "intel", "notes", "techniques", slug_ + ".md")
        if not os.path.exists(p):
            continue
        raw = open(p, encoding="utf-8").read()
        raw = re.sub(r"\n\*\*MITRE ATT&CK:\*\*.*\n", "\n", raw)
        line = "**MITRE ATT&CK:** " + ", ".join(f"[[{i}]]" for i in ids if i in known)
        if line.endswith(": "):
            continue
        open(p, "w", encoding="utf-8").write(raw.rstrip() + "\n\n" + line + "\n")

    print("Imported:", ", ".join(f"{v} {k}" for k, v in counts.items()))


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "SCOUT-FINAL")
