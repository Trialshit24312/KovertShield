#!/usr/bin/env python3
"""
Kovert Intel builder.

  python tools/intel_build.py            # validate notes, compile rules + notes bundle + index
  python tools/intel_build.py --fetch    # also pull fresh data from abuse.ch (needs ABUSECH_AUTH_KEY)

Inputs : intel/notes/**/*.md   (Markdown notes with YAML front matter and optional ```kovert-rule``` blocks)
         intel/feeds/*.txt     (SHA-256 hash lists, one per line)
Outputs: intel/build/rules.json, intel/build/notes.json, intel/web/blocklist.txt, intel/index.json
"""
import datetime as dt
import glob
import hashlib
import json
import os
import re
import sys
import urllib.request

import yaml

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
INTEL = os.path.join(ROOT, "intel")
NOTES = os.path.join(INTEL, "notes")
FEEDS = os.path.join(INTEL, "feeds")
BUILD = os.path.join(INTEL, "build")
WEB = os.path.join(INTEL, "web")
DOMAIN_RX = re.compile(r"^(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
WEB_KEEP_DAYS = 30
MAX_WEB_DOMAINS = 50_000
# shared platforms: never block the whole domain even if one URL on it served malware
NEVER_BLOCK = ("microsoft.com windows.com windowsupdate.com live.com office.com office.net msn.com bing.com azureedge.net windows.net "
               "sharepoint.com onedrive.com 1drv.ms google.com googleapis.com googleusercontent.com gstatic.com youtube.com github.com "
               "githubusercontent.com github.io gitlab.com bitbucket.org discord.com discordapp.com discordapp.net discord.gg dropbox.com "
               "dropboxusercontent.com mediafire.com mega.nz amazonaws.com cloudfront.net akamaihd.net cloudflare.com pages.dev workers.dev "
               "steamcommunity.com steampowered.com fivem.net cfx.re apple.com icloud.com facebook.com instagram.com twitter.com x.com "
               "telegram.org t.me nvidia.com amd.com adobe.com mozilla.org anthropic.com claude.ai openai.com chatgpt.com abuse.ch").split()

HASH_RX = re.compile(r"^[A-Fa-f0-9]{64}$")
LINK_RX = re.compile(r"\[\[([^\]|#]+)(?:[#|][^\]]*)?\]\]")
RULE_RX = re.compile(r"```kovert-rule\s*\n(.*?)```", re.S)
VALID_KINDS = {"Keylogger", "Stealer", "Exfil", "Injection", "DefenderTamper", "Ransom", "AntiAnalysis",
               "Downloader", "Persistence", "Rat", "Miner", "Loader", "Generic"}
MAX_FEED_HASHES = 250_000
WEB_SEEN = []  # domains collected during --fetch


def slug(path):
    return os.path.splitext(os.path.basename(path))[0]


def parse_note(path):
    text = open(path, encoding="utf-8").read()
    meta, body = {}, text
    if text.startswith("---"):
        end = text.find("\n---", 3)
        if end < 0:
            raise ValueError(f"{path}: unterminated front matter")
        meta = yaml.safe_load(text[3:end]) or {}
        body = text[end + 4:].lstrip("\n")
    rules = []
    for block in RULE_RX.findall(body):
        r = yaml.safe_load(block) or {}
        rules.append(r)
    clean_body = RULE_RX.sub(lambda m: "```\n" + m.group(1).strip() + "\n```", body).strip()
    return meta, clean_body, rules


def compile_rule(r, note_id, note_title, errors):
    rid = r.get("id")
    if not rid:
        errors.append(f"{note_id}: rule without id")
        return None
    strings = []
    for s in r.get("strings", []):
        if isinstance(s, str):
            strings.append({"text": s, "nocase": False})
        elif isinstance(s, dict) and "text" in s:
            strings.append({"text": str(s["text"]), "nocase": bool(s.get("nocase", False))})
    if not strings:
        errors.append(f"{rid}: no strings")
        return None
    exclude = []
    for s in r.get("exclude", []) or []:
        if isinstance(s, str):
            exclude.append({"text": s, "nocase": False})
        elif isinstance(s, dict) and "text" in s:
            exclude.append({"text": str(s["text"]), "nocase": bool(s.get("nocase", False))})
    kind = r.get("kind", "Generic")
    if kind not in VALID_KINDS:
        errors.append(f"{rid}: unknown kind {kind}")
    min_matches = int(r.get("min", len(strings)))
    if min_matches < 1 or min_matches > len(strings):
        errors.append(f"{rid}: min must be 1..{len(strings)}")
    weight = int(r.get("weight", 30))
    if not 1 <= weight <= 100:
        errors.append(f"{rid}: weight must be 1..100")
    return {
        "id": rid,
        "title": r.get("title", note_title),
        "note": note_id,
        "kind": kind,
        "weight": weight,
        "min": min_matches,
        "strings": strings,
        "exclude": exclude,
        "fileTypes": r.get("files", ["pe", "script"]),
        "requireUnsigned": bool(r.get("unsigned_only", True)),
        "userWritableOnly": bool(r.get("user_writable_only", False)),
    }


def blockable(domain):
    d = domain.strip().lower().rstrip(".")
    if not DOMAIN_RX.match(d) or re.match(r"^\d+\.\d+\.\d+\.\d+$", d):
        return None
    if any(d == n or d.endswith("." + n) for n in NEVER_BLOCK):
        return None
    return d


def update_web_blocklist(new_domains):
    """Rolling malicious-domain list for Web Shield: domain  # last-seen date. Entries expire after WEB_KEEP_DAYS."""
    os.makedirs(WEB, exist_ok=True)
    path = os.path.join(WEB, "blocklist.txt")
    today = dt.date.today().isoformat()
    cutoff = (dt.date.today() - dt.timedelta(days=WEB_KEEP_DAYS)).isoformat()
    seen = {}
    if os.path.exists(path):
        for line in open(path):
            if line.startswith("#") or "#" not in line:
                continue
            d, date = line.split("#", 1)
            d, date = d.strip(), date.strip().replace("last-seen ", "")
            if blockable(d) and date >= cutoff:
                seen[d] = date
    for d in new_domains:
        d = blockable(d)
        if d:
            seen[d] = today
    ordered = sorted(seen.items(), key=lambda kv: (kv[1], kv[0]), reverse=True)[:MAX_WEB_DOMAINS]
    with open(path, "w") as f:
        f.write("# Kovert Shield Web Shield block list — malware, C2 and phishing domains (abuse.ch URLhaus/ThreatFox via curbengh malware-filter, CC0/MIT).\n")
        for d, date in sorted(ordered):
            f.write(f"{d}  # last-seen {date}\n")
    print(f"Web block list: {len(ordered)} domains ({len(set(new_domains))} seen this run)")


MALWARE_FILTER = {
    # curbengh/malware-filter (CC0/MIT): URLhaus domains, and phishing domains, already in hosts format
    "urlhaus": ["https://malware-filter.gitlab.io/malware-filter/urlhaus-filter-hosts.txt",
                "https://curbengh.github.io/malware-filter/urlhaus-filter-hosts.txt",
                "https://malware-filter.pages.dev/urlhaus-filter-hosts.txt"],
    "phishing": ["https://malware-filter.gitlab.io/malware-filter/phishing-filter-hosts.txt",
                 "https://curbengh.github.io/malware-filter/phishing-filter-hosts.txt",
                 "https://malware-filter.pages.dev/phishing-filter-hosts.txt"],
}


def fetch_web_lists():
    """Malicious and phishing domain lists (no key needed)."""
    domains = []
    for name, mirrors in MALWARE_FILTER.items():
        for url in mirrors:
            try:
                req = urllib.request.Request(url, headers={"User-Agent": "KovertIntel"})
                with urllib.request.urlopen(req, timeout=90) as resp:
                    got = []
                    for line in resp.read().decode("utf-8", "replace").splitlines():
                        parts = line.split("#")[0].split()
                        if len(parts) >= 2:
                            got.append(parts[1])
                print(f"{name}: {len(got)} domains from {url}")
                domains.extend(got)
                break
            except Exception as e:
                print(f"{name} fetch failed from {url}: {e}")
    return domains


def fetch_abusech(key):
    """Pull recent malware hashes + family names from MalwareBazaar and ThreatFox (CC0 data)."""
    added, families = [], {}

    def post(url, data):
        req = urllib.request.Request(url, data=data, headers={"Auth-Key": key, "User-Agent": "KovertIntel"})
        with urllib.request.urlopen(req, timeout=60) as resp:
            return json.loads(resp.read().decode("utf-8"))

    try:
        mb = post("https://mb-api.abuse.ch/api/v1/", b"query=get_recent&selector=time")
        for s in mb.get("data") or []:
            h = (s.get("sha256_hash") or "").upper()
            if HASH_RX.match(h):
                added.append(h)
            fam = s.get("signature")
            if fam:
                families.setdefault(fam, {"count": 0, "tags": set()})
                families[fam]["count"] += 1
                families[fam]["tags"].update(s.get("tags") or [])
        print(f"MalwareBazaar: {len(mb.get('data') or [])} samples")
    except Exception as e:  # keep going if one source is down
        print("MalwareBazaar fetch failed:", e)

    try:
        tf = post("https://threatfox-api.abuse.ch/api/v1/", json.dumps({"query": "get_iocs", "days": 1}).encode())
        for ioc in tf.get("data") or []:
            if ioc.get("ioc_type") == "domain":
                WEB_SEEN.append(ioc.get("ioc") or "")
            elif ioc.get("ioc_type") == "url":
                m = re.match(r"^[a-z]+://([^/:?#]+)", (ioc.get("ioc") or "").lower())
                if m:
                    WEB_SEEN.append(m.group(1))
            if ioc.get("ioc_type") == "sha256_hash":
                h = (ioc.get("ioc") or "").upper()
                if HASH_RX.match(h):
                    added.append(h)
            fam = ioc.get("malware_printable")
            if fam and fam.lower() != "unknown malware":
                families.setdefault(fam, {"count": 0, "tags": set()})
                families[fam]["count"] += 1
                families[fam]["tags"].update(ioc.get("tags") or [])
        print(f"ThreatFox: {len(tf.get('data') or [])} IOCs")
    except Exception as e:
        print("ThreatFox fetch failed:", e)

    # Rolling hash feed (newest first, deduped, capped)
    feed = os.path.join(FEEDS, "abusech-sha256.txt")
    old = [l.strip().upper() for l in open(feed)] if os.path.exists(feed) else []
    seen, merged = set(), []
    for h in added + old:
        if HASH_RX.match(h) and h not in seen:
            seen.add(h)
            merged.append(h)
    merged = merged[:MAX_FEED_HASHES]
    with open(feed, "w") as f:
        f.write("\n".join(merged) + "\n")
    print(f"Hash feed: {len(merged)} hashes ({len(set(added))} new this run)")

    # Family sightings (feeds the "what's trending" list and auto stub notes)
    stats_path = os.path.join(FEEDS, "families.json")
    stats = json.load(open(stats_path)) if os.path.exists(stats_path) else {}
    today = dt.date.today().isoformat()
    for fam, d in families.items():
        e = stats.setdefault(fam, {"total": 0, "firstSeen": today, "lastSeen": today, "tags": []})
        e["total"] += d["count"]
        e["lastSeen"] = today
        e["tags"] = sorted(set(e["tags"]) | {t for t in d["tags"] if t})[:20]
    json.dump(dict(sorted(stats.items(), key=lambda kv: -kv[1]["total"])), open(stats_path, "w"), indent=1)

    # Auto stub notes for frequently seen families that have no note yet
    existing = {slug(p).lower() for p in glob.glob(os.path.join(NOTES, "**", "*.md"), recursive=True)}
    auto_dir = os.path.join(NOTES, "families", "auto")
    os.makedirs(auto_dir, exist_ok=True)
    for fam, e in list(stats.items())[:60]:
        s = re.sub(r"[^a-z0-9]+", "-", fam.lower()).strip("-")
        if not s or s in existing or e["total"] < 5:
            continue
        with open(os.path.join(auto_dir, s + ".md"), "w", encoding="utf-8") as f:
            f.write(f"---\ntitle: {fam}\ntype: family\nstatus: stub\nauto: true\ntags: [{', '.join(['auto'] + e['tags'][:6])}]\n---\n"
                    f"# {fam}\n\n> Auto-created by the intel pipeline: seen {e['total']} times in abuse.ch feeds "
                    f"(first {e['firstSeen']}, last {e['lastSeen']}). Research it and replace this stub.\n\n"
                    f"Related: [[malware-families]]\n")


def fetch_lolbas():
    """LOLBAS Project (GPL-3.0): one note per abused Windows binary/script, with attribution."""
    try:
        req = urllib.request.Request("https://lolbas-project.github.io/api/lolbas.json", headers={"User-Agent": "KovertIntel"})
        with urllib.request.urlopen(req, timeout=60) as resp:
            entries = json.loads(resp.read().decode("utf-8"))
    except Exception as e:
        print("LOLBAS fetch failed:", e)
        return
    out = os.path.join(NOTES, "tools", "lolbas")
    os.makedirs(out, exist_ok=True)
    count = 0
    for e in entries:
        name = e.get("Name") or ""
        s = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")
        if not s:
            continue
        cats = sorted({(c.get("Category") or "").lower() for c in e.get("Commands") or [] if c.get("Category")})
        lines = [
            "---",
            f"title: \"{name} (LOLBin)\"",
            "type: tool",
            "status: imported",
            f"tags: [lolbas, {', '.join(['lolbin'] + [c.replace(' ', '-') for c in cats][:5])}]",
            "---",
            f"# {name}",
            "",
            (e.get("Description") or "").strip(),
            "",
            "## How attackers use it",
        ]
        for c in (e.get("Commands") or [])[:8]:
            lines.append(f"- **{c.get('Category', '')}** ({c.get('MitreID', '')}): {(c.get('Description') or '').strip()}")
            if c.get("Command"):
                lines.append(f"  `{c['Command'].strip()}`")
        paths = [p.get("Path") for p in e.get("Full_Path") or [] if p.get("Path")]
        if paths:
            lines += ["", "## Normal locations"] + [f"- `{p}`" for p in paths[:6]]
        lines += ["", "Related: [[lolbins]]", "",
                  "_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._", ""]
        open(os.path.join(out, s + ".md"), "w", encoding="utf-8").write("\n".join(lines))
        count += 1
    print(f"LOLBAS: {count} notes")


def build():
    os.makedirs(BUILD, exist_ok=True)
    errors, notes, rules = [], [], []
    ids = set()
    for path in sorted(glob.glob(os.path.join(NOTES, "**", "*.md"), recursive=True)):
        nid = slug(path)
        if nid in ids:
            errors.append(f"duplicate note id {nid}")
        ids.add(nid)
        try:
            meta, body, raw_rules = parse_note(path)
        except Exception as e:
            errors.append(str(e))
            continue
        title = str(meta.get("title", nid))
        links = sorted(set(l.strip() for l in LINK_RX.findall(body)))
        notes.append({
            "id": nid,
            "title": title,
            "type": meta.get("type", "note"),
            "tags": [str(t) for t in (meta.get("tags") or [])],
            "aliases": [str(a) for a in (meta.get("aliases") or [])],
            "severity": meta.get("severity"),
            "status": meta.get("status", "reviewed"),
            "source": meta.get("source"),
            "path": os.path.relpath(path, INTEL).replace(os.sep, "/"),
            "links": links,
            "body": body,
        })
        for r in raw_rules:
            c = compile_rule(r, nid, title, errors)
            if c:
                rules.append(c)

    # Backlinks + dangling links
    by_id = {n["id"]: n for n in notes}
    for n in notes:
        n["backlinks"] = sorted(m["id"] for m in notes if n["id"] in m["links"])
    for n in notes:
        for l in n["links"]:
            if l not in by_id:
                print(f"note: [[{l}]] in {n['id']} has no note yet (fine — it marks something to research)")

    if len({r['id'] for r in rules}) != len(rules):
        errors.append("duplicate rule ids")
    if errors:
        print("ERRORS:\n  " + "\n  ".join(errors))
        sys.exit(1)

    json.dump({"rules": rules}, open(os.path.join(BUILD, "rules.json"), "w"), indent=1)
    json.dump({"notes": notes}, open(os.path.join(BUILD, "notes.json"), "w"), indent=1)

    # static-heuristic indicators (kept out of the C# source so the exe doesn't carry them in plain text)
    ind = yaml.safe_load(open(os.path.join(INTEL, "indicators.yaml"), encoding="utf-8"))
    items = [{"text": t, "group": g} for g, texts in ind["groups"].items() for t in texts]
    json.dump({"indicators": items}, open(os.path.join(BUILD, "indicators.json"), "w"), indent=1)

    # gzip copies are what the app embeds
    import gzip
    for name in ("rules.json", "notes.json", "indicators.json"):
        raw = open(os.path.join(BUILD, name), "rb").read()
        with gzip.GzipFile(os.path.join(BUILD, name + ".gz"), "wb", mtime=0) as gz:
            gz.write(raw)

    feeds = []
    for f in sorted(glob.glob(os.path.join(FEEDS, "*.txt"))):
        count = sum(1 for l in open(f) if HASH_RX.match(l.strip()))
        feeds.append({"path": "feeds/" + os.path.basename(f), "hashes": count})

    def digest(p):
        return hashlib.sha256(open(p, "rb").read()).hexdigest()

    index = {
        "version": int(dt.datetime.now(dt.timezone.utc).replace(tzinfo=None).strftime("%Y%m%d%H")),
        "updated": dt.datetime.now(dt.timezone.utc).replace(tzinfo=None).replace(microsecond=0).isoformat() + "Z",
        "notes": len(notes),
        "rules": len(rules),
        "files": [
            {"path": "build/rules.json", "sha256": digest(os.path.join(BUILD, "rules.json"))},
            {"path": "build/notes.json", "sha256": digest(os.path.join(BUILD, "notes.json"))},
            {"path": "build/indicators.json", "sha256": digest(os.path.join(BUILD, "indicators.json"))},
        ] + [{"path": f["path"], "sha256": digest(os.path.join(INTEL, f["path"])), "hashes": f["hashes"]} for f in feeds]
          + [{"path": "web/" + os.path.basename(w), "sha256": digest(w),
              "domains": sum(1 for l in open(w) if l.strip() and not l.startswith("#"))}
             for w in sorted(glob.glob(os.path.join(WEB, "*.txt")))],
    }
    index_path = os.path.join(INTEL, "index.json")
    if os.path.exists(index_path):
        prev = json.load(open(index_path))
        if prev.get("files") == index["files"]:
            index["version"], index["updated"] = prev.get("version"), prev.get("updated")  # nothing changed
    json.dump(index, open(index_path, "w"), indent=1)
    print(f"Built {len(notes)} notes, {len(rules)} rules, {sum(f['hashes'] for f in feeds)} feed hashes.")


if __name__ == "__main__":
    if "--fetch" in sys.argv:
        fetch_lolbas()
        key = os.environ.get("ABUSECH_AUTH_KEY", "").strip()
        if key:
            fetch_abusech(key)
        else:
            print("ABUSECH_AUTH_KEY not set — skipping hash feeds (add it as a repo secret).")
        WEB_SEEN.extend(fetch_web_lists())
        if WEB_SEEN:
            update_web_blocklist(WEB_SEEN)
    build()
