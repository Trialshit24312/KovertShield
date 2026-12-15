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
import shutil
import os
import re
import sys
import urllib.request

import gzip

import yaml

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import intel_feeds  # noqa: E402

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
ENGINE_SETS = ("yara.json", "sigma.json", "vulns.json")  # rebuilt weekly by --fetch (see refresh_engines)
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
    if (KNOWN_GOOD["domains"] or KNOWN_GOOD["popular"]) and known_good_domain(d):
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
        f.write("# Kovert Shield Web Shield block list — malware, C2 and phishing domains (abuse.ch URLhaus/ThreatFox via curbengh malware-filter, CC0/MIT; "
                "Discord/Steam phishing from nikolaischunk/discord-phishing-links, MIT; "
                "recent malicious domains from Infoblox Threat Intel, CC BY 4.0; known-good domains removed using MISP warninglists, CC0).\n")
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

    os.makedirs(FEEDS, exist_ok=True)
    # MalwareBazaar bulk export: every sample from the last 48 hours (regenerated every 5 minutes), so a daily
    # run misses nothing. Windows-relevant file types only.
    win_types = {"exe", "dll", "msi", "ps1", "js", "jse", "vbs", "vbe", "bat", "cmd", "hta", "lnk", "zip", "rar", "7z",
                 "iso", "img", "vhd", "vhdx", "scr", "cpl", "jar", "wsf", "msix", "appx", "xll", "one", "chm", "doc", "docm",
                 "xls", "xlsm", "pdf", "rtf", "html", "svg", "sys", "dotm", "xlam", "ppam", "cab", "gz", "tar", "ace"}
    export_ok = False
    try:
        import csv, io
        raw = _get(f"https://mb-api.abuse.ch/v2/files/exports/{key}/recent.csv", 180).decode("utf-8", "replace")
        rows = [l for l in raw.splitlines() if l and not l.startswith("#")]
        n = 0
        for r in csv.reader(io.StringIO("\n".join(rows)), skipinitialspace=True):
            if len(r) < 9:
                continue
            n += 1
            h, ftype, fam = r[1].strip().upper(), r[6].strip().lower(), r[8].strip()
            if HASH_RX.match(h) and ftype in win_types:
                added.append(h)
            if fam and fam.lower() not in ("n/a", "none"):
                families.setdefault(fam, {"count": 0, "tags": set()})
                families[fam]["count"] += 1
        export_ok = n > 0
        print(f"MalwareBazaar export: {n} samples in the last 48 h, {len(added)} Windows-relevant")
    except Exception as e:
        print("MalwareBazaar export failed:", e)

    try:
        if export_ok:
            raise StopIteration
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
    except StopIteration:
        pass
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
            if ioc.get("ioc_type") == "ip:port":
                ip, _, port = (ioc.get("ioc") or "").rpartition(":")
                if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", ip) and port.isdigit():
                    NET_SEEN.append((ip, int(port), ioc.get("malware_printable") or "malware", "threatfox"))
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

    # Code Signing Certificate Blocklist (CC0): certificates abuse.ch saw signing malware. A valid signature only says
    # who signed a file; these are signers that criminals bought, stole or set up.
    try:
        cs = post("https://mb-api.abuse.ch/api/v1/", b"query=get_cscb")
        rows = cs.get("data") if isinstance(cs.get("data"), list) else []
        certs = []
        for c in rows:
            serial = re.sub(r"[^0-9a-f]", "", str(c.get("serial_number") or "").lower()).lstrip("0")
            if len(serial) < 8 or c.get("cscb_listed") is False:  # short serials are too easy to collide
                continue
            cn = str(c.get("subject_cn") or "").split(",")[0].strip().strip('"')[:80]
            reason = re.sub(r"\s+", " ", str(c.get("cscb_reason") or "")).strip()[:60]
            stolen = re.search(r"stolen|leak|compromis", reason, re.I) is not None
            certs.append({"s": serial, "n": cn,
                          "d": ("Stolen certificate that leaked to criminals" if stolen else "Certificate used for digitally signing malware")
                               + f" (abuse.ch CSCB{': ' + reason if reason else ''})"})
        if certs:
            json.dump({"source": "abuse.ch Code Signing Certificate Blocklist (CC0)", "certs": certs},
                      open(os.path.join(FEEDS, "cscb.json"), "w"), indent=0, sort_keys=True)
        print(f"Code-signing certificate blocklist: {len(certs)} certificates")
    except Exception as e:
        print("Code-signing certificate blocklist failed:", e)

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


def _get(url, timeout=120):
    req = urllib.request.Request(url, headers={"User-Agent": "KovertIntel"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read()


BROWSER_UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36"
NVIDIA_LOOKUP = ("https://gfwsl.geforce.com/services_toolkit/services/com/nvidia/services/AjaxDriverService.php"
                 "?func=DriverManualLookup&psid={psid}&pfid={pfid}&osID=135&languageCode=1033&beta=0&isWHQL=1&dltype=-1"
                 "&dch=1&upCRD={studio}&qnf=0&sort1=0&numberOfResults=5")
# One current GeForce card is enough: Game Ready and Studio drivers are unified for GeForce 900-series and newer.
NVIDIA_PRODUCT = {"psid": 129, "pfid": 995}  # GeForce RTX 40 series / RTX 4090
AMD_PAGE = "https://www.amd.com/en/support/downloads/drivers.html/graphics/radeon-rx/radeon-rx-7000-series/amd-radeon-rx-7900-xtx.html"


def fetch_gpu_drivers():
    """Latest official GPU driver releases (NVIDIA lookup API, AMD's driver page) -> gpu-drivers.json.

    Kovert Shield compares them with the installed driver and downloads only from the vendor's own download host.
    """
    import urllib.parse
    out = {"built": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d"), "nvidia": {}, "amd": {}}

    def nv(studio):
        url = NVIDIA_LOOKUP.format(studio=1 if studio else 0, **NVIDIA_PRODUCT)
        req = urllib.request.Request(url, headers={"User-Agent": BROWSER_UA})
        data = json.loads(urllib.request.urlopen(req, timeout=60).read().decode("utf-8", "replace"))
        best = None
        for it in data.get("IDS", []):
            d = it.get("downloadInfo", {})
            if d.get("Success") != "1" or d.get("IsBeta") == "1" or d.get("IsWHQL") != "1":
                continue
            ver = d.get("Version", "")
            if not re.fullmatch(r"\d{3}\.\d{2}", ver):
                continue
            dl = urllib.parse.unquote(d.get("DownloadURL", ""))
            if not dl.startswith("https://us.download.nvidia.com/"):
                continue
            rec = {"version": ver, "date": d.get("ReleaseDateTime", ""), "url": dl,
                   "size": urllib.parse.unquote(d.get("DownloadURLFileSize", "")),
                   "name": urllib.parse.unquote(d.get("Name", ""))}
            if best is None or tuple(map(int, ver.split("."))) > tuple(map(int, best["version"].split("."))):
                best = rec
        return best

    try:
        gr = nv(False)
        if gr:
            gr["notebookUrl"] = gr["url"].replace("-desktop-", "-notebook-")
            out["nvidia"]["gameReady"] = gr
        st = nv(True)
        if st:
            out["nvidia"]["studio"] = st
        print("NVIDIA:", gr and gr["version"], "studio:", st and st["version"])
    except Exception as e:
        print("NVIDIA drivers skipped:", e)

    try:
        req = urllib.request.Request(AMD_PAGE, headers={"User-Agent": BROWSER_UA})
        html = urllib.request.urlopen(req, timeout=60).read().decode("utf-8", "replace")
        full = sorted(set(re.findall(r"https://drivers\.amd\.com/drivers/whql-amd-software-adrenalin-edition-(\d+\.\d+\.\d+)-win1[01][^\"' ]*\.exe", html)))
        urls = re.findall(r"https://drivers\.amd\.com/drivers/whql-amd-software-adrenalin-edition-[\d.]+-win1[01][^\"' ]*\.exe", html)
        minimal = re.findall(r"https://drivers\.amd\.com/drivers/installer/[^\"' ]+minimalsetup[^\"' ]*\.exe", html)
        if full:
            ver = max(full, key=lambda v: tuple(map(int, v.split("."))))
            out["amd"]["adrenalin"] = {"version": ver, "url": next(u for u in urls if f"-{ver}-" in u),
                                       "minimalUrl": next((u for u in minimal if f"-{ver}-" in u), None), "page": AMD_PAGE}
        print("AMD:", out["amd"].get("adrenalin", {}).get("version"))
    except Exception as e:
        print("AMD drivers skipped:", e)

    path = os.path.join(BUILD, "gpu-drivers.json")
    if not out["nvidia"] and not out["amd"] and os.path.exists(path):
        print("GPU drivers: nothing fetched, keeping the previous list")
        return
    # keep what failed this time from the previous build
    if os.path.exists(path):
        prev = json.load(open(path, encoding="utf-8"))
        for k in ("nvidia", "amd"):
            if not out[k] and prev.get(k):
                out[k] = prev[k]
    json.dump(out, open(path, "w", encoding="utf-8"), indent=1)


def fetch_loldrivers():
    """LOLDrivers (Apache-2.0): hashes of malicious drivers and of legitimate-but-vulnerable drivers (BYOVD)."""
    try:
        data = json.loads(_get("https://raw.githubusercontent.com/magicsword-io/LOLDrivers/main/loldrivers.io/content/api/drivers.json", 300))
    except Exception as e:
        print("LOLDrivers fetch failed:", e)
        return
    out, seen = [], set()
    for d in data:
        mal = (d.get("Category") or "").lower() == "malicious"
        tags = d.get("Tags") or []
        name = next((t for t in tags if t.lower().endswith(".sys")), tags[0] if tags else "")
        for s in d.get("KnownVulnerableSamples") or []:
            h = (s.get("SHA256") or "").upper()
            if not HASH_RX.match(h) or h in seen:
                continue
            seen.add(h)
            product = s.get("Product") or s.get("Description") or ""
            company = s.get("Company") or ""
            out.append({"h": h, "m": mal, "n": s.get("Filename") or s.get("OriginalFilename") or name,
                        "p": (company + " " + product).strip()[:80], "id": d.get("Id", "")[:36]})
    out.sort(key=lambda x: x["h"])
    json.dump({"source": "LOLDrivers (https://www.loldrivers.io), Apache-2.0", "drivers": out},
              open(os.path.join(BUILD, "drivers.json"), "w"), separators=(",", ":"))
    print(f"LOLDrivers: {len(out)} driver hashes ({sum(1 for x in out if x['m'])} malicious)")


def fetch_bad_extensions():
    """chrome-mal-ids (CC BY 4.0): IDs of browser extensions confirmed or reported as malicious."""
    import csv, io
    try:
        raw = _get("https://raw.githubusercontent.com/mallorybowes/chrome-mal-ids/master/data/current-list-meta.csv").decode("utf-8", "replace")
    except Exception as e:
        print("Extension list fetch failed:", e)
        return
    out, seen = [], set()
    for row in csv.DictReader(io.StringIO(raw)):
        i = (row.get("EXTID") or "").strip().lower()
        if not re.fullmatch(r"[a-p]{32}", i) or i in seen:
            continue
        seen.add(i)
        name = (row.get("EXTID-NAME") or "").strip()
        out.append({"id": i, "n": "" if name.upper() == "UNKNOWN" else name[:80],
                    "t": (row.get("THREAT-TYPE") or "").strip().lower()[:40],
                    "c": (row.get("CONFIRM-MAL") or "").strip() == "1"})
    by_id = {x["id"]: x for x in out}
    sentry = fetch_malext_sentry()
    for x in sentry:
        cur = by_id.get(x["id"])
        if cur is None:
            out.append(x)
            by_id[x["id"]] = x
        else:  # keep the existing entry, but take a confirmed verdict and a name if we lacked them
            cur["c"] = cur["c"] or x["c"]
            cur["n"] = cur["n"] or x["n"]
            cur["t"] = cur["t"] or x["t"]
    out.sort(key=lambda x: x["id"])
    json.dump({"source": "chrome-mal-ids by Mallory Bowes (https://github.com/mallorybowes/chrome-mal-ids) and MalExt Sentry by toborrm9 "
                         "(https://github.com/toborrm9/malicious_extension_sentry), both CC BY 4.0", "extensions": out},
              open(os.path.join(BUILD, "extensions.json"), "w"), separators=(",", ":"))
    print(f"Malicious extensions: {len(out)} IDs ({len(sentry)} from MalExt Sentry)")


# MalExt Sentry removal reasons → (threat text, confirmed). Store-policy removals and unknown reasons are left out:
# they include extensions that were pulled for paperwork, and calling those "malicious" would be a false alarm.
SENTRY_REASONS = {
    "malware": ("malware", True), "spyware": ("spyware,data-theft", True), "search hijacking": ("search-hijacking", True),
    "adware": ("adware", False), "bundling unwanted software": ("unwanted-software", False),
    "potentially unwanted software": ("unwanted-software", False),
}


def fetch_malext_sentry():
    """MalExt Sentry (data CC BY 4.0): extensions removed from the Chrome/Edge stores, with the removal reason."""
    import csv, io
    try:
        raw = _get("https://raw.githubusercontent.com/toborrm9/malicious_extension_sentry/main/malicious_extensions_detailed.csv", 180).decode("utf-8-sig", "replace")
    except Exception as e:
        print("MalExt Sentry fetch failed:", e)
        return []
    out, seen = [], set()
    for row in csv.DictReader(io.StringIO(raw)):
        i = (row.get("extension_id") or "").strip().lower()
        reason = SENTRY_REASONS.get((row.get("reason") or "").strip().lower())
        if not reason or not re.fullmatch(r"[a-p]{32}", i) or i in seen:
            continue
        seen.add(i)
        out.append({"id": i, "n": (row.get("name") or "").strip()[:80], "t": reason[0], "c": reason[1]})
    return out


def fetch_gamer_phishing():
    """Discord / Steam / NFT phishing domains (nikolaischunk/discord-phishing-links, MIT) plus the vault's Q4 2026 lure sites."""
    domains = []
    try:
        data = json.loads(_get("https://raw.githubusercontent.com/nikolaischunk/discord-phishing-links/main/domain-list.json", 180))
        domains = [d for d in data.get("domains", []) if isinstance(d, str)]
        print(f"Discord/Steam phishing: {len(domains)} domains")
    except Exception as e:
        print("Discord phishing list fetch failed:", e)
    gaming = json.load(open(os.path.join(INTEL, "static", "gaming.json")))
    return domains + gaming.get("lureDomains", [])


# Remote-access tools whose generic file names would match unrelated programs.
RMM_GENERIC = {"setup.exe", "install.exe", "installer.exe", "client.exe", "agent.exe", "update.exe", "updater.exe", "service.exe",
               "launcher.exe", "app.exe", "run.exe", "start.exe", "main.exe", "server.exe", "host.exe", "remote.exe", "support.exe",
               "svchost.exe", "rundll32.exe", "explorer.exe", "powershell.exe", "cmd.exe", "msiexec.exe", "java.exe", "javaw.exe",
               "node.exe", "python.exe", "pythonw.exe", "chrome.exe", "msedge.exe", "firefox.exe", "conhost.exe", "dllhost.exe",
               # Core Windows programs LOLRMM sometimes lists (Teramind: dwm.exe) — they run on every PC.
               "dwm.exe", "csrss.exe", "lsass.exe", "lsaiso.exe", "winlogon.exe", "wininit.exe", "services.exe", "smss.exe",
               "userinit.exe", "taskhostw.exe", "sihost.exe", "ctfmon.exe", "fontdrvhost.exe", "spoolsv.exe", "runtimebroker.exe",
               "searchhost.exe", "searchindexer.exe", "audiodg.exe", "wmiprvse.exe", "taskmgr.exe", "dashost.exe", "wudfhost.exe",
               "backgroundtaskhost.exe", "shellexperiencehost.exe", "startmenuexperiencehost.exe", "textinputhost.exe",
               "smartscreen.exe", "securityhealthservice.exe", "msmpeng.exe", "nissrv.exe", "lsm.exe", "logonui.exe",
               "consent.exe", "werfault.exe", "sppsvc.exe", "trustedinstaller.exe"}


def fetch_lolrmm():
    """LOLRMM (Apache-2.0): remote monitoring & management tools that scammers and intruders use for hands-on access."""
    try:
        data = json.loads(_get("https://lolrmm.io/api/rmm_tools.json", 240))
    except Exception as e:
        print("LOLRMM fetch failed:", e)
        return
    out = []
    for t in data:
        name = (t.get("Name") or "").strip()
        det = t.get("Details") or {}
        files = set()
        for p in det.get("InstallationPaths") or []:
            if isinstance(p, str):
                base = re.split(r"[\\/]", p.strip())[-1].lower()
                if base.endswith(".exe") and "*" not in base and "%" not in base:
                    files.add(base)
        pe = det.get("PEMetadata") or {}
        for m in (pe if isinstance(pe, list) else [pe]):
            if isinstance(m, dict):
                for k in ("Filename", "OriginalFileName"):
                    v = (m.get(k) or "").strip().lower()
                    if v.endswith(".exe") and "*" not in v:
                        files.add(v)
        files = sorted(f for f in files if f not in RMM_GENERIC and len(f) > 6)
        domains = set()
        for n in (t.get("Artifacts") or {}).get("Network") or []:
            if isinstance(n, dict):
                for d in n.get("Domains") or []:
                    if isinstance(d, str) and d.strip():
                        domains.add(d.strip().lower())
        if name and files:
            out.append({"n": name[:60], "c": (t.get("Category") or "")[:24], "f": files[:16], "d": sorted(domains)[:16]})
    out.sort(key=lambda x: x["n"].lower())
    json.dump({"source": "LOLRMM (https://lolrmm.io), Apache-2.0", "tools": out},
              open(os.path.join(BUILD, "rmm.json"), "w"), separators=(",", ":"))
    print(f"LOLRMM: {len(out)} remote-access tools")


def fetch_oss_releases(keep=15):
    """SHA-256 of official release files of unsigned open-source tools (intel/static/oss-releases.json).

    GitHub publishes a digest for every release asset (since June 2025); older assets without one are downloaded
    once and hashed, and results are reused by asset id from the previous build.
    """
    import fnmatch
    cfg = json.load(open(os.path.join(INTEL, "static", "oss-releases.json"), encoding="utf-8"))
    out_path = os.path.join(BUILD, "releases.json")
    prev, prev_members = {}, {}
    if os.path.exists(out_path):
        try:
            for it in json.load(open(out_path, encoding="utf-8")).get("items", []):
                if "!" in it.get("file", ""):
                    prev_members.setdefault(it["asset"], []).append(it)
                else:
                    prev[it["asset"]] = it
        except Exception:
            prev, prev_members = {}, {}
    headers = {"User-Agent": "KovertIntel", "Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}
    token = os.environ.get("GITHUB_TOKEN", "").strip()
    if token:
        headers["Authorization"] = "Bearer " + token
    items, hashed, reused = [], 0, 0
    for app in cfg["apps"]:
        repo = app["repo"]
        try:
            req = urllib.request.Request(f"https://api.github.com/repos/{repo}/releases?per_page={keep}", headers=headers)
            with urllib.request.urlopen(req, timeout=60) as resp:
                releases = json.loads(resp.read().decode("utf-8"))
        except Exception as e:
            print(f"Releases {repo}: fetch failed ({e}); keeping the previous list")
            items.extend(v for v in prev.values() if v["repo"] == repo)
            items.extend(v for vs in prev_members.values() for v in vs if v["repo"] == repo)
            continue
        members = app.get("members")  # programs inside a release zip (AutoHotkey, x64dbg ship zips only)
        if members:
            releases = [r for r in releases if not r.get("draft")][: app.get("keep", 5)]
        for rel in releases:
            if rel.get("draft"):
                continue
            for a in rel.get("assets", []):
                name = a.get("name", "")
                if not any(fnmatch.fnmatch(name.lower(), p.lower()) for p in app["assets"]):
                    continue
                aid = str(a.get("id"))
                if members and name.lower().endswith(".zip"):
                    if aid in prev_members:
                        # Reuse earlier hashes, but only for members the config still asks for.
                        items.extend(v for v in prev_members[aid]
                                     if any(fnmatch.fnmatch(v["file"].rsplit("/", 1)[-1].rsplit("!", 1)[-1].lower(), m.lower()) for m in members))
                        reused += 1
                    elif a.get("size", 0) <= 200 * 1024 * 1024:
                        try:
                            import io, zipfile
                            dl = urllib.request.Request(a["browser_download_url"], headers={"User-Agent": "KovertIntel"})
                            with urllib.request.urlopen(dl, timeout=300) as resp:
                                z = zipfile.ZipFile(io.BytesIO(resp.read()))
                            for info in z.infolist():
                                base = info.filename.rsplit("/", 1)[-1]
                                if info.is_dir() or not any(fnmatch.fnmatch(base.lower(), m.lower()) for m in members):
                                    continue
                                items.append({"sha256": hashlib.sha256(z.read(info)).hexdigest().upper(), "app": app["name"], "repo": repo,
                                              "tag": rel.get("tag_name", ""), "file": f"{name}!{info.filename}", "asset": aid})
                            hashed += 1
                        except Exception as e:
                            print(f"Releases {repo}: couldn't read {name}: {e}")
                digest = a.get("digest") or ""
                sha = digest[7:] if digest.startswith("sha256:") else None
                if not sha and aid in prev:
                    sha = prev[aid]["sha256"]
                    reused += 1
                if not sha and a.get("size", 0) <= 300 * 1024 * 1024:
                    try:
                        h = hashlib.sha256()
                        dl = urllib.request.Request(a["browser_download_url"], headers={"User-Agent": "KovertIntel"})
                        with urllib.request.urlopen(dl, timeout=300) as resp:
                            for chunk in iter(lambda: resp.read(1 << 20), b""):
                                h.update(chunk)
                        sha = h.hexdigest()
                        hashed += 1
                    except Exception as e:
                        print(f"Releases {repo}: couldn't hash {name}: {e}")
                if sha and re.fullmatch(r"[0-9a-fA-F]{64}", sha):
                    items.append({"sha256": sha.upper(), "app": app["name"], "repo": repo, "tag": rel.get("tag_name", ""),
                                  "file": name, "asset": aid})
    # Tools whose own website serves different builds than GitHub (AutoHotkey's site zips don't match its GitHub zips).
    for d in cfg.get("direct", []):
        src = d["url"]
        kept = [v for v in prev.values() if v.get("src") == src] + [v for vs in prev_members.values() for v in vs if v.get("src") == src]
        try:
            version = _get(d["version_url"], 60).decode("utf-8-sig").strip()
            if not re.fullmatch(r"[0-9][0-9A-Za-z.\-]{0,30}", version):
                raise ValueError(f"unexpected version {version[:40]!r}")
        except Exception as e:
            print(f"Releases {d['name']}: version check failed ({e}); keeping the previous list")
            items.extend(kept)
            continue
        url = src.format(version=version)
        fresh = []
        if any(v["asset"] == url for v in kept):
            reused += 1
        else:
            try:
                import io, zipfile
                dl = urllib.request.Request(url, headers={"User-Agent": "KovertIntel"})
                with urllib.request.urlopen(dl, timeout=300) as resp:
                    body = resp.read(200 * 1024 * 1024 + 1)
                if len(body) > 200 * 1024 * 1024:
                    raise ValueError("too big")
                name = url.rsplit("/", 1)[-1]
                fresh.append({"sha256": hashlib.sha256(body).hexdigest().upper(), "app": d["name"], "repo": d["site"], "tag": "v" + version,
                              "file": name, "asset": url, "src": src})
                if name.lower().endswith(".zip"):
                    z = zipfile.ZipFile(io.BytesIO(body))
                    for info in z.infolist():
                        base = info.filename.rsplit("/", 1)[-1]
                        if info.is_dir() or not any(fnmatch.fnmatch(base.lower(), m.lower()) for m in d.get("members", ["*.exe"])):
                            continue
                        fresh.append({"sha256": hashlib.sha256(z.read(info)).hexdigest().upper(), "app": d["name"], "repo": d["site"],
                                      "tag": "v" + version, "file": f"{name}!{info.filename}", "asset": url, "src": src})
                hashed += 1
            except Exception as e:
                print(f"Releases {d['name']}: couldn't read {url}: {e}")
        # Newest version first, then the ones kept from earlier builds, up to "keep" versions.
        versions = []
        for v in fresh + kept:
            if v["asset"] not in versions:
                versions.append(v["asset"])
        versions = versions[: d.get("keep", 6)]
        items.extend(v for v in fresh + kept if v["asset"] in versions)
    json.dump({"source": "Official release files of open-source tools (GitHub release asset digests)", "items": items},
              open(out_path, "w"), separators=(",", ":"))
    print(f"Releases: {len(items)} official files from {len(cfg['apps'])} tools ({hashed} hashed here, {reused} reused)")


def fetch_hijacklibs():
    """HijackLibs by Wietze Beukema (GPL-3.0): DLLs that legitimate programs can be tricked into loading (sideloading)."""
    try:
        data = json.loads(_get("https://hijacklibs.net/api/hijacklibs.json", 240))
    except Exception as e:
        print("HijackLibs fetch failed:", e)
        return
    out = []
    for e in data:
        dll = (e.get("Name") or "").strip().lower()
        if not dll.endswith(".dll"):
            continue
        exes = set()
        for v in e.get("VulnerableExecutables") or []:
            if not isinstance(v, dict) or (v.get("Type") or "").lower() != "sideloading":
                continue  # only the "exe and dll copied side by side" pattern can be checked from the files alone
            base = re.split(r"[\\/]", (v.get("Path") or "").strip())[-1].lower()
            if base.endswith(".exe") and "%" not in base and "*" not in base:
                exes.add(base)
        if exes:
            out.append({"d": dll, "x": sorted(exes)[:24], "v": (e.get("Vendor") or "")[:30]})
    # the vault's Q4 2026 fake GTA 6 installer pair
    gaming = json.load(open(os.path.join(INTEL, "static", "gaming.json")))
    for pair in gaming.get("sideloadPairs", []):
        hit = next((o for o in out if o["d"] == pair["dll"]), None)
        if hit:
            hit["x"] = sorted(set(hit["x"]) | {pair["exe"]})
        else:
            out.append({"d": pair["dll"], "x": [pair["exe"]], "v": "Microsoft"})
    out.sort(key=lambda x: x["d"])
    json.dump({"source": "HijackLibs by Wietze Beukema (https://hijacklibs.net), GPL-3.0", "sideloads": out},
              open(os.path.join(BUILD, "sideload.json"), "w"), separators=(",", ":"))
    print(f"HijackLibs: {len(out)} sideloadable DLLs")



KEV_URL = "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json"


def fetch_kev():
    """CISA Known Exploited Vulnerabilities catalog (CC0 1.0) -> build/kev.json for the patch checks."""
    try:
        d = json.loads(_get(KEV_URL))
    except Exception as e:
        print("CISA KEV fetch failed (keeping the previous kev.json):", e)
        return
    vulns = []
    for v in d.get("vulnerabilities", []):
        cve = (v.get("cveID") or "").strip().upper()
        if not re.fullmatch(r"CVE-\d{4}-\d{4,7}", cve):
            continue
        vulns.append({"c": cve, "v": (v.get("vendorProject") or "")[:60], "p": (v.get("product") or "")[:80],
                      "n": (v.get("vulnerabilityName") or "")[:160], "a": v.get("dateAdded") or "", "d": v.get("dueDate") or "",
                      "r": (v.get("knownRansomwareCampaignUse") or "").lower() == "known"})
    vulns.sort(key=lambda x: x["c"])
    json.dump({"source": "CISA Known Exploited Vulnerabilities Catalog (CC0 1.0) - https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
               "version": d.get("catalogVersion"), "released": d.get("dateReleased"), "vulns": vulns},
              open(os.path.join(BUILD, "kev.json"), "w"), separators=(",", ":"))
    print(f"CISA KEV: {len(vulns)} exploited CVEs (catalog {d.get('catalogVersion')})")


# MISP warninglists (CC0) used ONLY at build time to drop known-good values from our block lists - not shipped in the app.
WARNINGLISTS = {
    # popularity lists: exact names only (a popular parent like duckdns.org must not hide evil.duckdns.org)
    "popular": ["tranco10k", "netapi-top10k"],
    # vendor-owned lists: the whole domain tree is the vendor's
    "domains": ["microsoft", "microsoft-office365", "microsoft-win10-connection-endpoints",
                "microsoft-win11-connection-endpoints", "google", "apple-domains", "crl-hostname"],
    "cidrs": ["public-dns-v4", "crl-ip", "microsoft-office365-ip", "cloudflare", "akamai", "fastly"],
}
KNOWN_GOOD = {"domains": set(), "popular": set(), "nets": [], "loaded": []}


def load_known_good():
    import ipaddress
    load_psl()
    base = "https://raw.githubusercontent.com/MISP/misp-warninglists/main/lists/{}/list.json"
    for kind, names in WARNINGLISTS.items():
        for name in names:
            try:
                d = json.loads(_get(base.format(name)))
            except Exception as e:
                print(f"warninglist {name} fetch failed: {e}")
                continue
            n = 0
            for item in d.get("list", []):
                item = str(item).strip().lower().lstrip("*.").rstrip(".")
                if kind in ("domains", "popular") and DOMAIN_RX.match(item):
                    KNOWN_GOOD[kind].add(item); n += 1
                elif kind == "cidrs":
                    try:
                        net = ipaddress.ip_network(item, strict=False)
                        if net.version == 4:
                            KNOWN_GOOD["nets"].append(net); n += 1
                    except ValueError:
                        pass
            KNOWN_GOOD["loaded"].append(f"{name}:{n}")
    print("Known-good warninglists loaded:", ", ".join(KNOWN_GOOD["loaded"]) or "none")


PSL_URL = "https://raw.githubusercontent.com/publicsuffix/list/main/public_suffix_list.dat"
PSL = {"rules": set(), "wild": set(), "exc": set()}


def load_psl():
    """Public Suffix List (MPL 2.0, build-time only). Marks shared-hosting suffixes such as web.app, firebaseapp.com,
    blogspot.com and *.run.app, whose subdomains belong to whoever signed up - not to the vendor that owns the suffix."""
    try:
        text = _get(PSL_URL).decode("utf-8", "replace")
    except Exception as e:
        print("Public Suffix List fetch failed:", e)
        return
    for line in text.splitlines():
        line = line.strip().lower()
        if not line or line.startswith("//"):
            continue
        rule = line.split()[0]
        if rule.startswith("!"):
            PSL["exc"].add(rule[1:])
        elif rule.startswith("*."):
            PSL["wild"].add(rule[2:])
        else:
            PSL["rules"].add(rule)
    print(f"Public Suffix List: {len(PSL['rules']) + len(PSL['wild'])} rules")


def registrable(d):
    """eTLD+1 of d using the Public Suffix List (falls back to the last two labels)."""
    parts = d.split(".")
    # Shared hosts the PSL does not (or no longer) lists: Blogger's country domains and Azure cloud-service hostnames.
    if "blogspot" in parts[1:-1] or (len(parts) > 2 and parts[1] == "blogspot"):
        j = parts.index("blogspot", 1)
        return ".".join(parts[j - 1:])
    if d.endswith(".cloudapp.azure.com") and len(parts) >= 5:
        return ".".join(parts[-5:])
    for i in range(len(parts)):
        cand = ".".join(parts[i:])
        if cand in PSL["exc"]:
            return cand
        tail = ".".join(parts[i + 1:])
        if cand in PSL["rules"] or (tail and tail in PSL["wild"]):
            return ".".join(parts[i - 1:]) if i > 0 else d
    return ".".join(parts[-2:])


def known_good_domain(d):
    if d in KNOWN_GOOD["popular"]:
        return True
    # A vendor list only vouches for names the vendor registered. Walk up no further than the registrable domain, so
    # evil.web.app or phish.blogspot.com is NOT treated as Google just because Google's list contains web.app.
    reg = registrable(d)
    parts = d.split(".")
    for i in range(len(parts) - 1):
        cand = ".".join(parts[i:])
        if cand in KNOWN_GOOD["domains"]:
            return True
        if cand == reg:
            break
    return False


_KG_RANGES = {"n": -1, "starts": [], "ends": []}


def known_good_ip(ip):
    """IPv4 in any known-good network. Networks are merged into sorted ranges once, then looked up by bisection."""
    import bisect
    import ipaddress
    nets = KNOWN_GOOD["nets"]
    if _KG_RANGES["n"] != len(nets):
        spans = sorted((int(n.network_address), int(n.broadcast_address)) for n in nets)
        starts, ends = [], []
        for a, b in spans:
            if ends and a <= ends[-1] + 1:
                ends[-1] = max(ends[-1], b)
            else:
                starts.append(a)
                ends.append(b)
        _KG_RANGES.update(n=len(nets), starts=starts, ends=ends)
    try:
        v = int(ipaddress.ip_address(ip))
    except ValueError:
        return False
    i = bisect.bisect_right(_KG_RANGES["starts"], v) - 1
    return i >= 0 and v <= _KG_RANGES["ends"][i]


INFOBLOX_URL = "https://raw.githubusercontent.com/infobloxopen/threat-intelligence/main/indicators/combined.csv"


def fetch_infoblox():
    """Infoblox Threat Intel indicators (CC BY 4.0): malicious/phishing domains detected in the last WEB_KEEP_DAYS days."""
    import csv, io
    try:
        rows = list(csv.DictReader(io.StringIO(_get(INFOBLOX_URL).decode("utf-8", "replace"))))
    except Exception as e:
        print("Infoblox fetch failed:", e)
        return []
    cutoff = (dt.date.today() - dt.timedelta(days=WEB_KEEP_DAYS)).isoformat()
    out = []
    for r in rows:
        if (r.get("type") or "").strip().lower() != "domain":
            continue
        if (r.get("detected_date") or "") < cutoff:
            continue
        d = (r.get("indicator") or "").strip().lower().replace("[.]", ".").replace("[dot]", ".")
        if d.endswith(".arpa"):
            continue
        out.append(d)
    print(f"Infoblox: {len(out)} recent domains (of {len(rows)} indicators)")
    return out

NET_SEEN = []  # (ip, port, family, source) from this run
NET_KEEP_DAYS = 30


def fetch_feodo():
    """abuse.ch Feodo Tracker (CC0): botnet command-and-control servers (Emotet, QakBot, Dridex, Pikabot ...)."""
    try:
        data = json.loads(_get("https://feodotracker.abuse.ch/downloads/ipblocklist.json"))
    except Exception as e:
        print("Feodo Tracker fetch failed:", e)
        return
    for e in data:
        ip = e.get("ip_address") or ""
        if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", ip):
            NET_SEEN.append((ip, int(e.get("port") or 0), e.get("malware") or "botnet", "feodo"))
    print(f"Feodo Tracker: {len(data)} C2 servers")


def fetch_c2intel():
    """C2IntelFeeds by drb-ra (CC BY-NC-SA 4.0): verified C2 servers (Cobalt Strike, Sliver, Metasploit ...) found via Censys, last 30 days."""
    try:
        raw = _get("https://raw.githubusercontent.com/drb-ra/C2IntelFeeds/master/feeds/IPC2s-30day.csv").decode("utf-8", "replace")
    except Exception as e:
        print("C2IntelFeeds fetch failed:", e)
        return
    n = 0
    for line in raw.splitlines():
        if line.startswith("#") or "," not in line:
            continue
        ip, label = line.split(",", 1)
        if not re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", ip.strip()):
            continue
        fam = re.sub(r"^(possible|likely)\s+|\s+c2\s+ip$", "", label.strip(), flags=re.I).strip()
        fam = {"cobaltstrike": "Cobalt Strike"}.get(fam.lower().replace(" ", ""), fam) or "C2"
        NET_SEEN.append((ip.strip(), 0, fam, "c2intel"))
        n += 1
    print(f"C2IntelFeeds: {n} C2 servers")


def update_network_list():
    path = os.path.join(BUILD, "network.json")
    old = json.load(open(path)).get("servers", []) if os.path.exists(path) else []
    today = dt.date.today()
    keep = {}
    for s in old:
        try:
            if (today - dt.date.fromisoformat(s["seen"])).days <= NET_KEEP_DAYS:
                keep[(s["ip"], s["port"])] = s
        except Exception:
            pass
    dropped = 0
    for ip, port, fam, src in NET_SEEN:
        if KNOWN_GOOD["nets"] and known_good_ip(ip):
            dropped += 1
            continue
        keep[(ip, port)] = {"ip": ip, "port": port, "f": fam[:40], "src": src, "seen": today.isoformat()}
    servers = sorted(keep.values(), key=lambda s: (s["ip"], s["port"]))
    json.dump({"source": "abuse.ch Feodo Tracker and ThreatFox (CC0); C2IntelFeeds by drb-ra (CC BY-NC-SA 4.0)", "servers": servers},
              open(path, "w"), separators=(",", ":"))
    print(f"C2 server list: {len(servers)} entries ({len(NET_SEEN)} seen this run, {dropped} known-good addresses dropped)")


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
    for name in ("posture.json", "gaming.json"):  # vault-authored packs, kept in intel/static
        shutil.copyfile(os.path.join(INTEL, "static", name), os.path.join(BUILD, name))
    data_sets = [n for n in ("drivers.json", "extensions.json", "network.json", "rmm.json", "sideload.json", "posture.json", "gaming.json", "kev.json", "releases.json", "certs.json", "gpu-drivers.json")
                 if os.path.exists(os.path.join(BUILD, n))]
    # Detection engines + CVE data: only the .gz copy is kept in git and downloaded by the app (they are 3-4 MB raw).
    engines = []
    for n in ENGINE_SETS:
        raw_path = os.path.join(BUILD, n)
        if os.path.exists(raw_path):
            with gzip.GzipFile(raw_path + ".gz", "wb", mtime=0, compresslevel=9) as gz:
                gz.write(open(raw_path, "rb").read())
            os.remove(raw_path)
        if os.path.exists(raw_path + ".gz"):
            engines.append(n + ".gz")
    for name in ["rules.json", "notes.json", "indicators.json"] + data_sets:
        raw = open(os.path.join(BUILD, name), "rb").read()
        with gzip.GzipFile(os.path.join(BUILD, name + ".gz"), "wb", mtime=0) as gz:
            gz.write(raw)

    feeds = []
    for f in sorted(glob.glob(os.path.join(FEEDS, "*.txt"))):
        count = sum(1 for l in open(f) if HASH_RX.match(l.strip()))
        feeds.append({"path": "feeds/" + os.path.basename(f), "hashes": count})

    def engine_items(name):
        try:
            with gzip.open(os.path.join(BUILD, name)) as g:
                d = json.load(g)
            return len(d.get("rules") or d.get("products") or [])
        except Exception:
            return 0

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
        ] + [{"path": "build/" + n, "sha256": digest(os.path.join(BUILD, n)),
              "items": sum(len(v) for k, v in json.load(open(os.path.join(BUILD, n))).items() if isinstance(v, list))}
             for n in data_sets]
          + [{"path": "build/" + n, "sha256": digest(os.path.join(BUILD, n)), "items": engine_items(n)} for n in engines]
          + [{"path": f["path"], "sha256": digest(os.path.join(INTEL, f["path"])), "hashes": f["hashes"]} for f in feeds]
          + [{"path": "web/" + os.path.basename(w), "sha256": digest(w),
              "domains": sum(1 for l in open(w) if l.strip() and not l.startswith("#"))}
             for w in sorted(glob.glob(os.path.join(WEB, "*.txt")))],
    }
    if os.path.exists(intel_feeds.MANIFEST):  # big feeds live in the intel-feeds release, listed here with their hashes
        index["files"] += json.load(open(intel_feeds.MANIFEST)).get("files", [])
    index_path = os.path.join(INTEL, "index.json")
    if os.path.exists(index_path):
        prev = json.load(open(index_path))
        if prev.get("files") == index["files"]:
            index["version"], index["updated"] = prev.get("version"), prev.get("updated")  # nothing changed
    json.dump(index, open(index_path, "w"), indent=1)
    print(f"Built {len(notes)} notes, {len(rules)} rules, {sum(f['hashes'] for f in feeds)} feed hashes.")


def merge_cscb():
    """Add abuse.ch's certificate blocklist (intel/feeds/cscb.json) to certs.json, next to ReversingLabs' entries."""
    path, extra = os.path.join(BUILD, "certs.json"), os.path.join(FEEDS, "cscb.json")
    if not os.path.exists(extra):
        return
    base = json.load(open(path)) if os.path.exists(path) else {"source": "", "certs": []}
    rl = [c for c in base.get("certs", []) if "abuse.ch" not in c.get("d", "")]  # drop the last merge, keep ReversingLabs
    have = {c["s"] for c in rl}
    cscb = [c for c in json.load(open(extra)).get("certs", []) if c.get("s") and c["s"] not in have]
    src = "ReversingLabs YARA rules certificate blocklist (MIT); abuse.ch Code Signing Certificate Blocklist (CC0)"
    json.dump({"source": src, "certs": rl + sorted(cscb, key=lambda c: c["s"])}, open(path, "w"), separators=(",", ":"))
    print(f"Certificate blocklist: {len(rl)} ReversingLabs + {len(cscb)} abuse.ch")


def refresh_engines(force=False):
    """YARA Forge -> yara.json, SigmaHQ -> sigma.json, NVD/KEV/EPSS -> vulns.json. Weekly: each is a few MB of churn."""
    stamps_path = os.path.join(BUILD, "engine-stamps.json")
    stamps = json.load(open(stamps_path)) if os.path.exists(stamps_path) else {}
    now = dt.datetime.now(dt.timezone.utc)
    import yara_convert, sigma_convert, vuln_build
    for name, fn in (("yara.json", yara_convert.build), ("sigma.json", sigma_convert.build), ("vulns.json", vuln_build.build)):
        last = stamps.get(name)
        if not force and last and now - dt.datetime.fromisoformat(last) < dt.timedelta(days=7) and os.path.exists(os.path.join(BUILD, name + ".gz")):
            continue
        try:
            if fn(os.path.join(BUILD, name)) > 0:
                stamps[name] = now.replace(microsecond=0).isoformat()
        except Exception as e:
            print(f"{name} not rebuilt: {e}")
    json.dump(stamps, open(stamps_path, "w"), indent=1)


def build_big_feeds(key):
    """Large reputation lists (domains, IPs, hashes) published as release assets - see tools/intel_feeds.py."""
    web = os.path.join(WEB, "blocklist.txt")
    extra_domains = [(l.split("#")[0].strip(), "m", "") for l in open(web) if not l.startswith("#")] if os.path.exists(web) else []
    net = os.path.join(BUILD, "network.json")
    extra_ips = [(s["ip"], "c", s.get("f", "")) for s in json.load(open(net)).get("servers", [])] if os.path.exists(net) else []
    feed = os.path.join(FEEDS, "abusech-sha256.txt")
    recent = [l.strip().upper() for l in open(feed)] if os.path.exists(feed) else []
    intel_feeds.build_big(sys.modules[__name__], extra_domains, extra_ips, recent, key)


if __name__ == "__main__":
    if "--fetch" in sys.argv:
        try:  # ATT&CK + D3FEND notes straight from MITRE's official data (deterministic: only changes when MITRE publishes)
            import import_attack
            import_attack.main()
        except Exception as e:
            print("ATT&CK import skipped:", e)
        fetch_lolbas()
        key = os.environ.get("ABUSECH_AUTH_KEY", "").strip()
        if key:
            fetch_abusech(key)
        else:
            print("ABUSECH_AUTH_KEY not set — skipping MalwareBazaar/ThreatFox (free key: https://auth.abuse.ch, add it as a repo secret).")
        load_known_good()
        fetch_kev()
        fetch_loldrivers()
        fetch_bad_extensions()
        fetch_feodo()
        fetch_c2intel()
        update_network_list()
        fetch_lolrmm()
        fetch_hijacklibs()
        try:
            fetch_oss_releases()
        except Exception as e:
            print("Official releases skipped:", e)
        try:
            fetch_gpu_drivers()
        except Exception as e:
            print("GPU drivers skipped:", e)
        WEB_SEEN.extend(fetch_web_lists())
        WEB_SEEN.extend(fetch_gamer_phishing())
        WEB_SEEN.extend(fetch_infoblox())
        if WEB_SEEN:
            update_web_blocklist(WEB_SEEN)
        if "--big" in sys.argv or intel_feeds.due():
            build_big_feeds(key)
        refresh_engines("--engines" in sys.argv)
    elif "--big" in sys.argv:
        load_known_good()
        build_big_feeds(os.environ.get("ABUSECH_AUTH_KEY", "").strip())
    elif "--engines" in sys.argv:
        refresh_engines(force=True)
    merge_cscb()
    build()
