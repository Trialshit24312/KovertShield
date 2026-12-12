#!/usr/bin/env python3
"""
Kovert Intel "big feeds": the large reputation lists that are too big for the hosts file or for git.

  intel/big/domains.txt.gz   malware / phishing / scam / C2 domains   (domain<TAB>category[<TAB>family])
  intel/big/ips.txt.gz       malicious IPv4 addresses                 (ip<TAB>category<TAB>score-or-family)
  intel/big/hashes.bin.gz    known-malware SHA-256 prefixes           (sorted big-endian 8-byte prefixes)
  intel/big/hashes-named.txt.gz  SHA-256 with a name                  (sha256<TAB>name)

They are published as assets of the rolling GitHub release `intel-feeds` (not committed - they change every run),
listed in intel/big-manifest.json -> intel/index.json with their SHA-256, so the app's signed update covers them.
The app checks DNS lookups, connections and file hashes against them (Kovert Guard, Threat Hunt, file scans).

Categories: c = command-and-control, m = malware, r = ransomware, p = phishing, s = scam/fraud, t = threat-intel (mixed)
Every source below is free to redistribute; see THIRD_PARTY_NOTICES.md.
"""
import datetime as dt
import gzip
import hashlib
import io
import ipaddress
import json
import os
import re
import struct
import urllib.request
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
INTEL = os.path.join(ROOT, "intel")
BIG = os.path.join(INTEL, "big")
MANIFEST = os.path.join(INTEL, "big-manifest.json")
RELEASE_TAG = "intel-feeds"
REPO = os.environ.get("GITHUB_REPOSITORY", "Trialshit24312/KovertShield")
MAX_DOMAINS = 2_500_000
MAX_HASHES = 4_000_000

PRIORITY = {"c": 6, "r": 5, "m": 4, "p": 3, "s": 2, "t": 1}

# (key, url, category, licence) - plain domain lists. Big, well-maintained, clearly licensed.
DOMAIN_SOURCES = [
    ("hagezi-tif", "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/tif-onlydomains.txt", "t", "GPL-3.0"),
    ("phishing-database", "https://raw.githubusercontent.com/mitchellkrogza/Phishing.Database/master/phishing-domains-ACTIVE.txt", "p", "MIT"),
    ("scam-blocklist", "https://raw.githubusercontent.com/jarelllama/Scam-Blocklist/main/lists/wildcard_domains/scams.txt", "s", "GPL-3.0"),
]
# HaGeZi's medium TIF is the higher-confidence core of the full feed; entries in it are flagged as confirmed.
HAGEZI_MEDIUM = "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/tif.medium-onlydomains.txt"
IP_SOURCES = [
    ("hagezi-tif-ips", "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/ips/tif.txt", "t", "GPL-3.0"),
]
IPSUM = "https://raw.githubusercontent.com/stamparm/ipsum/master/ipsum.txt"  # Unlicense; "ip<TAB>number of lists"
IPSUM_MIN_LISTS = 3
SIGBASE = "https://raw.githubusercontent.com/Neo23x0/signature-base/master/iocs/"  # DRL 1.1 (attribution)

LINE_DOMAIN = re.compile(r"^(?:0\.0\.0\.0\s+|127\.0\.0\.1\s+|\|\||\*\.)?([a-z0-9.-]+)\^?\s*(?:#.*)?$")


def _domains_from_text(text, ib):
    out = []
    for line in text.splitlines():
        line = line.strip().lower()
        if not line or line[0] in "#!;[":
            continue
        m = LINE_DOMAIN.match(line)
        if m and ib.DOMAIN_RX.match(m.group(1)):
            out.append(m.group(1).rstrip("."))
    return out


def shared_host_ok(d, ib):
    """Like blockable(), but a NEVER_BLOCK platform only protects its own names, not customer sites on it
    (evil.pages.dev, phish.web.app) - those are separate sites under the Public Suffix List."""
    reg = ib.registrable(d)
    for n in ib.NEVER_BLOCK:
        if d == n or (d.endswith("." + n) and len(reg) <= len(n)):
            return False
    return not ib.known_good_domain(d)


def _put(table, d, cat, fam=""):
    old = table.get(d)
    if old is None:
        table[d] = (cat, fam)
    else:
        table[d] = (cat if PRIORITY[cat] > PRIORITY[old[0]] else old[0], old[1] or fam)


def build_domains(ib, extra):
    """extra: list of (domain, category, family) from feeds the main build already fetched (URLhaus, ThreatFox, ...)."""
    table, stats = {}, {}
    for key, url, cat, _lic in DOMAIN_SOURCES:
        try:
            ds = _domains_from_text(ib._get(url, 300).decode("utf-8", "replace"), ib)
        except Exception as e:
            print(f"big feed {key} failed: {e}")
            continue
        for d in ds:
            _put(table, d, cat)
        stats[key] = len(ds)
    try:
        confirmed = set(_domains_from_text(ib._get(HAGEZI_MEDIUM, 300).decode("utf-8", "replace"), ib))
    except Exception as e:
        print("HaGeZi medium failed:", e)
        confirmed = set()
    for d, cat, fam in extra:
        d = (d or "").strip().lower().rstrip(".")
        if ib.DOMAIN_RX.match(d):
            _put(table, d, cat, fam)
    stats["from-main-feeds"] = len(extra)
    sig = _sigbase_c2(ib)
    for d, fam in sig["domains"]:
        _put(table, d, "c", fam)
    stats["signature-base-c2"] = len(sig["domains"])

    kept, dropped = [], 0
    for d, (cat, fam) in table.items():
        if not shared_host_ok(d, ib):
            dropped += 1
            continue
        if cat == "t" and d in confirmed:
            cat = "m"  # in HaGeZi's curated medium set: treat as confirmed malicious
        kept.append((d, cat, fam))
    kept.sort()
    kept = kept[:MAX_DOMAINS]
    print(f"Big domain list: {len(kept):,} domains (dropped {dropped:,} known-good/shared) from {stats}")
    lines = ["# Kovert Intel big domain list - domain<TAB>category[<TAB>family]; c=C2 r=ransomware m=malware p=phishing s=scam t=threat-intel",
             "# Sources: HaGeZi TIF (GPL-3.0), Phishing.Database (MIT), jarelllama Scam-Blocklist (GPL-3.0), Neo23x0 signature-base (DRL 1.1),",
             "# abuse.ch URLhaus/ThreatFox (CC0), Infoblox Threat Intel (CC BY 4.0), discord-phishing-links (MIT). Known-good removed (MISP warninglists, CC0)."]
    lines += [f"{d}\t{c}\t{f}" if f else f"{d}\t{c}" for d, c, f in kept]
    return "\n".join(lines) + "\n", len(kept), stats


def _sigbase_c2(ib):
    """signature-base c2-iocs.txt: 'ioc;comment' lines grouped under '# family' headers."""
    out = {"domains": [], "ips": []}
    try:
        text = ib._get(SIGBASE + "c2-iocs.txt", 120).decode("utf-8", "replace")
    except Exception as e:
        print("signature-base c2 failed:", e)
        return out
    fam = ""
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        if line.startswith("#"):
            fam = line.lstrip("# ").strip()[:60]
            continue
        ioc, _, comment = line.partition(";")
        ioc = ioc.strip().lower()
        name = (comment.strip() or fam)[:60]
        if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", ioc):
            out["ips"].append((ioc, name))
        elif ib.DOMAIN_RX.match(ioc):
            out["domains"].append((ioc, name))
    return out


def _public_v4(ip):
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return a.version == 4 and a.is_global and not a.is_multicast


def build_ips(ib, extra):
    """extra: list of (ip, category, family) - e.g. Feodo/ThreatFox C2 servers already in network.json."""
    table, stats = {}, {}
    for key, url, cat, _lic in IP_SOURCES:
        try:
            n = 0
            for line in ib._get(url, 300).decode("utf-8", "replace").splitlines():
                ip = line.strip().split("#")[0].strip()
                if _public_v4(ip):
                    table.setdefault(ip, (cat, ""))
                    n += 1
            stats[key] = n
        except Exception as e:
            print(f"big feed {key} failed: {e}")
    try:
        n = 0
        for line in ib._get(IPSUM, 300).decode("utf-8", "replace").splitlines():
            if line.startswith("#"):
                continue
            parts = line.split()
            if len(parts) == 2 and parts[1].isdigit() and int(parts[1]) >= IPSUM_MIN_LISTS and _public_v4(parts[0]):
                old = table.get(parts[0])
                table[parts[0]] = (old[0] if old else "t", f"{parts[1]} lists")
                n += 1
        stats["ipsum"] = n
    except Exception as e:
        print("IPsum failed:", e)
    sig = _sigbase_c2(ib)
    for ip, fam in sig["ips"]:
        if _public_v4(ip):
            table[ip] = ("c", fam)
    for ip, cat, fam in extra:
        if _public_v4(ip):
            table[ip] = (cat, fam)
    stats["signature-base-c2"] = len(sig["ips"])
    kept = sorted(((ip, c, f) for ip, (c, f) in table.items() if not ib.known_good_ip(ip)),
                  key=lambda x: ipaddress.ip_address(x[0]))
    print(f"Big IP list: {len(kept):,} addresses from {stats}")
    lines = ["# Kovert Intel big IP list - ip<TAB>category<TAB>detail; c=C2 t=threat-intel (detail = family or how many lists)",
             "# Sources: HaGeZi TIF (GPL-3.0), IPsum by stamparm (Unlicense, >=3 lists), Neo23x0 signature-base (DRL 1.1), abuse.ch Feodo/ThreatFox (CC0)."]
    lines += [f"{ip}\t{c}\t{f}" for ip, c, f in kept]
    return "\n".join(lines) + "\n", len(kept), stats


def _previous_asset(name):
    """Last published copy of a big file (so the hash list keeps growing across runs)."""
    try:
        man = json.load(open(MANIFEST))
        url = next(f["url"] for f in man.get("files", []) if f["path"] == "big/" + name)
        req = urllib.request.Request(url, headers={"User-Agent": "KovertIntel"})
        with urllib.request.urlopen(req, timeout=300) as r:
            return r.read()
    except Exception:
        return None


def build_hashes(ib, recent, key):
    """recent: SHA-256 strings collected this run (MalwareBazaar 48-hour export, ThreatFox, signature-base)."""
    prefixes = set()
    prev = _previous_asset("hashes.bin.gz")
    if prev:
        raw = gzip.decompress(prev)
        prefixes.update(struct.unpack(f">{len(raw) // 8}Q", raw[: len(raw) // 8 * 8]))
        print(f"Big hash list: {len(prefixes):,} hashes carried over")
    # MalwareBazaar full dump: every sample's SHA-256 (about a million). abuse.ch has moved these exports more than once,
    # so try the known locations and say in the log which one answered.
    if key:
        base = "https://mb-api.abuse.ch/v2/files/exports/" + key
        tries = [(base + "/full_sha256.zip", {}), (base + "/full.zip", {}), (base + "/sha256_full.zip", {}),
                 (base + "/full.csv.zip", {}), (base + "/full_sha256.txt.zip", {}),
                 ("https://bazaar.abuse.ch/export/txt/sha256/full/", {"Auth-Key": key}),
                 ("https://bazaar.abuse.ch/export/csv/full/", {"Auth-Key": key})]
        for url, extra in tries:
            shown = url.replace(key, "<key>")
            try:
                req = urllib.request.Request(url, headers={"User-Agent": "KovertIntel", **extra})
                with urllib.request.urlopen(req, timeout=900) as r:
                    data = r.read()
                n0 = len(prefixes)
                if data[:2] == b"PK":
                    with zipfile.ZipFile(io.BytesIO(data)) as z:
                        texts = [z.open(m).read() for m in z.namelist()]
                else:
                    texts = [data]
                for t in texts:
                    for m in re.finditer(rb"\b([A-Fa-f0-9]{64})\b", t):
                        prefixes.add(int(m.group(1)[:16], 16))
                added = len(prefixes) - n0
                print(f"MalwareBazaar full dump ({shown}): {len(data):,} bytes, +{added:,} hashes")
                if added > 1000:
                    break
            except Exception as e:
                print(f"MalwareBazaar full dump {shown} not available: {e}")
    named = {}
    try:
        for line in ib._get(SIGBASE + "hash-iocs.txt", 120).decode("utf-8", "replace").splitlines():
            h, _, name = line.partition(";")
            h = h.strip()
            if ib.HASH_RX.match(h):
                named[h.upper()] = name.strip()[:80] or "signature-base"
    except Exception as e:
        print("signature-base hashes failed:", e)
    for h in list(recent) + list(named):
        if ib.HASH_RX.match(h or ""):
            prefixes.add(int(h[:16], 16))
    arr = sorted(prefixes)[-MAX_HASHES:]
    blob = struct.pack(f">{len(arr)}Q", *arr)
    named_txt = "# SHA-256<TAB>name - Neo23x0 signature-base hash IOCs (DRL 1.1)\n" + "".join(f"{h}\t{n}\n" for h, n in sorted(named.items()))
    print(f"Big hash list: {len(arr):,} hashes ({len(named):,} named)")
    return blob, len(arr), named_txt, len(named)


def _write_gz(path, data):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    if isinstance(data, str):
        data = data.encode("utf-8")
    with gzip.GzipFile(path, "wb", mtime=0, compresslevel=9) as g:
        g.write(data)
    return hashlib.sha256(open(path, "rb").read()).hexdigest()


def asset_name(path, sha):
    base = os.path.basename(path)
    stem, ext = base.split(".", 1)
    return f"{stem}-{sha[:12]}.{ext}"


def build_big(ib, extra_domains, extra_ips, recent_hashes, key):
    files = []
    text, n, _ = build_domains(ib, extra_domains)
    files.append(("big/domains.txt.gz", _write_gz(os.path.join(BIG, "domains.txt.gz"), text), n))
    text, n, _ = build_ips(ib, extra_ips)
    files.append(("big/ips.txt.gz", _write_gz(os.path.join(BIG, "ips.txt.gz"), text), n))
    blob, n, named, nn = build_hashes(ib, recent_hashes, key)
    files.append(("big/hashes.bin.gz", _write_gz(os.path.join(BIG, "hashes.bin.gz"), blob), n))
    files.append(("big/hashes-named.txt.gz", _write_gz(os.path.join(BIG, "hashes-named.txt.gz"), named), nn))
    manifest = {
        "release": RELEASE_TAG,
        "built": dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z"),
        "files": [{"path": p, "sha256": sha, "items": items,
                   "url": f"https://github.com/{REPO}/releases/download/{RELEASE_TAG}/{asset_name(p, sha)}"}
                  for p, sha, items in files],
    }
    json.dump(manifest, open(MANIFEST, "w"), indent=1)
    return manifest


def due(hours=20):
    """Big feeds are rebuilt about once a day (each user downloads ~20 MB when they change)."""
    try:
        built = json.load(open(MANIFEST))["built"]
        return dt.datetime.now(dt.timezone.utc) - dt.datetime.fromisoformat(built.replace("Z", "+00:00")) > dt.timedelta(hours=hours)
    except Exception:
        return True
