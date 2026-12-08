#!/usr/bin/env python3
"""
SigmaHQ Windows rules -> Kovert Shield's built-in Sigma engine (intel/build/sigma.json).

The app evaluates the rules itself (src/KovertShield/Core/Security/SigmaLite.cs):
  * live, on every process Kovert Guard sees start (process_creation rules), and
  * in the Threat Hunt scan, over recent Windows event logs (Sysmon if installed, Security 4688, PowerShell 4103/4104,
    System, Defender, Task Scheduler, ...).

Supported: field matching with contains / startswith / endswith / all / re / windash / base64offset / cidr / exists /
cased / gt-lt comparisons, wildcards (* ?), null values, keyword lists, and conditions with and / or / not /
"1 of x*" / "all of x*" / "1 of them" / "all of them". Rules with aggregations, fieldref or unknown modifiers are left
out and counted. Rules: SigmaHQ/sigma, Detection Rule License 1.1 - each rule keeps its title, author and id.
"""
import base64
import glob
import ipaddress
import json
import os
import re
import subprocess
import sys

import yaml

SIGMA_REPO = "https://github.com/SigmaHQ/sigma"
FOLDERS = ["rules/windows", "rules-emerging-threats"]
# Yamato Security's Hayabusa rules for Windows' built-in logs (Security, System, PowerShell, ...) - same Sigma syntax,
# work without Sysmon. Detection Rule License 1.1. Correlation rules (several YAML documents) are skipped.
HAYABUSA_REPO = "https://github.com/Yamato-Security/hayabusa-rules"
HAYABUSA_FOLDER = "hayabusa/builtin"
KEEP_STATUS = {"stable", "test"}
KEEP_LEVEL = {"medium", "high", "critical"}


class Unsupported(Exception):
    pass


def windash_variants(v):
    out = {v}
    for dash in ("-", "/", "–", "—", "―"):
        out.add(re.sub(r"(^|\s)-", lambda m: m.group(1) + dash, v))
    return sorted(out)


def b64offset_variants(v, wide=False):
    raw = v.encode("utf-16-le" if wide else "utf-8")
    out = []
    for i in range(3):
        enc = base64.b64encode(b"\x00" * i + raw).decode()
        start = (0, 2, 3)[i]
        end = len(enc) - ((0, 3, 2)[(len(raw) + i) % 3])
        out.append(enc[start:end])
    return out


def value_spec(v, mods):
    """One Sigma value + modifiers -> {"o": op, "v": text, "c": cased} (ops: eq, con, sw, ew, glob, re, cidr, gt, ...)."""
    cased = "cased" in mods
    if v is None:
        return {"o": "null"}
    if isinstance(v, bool):
        v = str(v).lower()
    if isinstance(v, (int, float)):
        for cmp in ("lt", "lte", "gt", "gte"):
            if cmp in mods:
                return {"o": cmp, "v": v}
        return {"o": "eq", "v": str(v), "c": True}
    v = str(v)
    if "re" in mods:
        flags = ""
        if "i" in mods:
            flags += "i"
        if "m" in mods:
            flags += "m"
        if "s" in mods:
            flags += "s"
        try:
            re.compile(v)
        except re.error:
            raise Unsupported("regex")
        return {"o": "re", "v": v, "f": flags}
    if "cidr" in mods:
        try:
            ipaddress.ip_network(v, strict=False)
        except ValueError:
            raise Unsupported("cidr")
        return {"o": "cidr", "v": v}
    op = "con" if "contains" in mods else "sw" if "startswith" in mods else "ew" if "endswith" in mods else "eq"
    # Sigma wildcards: * and ? (escaped with \)
    has_wild = bool(re.search(r"(?<!\\)[*?]", v))
    v_plain = re.sub(r"\\([*?\\])", r"\1", v)
    if has_wild:
        glob_v = v if op == "eq" else ("*" + v if op in ("con", "ew") else v) + ("*" if op in ("con", "sw") else "")
        return {"o": "glob", "v": glob_v if cased else glob_v.lower(), "c": cased}
    return {"o": op, "v": v_plain if cased else v_plain.lower(), "c": cased}


KNOWN_MODS = {"contains", "startswith", "endswith", "all", "re", "i", "m", "s", "windash", "base64offset", "base64",
              "cidr", "exists", "cased", "lt", "lte", "gt", "gte", "utf16le", "wide", "utf16"}


def field_cond(key, val):
    parts = key.split("|")
    field, mods = parts[0], set(parts[1:])
    unknown = mods - KNOWN_MODS
    if unknown:
        raise Unsupported("modifier " + ",".join(sorted(unknown)))
    if "exists" in mods:
        return {"f": field, "x": bool(val)}
    values = val if isinstance(val, list) else [val]
    expanded = []
    for v in values:
        vs = [v]
        if isinstance(v, str) and "windash" in mods:
            vs = windash_variants(v)
        if isinstance(v, str) and "base64offset" in mods:
            wide = "utf16le" in mods or "wide" in mods
            vs = [x for s in vs for x in b64offset_variants(s, wide)]
        elif isinstance(v, str) and "base64" in mods:
            vs = [base64.b64encode(s.encode("utf-16-le" if ("utf16le" in mods or "wide" in mods) else "utf-8")).decode() for s in vs]
        expanded += vs
    m = mods - {"windash", "base64offset", "base64", "utf16le", "wide", "utf16"}
    specs = [value_spec(v, m) for v in expanded]
    return {"f": field, "all": "all" in mods, "v": specs}


def search_ident(defn):
    """A detection item -> {"maps": [[field_cond...]...]} (OR of AND-maps) or {"kw": [specs]} (keywords)."""
    if isinstance(defn, dict):
        return {"maps": [[field_cond(k, v) for k, v in defn.items()]]}
    if isinstance(defn, list):
        if all(isinstance(x, dict) for x in defn):
            return {"maps": [[field_cond(k, v) for k, v in m.items()] for m in defn]}
        if all(isinstance(x, (str, int)) for x in defn):
            return {"kw": [value_spec(x, {"contains"}) for x in defn]}
    if isinstance(defn, (str, int)):
        return {"kw": [value_spec(defn, {"contains"})]}
    raise Unsupported("detection shape")


TOKEN = re.compile(r"\s*(\(|\)|\bnot\b|\band\b|\bor\b|\ball of\b|\b1 of\b|\bany of\b|[A-Za-z0-9_*.\-]+)\s*")


def parse_condition(cond, names):
    if "|" in cond:
        raise Unsupported("aggregation")
    toks = [t for t in TOKEN.findall(cond)]
    if "".join(toks).replace(" ", "") != cond.replace(" ", ""):
        raise Unsupported("condition syntax")
    pos = 0

    def peek():
        return toks[pos] if pos < len(toks) else None

    def take():
        nonlocal pos
        pos += 1
        return toks[pos - 1]

    def expand(pat):
        if pat == "them":
            return [n for n in names if not n.startswith("_")]
        rx = re.compile("^" + re.escape(pat).replace("\\*", ".*") + "$")
        got = [n for n in names if rx.match(n)]
        if not got:
            raise Unsupported("empty pattern")
        return got

    def or_():
        e = and_()
        while peek() == "or":
            take()
            e = ["or", e, and_()]
        return e

    def and_():
        e = not_()
        while peek() == "and":
            take()
            e = ["and", e, not_()]
        return e

    def not_():
        if peek() == "not":
            take()
            return ["not", not_()]
        return atom()

    def atom():
        t = take()
        if t == "(":
            e = or_()
            if take() != ")":
                raise Unsupported("paren")
            return e
        if t in ("1 of", "any of"):
            return ["any", expand(take())]
        if t == "all of":
            return ["all", expand(take())]
        if t in names:
            return ["id", t]
        raise Unsupported(f"identifier {t}")

    e = or_()
    if pos != len(toks):
        raise Unsupported("trailing")
    return e


def fields_of(det):
    out = set()
    for d in det.values():
        for m in d.get("maps", []):
            for fc in m:
                out.add(fc["f"])
    return sorted(out)


def attack_tags(tags):
    out = []
    for t in tags or []:
        m = re.fullmatch(r"attack\.(t\d{4}(?:\.\d{3})?)", str(t).lower())
        if m:
            out.append(m.group(1).upper())
    return out


def convert_file(path, source="SigmaHQ"):
    docs = [x for x in yaml.safe_load_all(open(path, encoding="utf-8")) if x is not None]
    if len(docs) != 1:
        raise Unsupported("correlation rule")
    d = docs[0]
    if not isinstance(d, dict):
        raise Unsupported("not a rule")
    ls = d.get("logsource") or {}
    if ls.get("product") != "windows":
        raise Unsupported("not windows")
    if d.get("status") not in KEEP_STATUS:
        raise Unsupported("status " + str(d.get("status")))
    if d.get("level") not in KEEP_LEVEL:
        raise Unsupported("level " + str(d.get("level")))
    det_raw = d.get("detection") or {}
    cond = det_raw.get("condition")
    if isinstance(cond, list):
        if len(cond) != 1:
            raise Unsupported("multiple conditions")
        cond = cond[0]
    if not isinstance(cond, str):
        raise Unsupported("no condition")
    det = {k: search_ident(v) for k, v in det_raw.items() if k not in ("condition", "timeframe")}
    if "timeframe" in det_raw:
        raise Unsupported("timeframe")
    ast = parse_condition(cond.strip(), list(det))
    return {
        "id": d.get("id", ""),
        "title": str(d.get("title", ""))[:200],
        "desc": str(d.get("description", "") or "").strip()[:400],
        "author": str(d.get("author", "") or "")[:200],
        "level": d.get("level"),
        "status": d.get("status"),
        "ls": {k: ls.get(k) for k in ("category", "service") if ls.get(k)},
        "attack": attack_tags(d.get("tags")),
        "fp": [str(x)[:160] for x in (d.get("falsepositives") or [])][:4],
        "fields": fields_of(det),
        "src": source,
        "det": det,
        "cond": ast,
    }


def build(out_path, repo_dir=None, hayabusa_dir=None):
    commit = ""
    if repo_dir is None:
        repo_dir = os.path.join(os.environ.get("TMPDIR", "/tmp"), "sigma-src")
        if not os.path.isdir(repo_dir):
            subprocess.run(["git", "clone", "-q", "--depth", "1", "--filter=blob:none", "--sparse", SIGMA_REPO, repo_dir], check=True)
            subprocess.run(["git", "-C", repo_dir, "sparse-checkout", "set"] + FOLDERS, check=True)
    try:
        commit = subprocess.check_output(["git", "-C", repo_dir, "rev-parse", "HEAD"], text=True).strip()
    except Exception:
        pass
    rules, skipped = [], {}
    for folder in FOLDERS:
        for path in sorted(glob.glob(os.path.join(repo_dir, folder, "**", "*.yml"), recursive=True)):
            try:
                rules.append(convert_file(path))
            except Unsupported as e:
                key = re.sub(r"\d+", "", str(e))[:40]
                skipped[key] = skipped.get(key, 0) + 1
            except Exception as e:
                skipped["parse error"] = skipped.get("parse error", 0) + 1
    hb_dir = os.path.join(os.environ.get("TMPDIR", "/tmp"), "hayabusa-src") if hayabusa_dir is None else hayabusa_dir
    try:
        if hayabusa_dir is None and not os.path.isdir(hb_dir):
            subprocess.run(["git", "clone", "-q", "--depth", "1", "--filter=blob:none", "--sparse", HAYABUSA_REPO, hb_dir], check=True)
            subprocess.run(["git", "-C", hb_dir, "sparse-checkout", "set", HAYABUSA_FOLDER], check=True)
        ids = {r["id"] for r in rules}
        n0 = len(rules)
        for path in sorted(glob.glob(os.path.join(hb_dir, HAYABUSA_FOLDER, "**", "*.yml"), recursive=True)):
            try:
                r = convert_file(path, "Hayabusa")
                if r["id"] not in ids:
                    rules.append(r)
            except Unsupported as e:
                key = "hayabusa: " + re.sub(r"\d+", "", str(e))[:30]
                skipped[key] = skipped.get(key, 0) + 1
            except Exception:
                skipped["hayabusa: parse error"] = skipped.get("hayabusa: parse error", 0) + 1
        print(f"Hayabusa built-in-log rules added: {len(rules) - n0}")
    except Exception as e:
        print("Hayabusa rules skipped:", e)
    rules.sort(key=lambda r: r["id"])
    json.dump({"source": "SigmaHQ + Yamato Security Hayabusa built-in-log rules (Detection Rule License 1.1)", "commit": commit,
               "rules": rules}, open(out_path, "w"), separators=(",", ":"))
    by_level = {}
    for r in rules:
        by_level[r["level"]] = by_level.get(r["level"], 0) + 1
    print(f"Sigma: {len(rules)} Windows rules {by_level}; skipped:",
          ", ".join(f"{k} {v}" for k, v in sorted(skipped.items(), key=lambda kv: -kv[1])[:10]))
    return len(rules)


if __name__ == "__main__":
    build(sys.argv[2] if len(sys.argv) > 2 else os.path.join(os.path.dirname(__file__), "..", "intel", "build", "sigma.json"),
          sys.argv[1] if len(sys.argv) > 1 and sys.argv[1] != "-" else None,
          sys.argv[3] if len(sys.argv) > 3 else None)
