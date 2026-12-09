#!/usr/bin/env python3
"""
YARA Forge rules -> Kovert Shield's built-in YARA engine (intel/build/yara.json).

The app ships a pure C# YARA subset (src/KovertShield/Core/Scanning/YaraLite.cs): text/hex/regex strings with
ascii/wide/nocase/fullword, and conditions built from and/or/not, comparisons and arithmetic, filesize, uintN()/intN(),
$a / #a / @a[i] / "$a at" / "$a in", and "N|any|all|none of (set)". Rules that need anything else (modules such as
pe/hash/dotnet, xor/base64 strings, for-loops) are left out and counted, never approximated.

Only rules whose source repository has a licence we can redistribute are converted (licence per repo below);
YARA Forge marks the rest "N/A" and they are skipped. Each shipped rule keeps its author, reference and licence.
"""
import json
import math
import os
import re
import sys
import urllib.request
import zipfile
import io

FORGE_TAGS = "https://github.com/YARAHQ/yara-forge"
# ReversingLabs YARA rules (MIT): family-specific rules, mostly ransomware. Their certificate blocklist needs the "pe"
# module's signature table, so it ships separately as certs.json (see cert_blocklist below).
RL_REPO = "https://github.com/reversinglabs/reversinglabs-yara-rules"
RL_ZIP = RL_REPO + "/archive/refs/heads/develop.zip"
RL_LICENCE_URL = RL_REPO + "/blob/develop/LICENSE"
FORGE_ASSET = "https://github.com/YARAHQ/yara-forge/releases/download/{tag}/yara-forge-rules-core.zip"

# Repository licences, checked against each repo's LICENSE file (2026-12-03). GPL is fine: Kovert Shield is GPL-3.0.
REPO_LICENCES = {
    "Neo23x0/signature-base": "DRL-1.1",
    "SEKOIA-IO/Community": "DRL-1.1",
    "ditekshen/detection": "BSD-2-Clause",
    "mandiant/red_team_tool_countermeasures": "BSD-2-Clause",
    "volexity/threat-intel": "BSD-2-Clause",
    "kevoreilly/CAPEv2": "GPL-3.0",
    "chronicle/GCTI": "Apache-2.0",
    "eset/malware-ioc": "BSD-2-Clause",
    "advanced-threat-research/Yara-Rules": "Apache-2.0",
    "WithSecureLabs/iocs": "BSD-2-Clause",
    "elceef/yara-rulz": "MIT",
    "cod3nym/detection-rules": "DRL-1.1",
    "craiu/yararules": "GPL-3.0",
    "telekom-security/malware_analysis": "MIT",
    "dr4k0nia/yara-rules": "DRL-1.1",
    "reversinglabs/reversinglabs-yara-rules": "MIT",
    "synacktiv/synacktiv-rules": "DRL-1.1",
}
NON_WINDOWS_MAGIC = {0x464C457F, 0xFEEDFACE, 0xFEEDFACF, 0xCEFAEDFE, 0xCFFAEDFE, 0xBEBAFECA, 0xCAFEBABE}


class Unsupported(Exception):
    pass


def repo_of(url):
    m = re.match(r"https://github\.com/([^/]+/[^/]+?)/+blob/", url or "")
    return m.group(1) if m else None


def number(tok):
    t = tok.upper()
    mult = 1
    if t.endswith("KB"):
        mult, t = 1024, t[:-2]
    elif t.endswith("MB"):
        mult, t = 1024 * 1024, t[:-2]
    try:
        return int(t, 16) * mult if t.startswith("0X") else int(t, 8) * mult if t.startswith("0O") else int(t) * mult
    except ValueError:
        try:
            return float(t) * mult
        except ValueError:
            raise Unsupported(f"number {tok}")


class CondParser:
    """Recursive descent over plyara's condition_terms -> compact JSON AST."""

    def __init__(self, terms, names):
        self.t = terms
        self.i = 0
        self.names = names  # ordered list of string identifiers ("$a", ...)

    def peek(self, k=0):
        return self.t[self.i + k] if self.i + k < len(self.t) else None

    def take(self, want=None):
        tok = self.peek()
        if tok is None or (want is not None and tok != want):
            raise Unsupported(f"expected {want} got {tok}")
        self.i += 1
        return tok

    def parse(self):
        e = self.or_()
        if self.peek() is not None:
            raise Unsupported(f"trailing {self.peek()}")
        return e

    def or_(self):
        e = self.and_()
        while self.peek() == "or":
            self.take()
            e = ["or", e, self.and_()]
        return e

    def and_(self):
        e = self.not_()
        while self.peek() == "and":
            self.take()
            e = ["and", e, self.not_()]
        return e

    def not_(self):
        if self.peek() == "not":
            self.take()
            return ["not", self.not_()]
        return self.rel()

    RELOPS = ("==", "!=", "<", "<=", ">", ">=")

    def rel(self):
        e = self.bor()
        if self.peek() in self.RELOPS:
            op = self.take()
            e = ["cmp", op, e, self.bor()]
        if self.peek() in ("contains", "icontains", "matches", "startswith", "endswith", "iequals"):
            raise Unsupported("string operators")
        return e

    def _binary(self, nxt, ops):
        e = nxt()
        while self.peek() in ops:
            op = self.take()
            e = ["ar", op, e, nxt()]
        return e

    def bor(self):
        return self._binary(self.bxor, ("|",))

    def bxor(self):
        return self._binary(self.band, ("^",))

    def band(self):
        return self._binary(self.shift, ("&",))

    def shift(self):
        return self._binary(self.add, ("<<", ">>"))

    def add(self):
        return self._binary(self.mul, ("+", "-"))

    def mul(self):
        return self._binary(self.unary, ("*", "\\", "%"))

    def unary(self):
        if self.peek() == "-":
            self.take()
            return ["ar", "-", ["n", 0], self.unary()]
        if self.peek() == "~":
            self.take()
            return ["ar", "~", ["n", 0], self.unary()]
        return self.primary()

    def str_index(self, name):
        key = "$" + name[1:]
        if key not in self.names:
            raise Unsupported(f"unknown string {name}")
        return self.names.index(key)

    def string_set(self):
        tok = self.take()
        if tok == "them":
            return list(range(len(self.names)))
        if tok != "(":
            raise Unsupported("set")
        out = []
        while True:
            it = self.take()
            if it.startswith("$"):
                if it.endswith("*"):
                    pre = it[:-1]
                    out += [k for k, n in enumerate(self.names) if n.startswith(pre)]
                else:
                    out.append(self.str_index(it))
            else:
                raise Unsupported(f"set item {it}")
            sep = self.take()
            if sep == ")":
                break
            if sep != ",":
                raise Unsupported("set sep")
        if not out:
            raise Unsupported("empty set")
        return sorted(set(out))

    def range_(self):
        self.take("(")
        lo = self.or_()
        self.take("..")
        hi = self.or_()
        self.take(")")
        return lo, hi

    def quantified(self, q):
        self.take("of")
        if self.peek() not in ("them", "("):
            raise Unsupported("of non-string set")
        idx = self.string_set()
        if q == "all":
            k = len(idx)
        elif q == "any":
            k = 1
        elif q == "none":
            k = 0
        elif isinstance(q, str) and q.endswith("%"):
            k = max(1, math.ceil(len(idx) * int(q[:-1]) / 100))
        else:
            k = int(q)
        node = ["of", k, idx]
        if self.peek() == "in":
            self.take()
            lo, hi = self.range_()
            node = ["ofin", k, idx, lo, hi]
        elif self.peek() == "at":
            raise Unsupported("of ... at")
        if q == "none":
            return ["not", ["of", 1, idx]] if node[0] == "of" else ["not", ["ofin", 1, idx, node[3], node[4]]]
        return node

    def primary(self):
        tok = self.take()
        if tok == "(":
            e = self.or_()
            self.take(")")
            return e
        if tok in ("true", "false"):
            return ["n", 1 if tok == "true" else 0]
        if tok == "filesize":
            return ["fs"]
        if tok == "pe.entry_point":
            return ["ep"]  # file offset of the entry point; the only "pe" module value the engine has
        m = re.fullmatch(r"(u?int)(8|16|32)(be)?", tok)
        if m:
            self.take("(")
            off = self.or_()
            self.take(")")
            return ["u", int(m.group(2)), m.group(1) == "int", bool(m.group(3)), off]
        if tok in ("all", "any", "none"):
            return self.quantified(tok)
        if re.fullmatch(r"\d+", tok) and self.peek() == "%" and self.peek(1) == "of":
            self.take("%")
            return self.quantified(tok + "%")
        if re.fullmatch(r"(0x[0-9a-fA-F]+|\d+(KB|MB)?|0o[0-7]+|\d+\.\d+)", tok):
            if self.peek() == "of":
                return self.quantified(tok)
            return ["n", number(tok)]
        if tok.startswith("$") and not tok.endswith("*"):
            if tok == "$":
                raise Unsupported("anonymous $ (for-loop)")
            idx = self.str_index(tok)
            if self.peek() == "at":
                self.take()
                return ["at", idx, self.bor()]  # "$a at @b[1] + 16": the offset is a full arithmetic expression
            if self.peek() == "in":
                self.take()
                lo, hi = self.range_()
                return ["in", idx, lo, hi]
            return ["s", idx]
        if tok.startswith("#"):
            idx = self.str_index(tok)
            if self.peek() == "in":
                self.take()
                lo, hi = self.range_()
                return ["cntin", idx, lo, hi]
            return ["cnt", idx]
        if tok.startswith("@"):
            idx = self.str_index(tok)
            nth = ["n", 1]
            if self.peek() == "[":
                self.take()
                nth = self.or_()
                self.take("]")
            return ["off", idx, nth]
        raise Unsupported(f"token {tok}")


COMMON_BYTES = {0x00, 0xFF, 0x20, 0xCC, 0x90, 0x0A, 0x0D, 0x01}


def atom_quality(b):
    """Roughly YARA's atom quality: rare bytes and variety score high; 00/FF/CC/90 and repeats score low."""
    q = sum(4 if x in COMMON_BYTES else 12 if 0x41 <= (x | 0x20) <= 0x7A else 18 for x in b)
    uniq = len(set(b))
    if uniq == 1:
        return q // 6
    return q + 6 * uniq


HEX_TOKEN = re.compile(r"\[\s*(\d*)\s*(-?)\s*(\d*)\s*\]|[0-9A-Fa-f?~]{2}|[()|]")


def hex_to_parts(value):
    """Hex string -> (regex for Latin-1 text, atoms[(bytes, min_prefix, max_prefix)], min_len, max_len)."""
    body = value.strip()[1:-1]
    body = re.sub(r"//[^\n]*", "", body)
    toks = HEX_TOKEN.findall(body) and [m.group(0) for m in HEX_TOKEN.finditer(body)]
    if not toks:
        raise Unsupported("empty hex")
    rx, run, atoms = [], [], []
    pos_min = pos_max = 0  # bytes consumed so far (min/max) outside groups
    depth = 0
    best = None

    def flush():
        nonlocal best
        if run and depth == 0:
            b = bytes(run)
            base_min, base_max = pos_min - len(b), pos_max - len(b)
            for w in range(len(b)):  # best window of up to 16 bytes inside this literal run
                win = b[w:w + 16]
                if len(win) < 2:
                    continue
                q = atom_quality(win)
                if best is None or q > best[3]:
                    best = (win, base_min + w, base_max + w, q)
        run.clear()

    for t in toks:
        if t == "(":
            flush()
            depth += 1
            rx.append("(?:")
            if depth > 1:
                raise Unsupported("nested hex group")
            group_lens = [0]
            continue
        if t == "|":
            if depth == 0:
                raise Unsupported("hex alternation outside group")
            rx.append("|")
            group_lens.append(0)
            continue
        if t == ")":
            depth -= 1
            rx.append(")")
            pos_min += min(group_lens)
            pos_max += max(group_lens)
            continue
        if t.startswith("["):
            flush()
            m = re.fullmatch(r"\[\s*(\d*)\s*(-?)\s*(\d*)\s*\]", t)
            lo = int(m.group(1) or 0)
            if m.group(2):
                if not m.group(3):
                    raise Unsupported("unbounded hex jump")
                hi = int(m.group(3))
            else:
                hi = lo
            if hi > 4096:
                raise Unsupported("huge hex jump")
            rx.append(f"[\\x00-\\xff]{{{lo},{hi}}}")
            if depth:
                raise Unsupported("jump in group")
            pos_min += lo
            pos_max += hi
            continue
        if "~" in t:
            raise Unsupported("hex not-operator")
        hi_n, lo_n = t[0], t[1]
        if t == "??":
            flush()
            rx.append("[\\x00-\\xff]")
        elif "?" in t:
            flush()
            vals = [int(f"{a}{b}", 16) for a in ("0123456789ABCDEF" if hi_n == "?" else hi_n.upper())
                    for b in ("0123456789ABCDEF" if lo_n == "?" else lo_n.upper())]
            rx.append("[" + "".join(f"\\x{v:02x}" for v in vals) + "]")
        else:
            v = int(t, 16)
            rx.append(f"\\x{v:02x}")
            if depth == 0:
                run.append(v)
        if depth:
            group_lens[-1] += 1
        else:
            pos_min += 1
            pos_max += 1
    flush()
    if best is None or len(best[0]) < 2 or best[3] < 10:
        raise Unsupported("hex string without a selective literal")
    return "".join(rx), [best[:3]], pos_min, pos_max


def regex_atom(pattern):
    """Longest literal run in a YARA regex that every match must contain (conservative)."""
    best, cur, i, depth = "", "", 0, 0
    alt_top = False
    while i < len(pattern):
        c = pattern[i]
        nxt = pattern[i + 1] if i + 1 < len(pattern) else ""
        if c == "\\" and nxt:
            lit = {"n": "\n", "r": "\r", "t": "\t"}.get(nxt, nxt if not nxt.isalnum() else None)
            if nxt == "x" and re.match(r"[0-9a-fA-F]{2}", pattern[i + 2:i + 4]):
                lit = chr(int(pattern[i + 2:i + 4], 16))
                i += 2
            i += 2
            q = pattern[i] if i < len(pattern) else ""
            if lit is None or q in "?*" or q == "{":
                cur = ""
            elif depth == 0:
                cur += lit
                if q == "+":
                    best, cur = max(best, cur, key=len), ""
            continue
        if c in "([":
            if depth == 0:
                best, cur = max(best, cur, key=len), ""
            if c == "[":
                j = pattern.find("]", i + 2)
                i = j + 1 if j > 0 else len(pattern)
                if i < len(pattern) and pattern[i] in "?*{+":
                    pass
                continue
            depth += 1
            i += 1
            continue
        if c == ")":
            depth -= 1
            i += 1
            continue
        if c == "|":
            if depth == 0:
                alt_top = True
            i += 1
            continue
        if c in ".^$":
            if depth == 0:
                best, cur = max(best, cur, key=len), ""
            i += 1
            continue
        if c in "?*+{":
            if c in "?*" or c == "{":
                cur = cur[:-1]
            if c == "{":
                j = pattern.find("}", i)
                i = j + 1 if j > 0 else len(pattern)
                best, cur = max(best, cur, key=len), ""
                continue
            best, cur = max(best, cur, key=len), ""
            i += 1
            continue
        if depth == 0:
            cur += c
        i += 1
    best = max(best, cur, key=len)
    if alt_top:
        return ""
    return best


def convert_string(s):
    mods = set(s.get("modifiers") or [])
    bad = {m for m in mods if m.startswith("xor") or m.startswith("base64") or m == "private"}
    if bad:
        raise Unsupported("modifier " + ",".join(sorted(bad)))
    wide, ascii_ = "wide" in mods, "ascii" in mods or "wide" not in mods
    t = s.get("type")
    if t == "text":
        v = s["value"]
        try:
            v = v.encode("latin-1", "backslashreplace").decode("unicode_escape").encode("latin-1").decode("latin-1")
        except Exception:
            raise Unsupported("text escape")
        if len(v) < 2:
            raise Unsupported("1-char text")
        return {"t": "s", "v": v, "w": wide, "a": ascii_, "i": "nocase" in mods, "f": "fullword" in mods}
    if t == "byte":
        rx, atoms, mn, mx = hex_to_parts(s["value"])
        b, pmin, pmax = atoms[0]
        return {"t": "h", "rx": rx, "atom": b.hex(), "pmin": pmin, "pmax": pmax, "min": mn, "max": mx}
    if t == "regex":
        if wide:
            raise Unsupported("wide regex")
        raw = s["value"]
        m = re.fullmatch(r"/(.*)/([is]*)", raw, re.S)
        if not m:
            raise Unsupported("regex form")
        pat, flags = m.group(1), m.group(2)
        atom = regex_atom(pat)
        if len(atom) < 3:
            raise Unsupported("regex without 3-char literal")
        if re.search(r"\\[pPkKgG]|\(\?<?[=!]|\(\?P", pat):
            raise Unsupported("regex feature")
        return {"t": "r", "rx": pat, "atom": atom, "i": "i" in flags or "nocase" in mods, "dot": "s" in flags,
                "f": "fullword" in mods}
    raise Unsupported(f"string type {t}")


UNDEF = object()


def zero_eval(n):
    """Abstract value of a condition when no string matched: an int, None (depends on the file) or UNDEF.
    A rule whose condition is 0 here can be skipped for files where none of its strings occur."""
    op = n[0]
    if op == "n":
        return int(n[1])
    if op in ("fs", "u"):
        return None
    if op in ("s", "cnt", "cntin", "at", "in"):
        return 0
    if op == "off":
        return UNDEF
    if op in ("of", "ofin"):
        return 1 if n[1] == 0 else 0
    truth = lambda v: None if v is None else (0 if v is UNDEF or v == 0 else 1)
    if op == "not":
        v = truth(zero_eval(n[1]))
        return None if v is None else 1 - v
    if op in ("and", "or"):
        a, b = truth(zero_eval(n[1])), truth(zero_eval(n[2]))
        if op == "and":
            return 0 if 0 in (a, b) else (1 if a == b == 1 else None)
        return 1 if 1 in (a, b) else (0 if a == b == 0 else None)
    if op in ("cmp", "ar"):
        a, b = zero_eval(n[2]), zero_eval(n[3])
        if a is UNDEF or b is UNDEF:
            return 0 if op == "cmp" else UNDEF
        if a is None or b is None:
            return None
        try:
            return int(eval(f"{a} {n[1]} {b}".replace("\\", "//"))) if op == "cmp" else None
        except Exception:
            return None
    return None


def meta_dict(r):
    out = {}
    for m in r.get("metadata", []):
        for k, v in m.items():
            out.setdefault(k, v)
    return out


def non_windows(terms):
    text = " ".join(terms)
    for magic in NON_WINDOWS_MAGIC:
        if re.search(rf"uint32(be)?\s*\(\s*0\s*\)\s*==\s*0x0*{magic:x}\b", text, re.I) and " or " not in text.split(f"{magic:x}")[0][-40:]:
            return True
    return False


def uses_only_entry_point(terms):
    """True when a rule's only "pe" module use is pe.entry_point, which the engine supports."""
    return all(not t.startswith("pe.") or t == "pe.entry_point" for t in terms)


def convert(rules):
    out, skipped, reasons = [], 0, {}
    for r in rules:
        meta = meta_dict(r)
        repo = repo_of(meta.get("license_url") or "")
        lic = REPO_LICENCES.get(repo)
        if lic is None:
            reasons["no redistributable licence"] = reasons.get("no redistributable licence", 0) + 1
            skipped += 1
            continue
        try:
            if "private" in (r.get("scopes") or []):
                raise Unsupported("private rule")
            imports = [m for m in (r.get("imports") or [])
                       if not (m == "pe" and uses_only_entry_point(r.get("condition_terms") or []))]
            if imports:
                raise Unsupported("module " + ",".join(imports))
            if non_windows(r.get("condition_terms", [])):
                raise Unsupported("non-Windows file format")
            strings = r.get("strings") or []
            # anonymous strings ("$ = ...") can only be used through "them"/"any of them": give them private names
            names = [s["name"] if s["name"] != "$" else f"$__anon{k}" for k, s in enumerate(strings)]
            conv = [convert_string(s) for s in strings]
            cond = CondParser(r.get("condition_terms") or [], names).parse()
        except Unsupported as e:
            key = re.sub(r"[\d$#@][\w*]*", "", str(e)).strip()[:40]
            reasons[key] = reasons.get(key, 0) + 1
            skipped += 1
            continue
        score = meta.get("score")
        try:
            score = int(score)
        except (TypeError, ValueError):
            # ReversingLabs rules target code unique to one family ("tc_detection_factor" 5 = highest confidence)
            factor = str(meta.get("tc_detection_factor", ""))
            score = {"5": 85, "4": 75, "3": 65}.get(factor, 70)
        out.append({
            "name": r["rule_name"],
            "desc": str(meta.get("description", ""))[:300],
            "author": str(meta.get("author", ""))[:120],
            "ref": str(meta.get("reference", ""))[:200],
            "src": str(meta.get("source_url", ""))[:300],
            "lic": lic,
            "score": score,
            "strings": conv,
            "cond": cond,
            "z": zero_eval(cond) not in (0, UNDEF),  # may fire with no string matches: always evaluate
        })
    return out, skipped, reasons


def latest_tag():
    import subprocess
    tags = subprocess.check_output(["git", "ls-remote", "--tags", FORGE_TAGS], text=True).split()
    nums = sorted(t.rsplit("/", 1)[1] for t in tags if re.search(r"refs/tags/\d{8}$", t))
    return nums[-1]


def rl_files(rl_dir=None):
    """(path-in-repo, text) for every ReversingLabs rule file, from a local clone or the GitHub zip."""
    if rl_dir:
        import glob
        for f in sorted(glob.glob(os.path.join(rl_dir, "yara", "*", "*.yara"))):
            yield os.path.relpath(f, rl_dir).replace(os.sep, "/"), open(f, encoding="utf-8", errors="replace").read()
        return
    req = urllib.request.Request(RL_ZIP, headers={"User-Agent": "KovertIntel"})
    with urllib.request.urlopen(req, timeout=300) as resp:
        z = zipfile.ZipFile(io.BytesIO(resp.read()))
    for n in sorted(z.namelist()):
        parts = n.split("/", 1)
        if len(parts) == 2 and parts[1].startswith("yara/") and n.endswith(".yara"):
            yield parts[1], z.read(n).decode("utf-8", "replace")


def rl_rules(rl_dir=None):
    """ReversingLabs rules ready for convert() (certificate blocklist excluded), plus the blocklist text."""
    import plyara
    rules, certs = [], ""
    for rel, text in rl_files(rl_dir):
        if rel.startswith("yara/certificate/"):
            certs += text + "\n"
            continue
        for r in plyara.Plyara().parse_string(text):
            md = r.setdefault("metadata", [])
            md.append({"license_url": RL_LICENCE_URL})
            md.append({"source_url": f"{RL_REPO}/blob/develop/{rel}"})
            rules.append(r)
    return rules, certs


def yara_text(s):
    """A YARA string literal's value: \\xNN escapes are UTF-8 bytes (Chinese company names), \\" and \\\\ are literal."""
    out = bytearray()
    i = 0
    while i < len(s):
        if s[i] == "\\" and i + 1 < len(s):
            if s[i + 1] == "x" and i + 3 < len(s):
                out.append(int(s[i + 2:i + 4], 16))
                i += 4
                continue
            out += {"n": b"\n", "t": b"\t"}.get(s[i + 1], s[i + 1].encode())
            i += 2
            continue
        out += s[i].encode()
        i += 1
    return out.decode("utf-8", "replace")


def cert_blocklist(text):
    """
    ReversingLabs' certificate blocklist: code-signing certificates that were stolen, leaked or bought to sign malware.
    Each rule pins a serial number (plus part of the subject, and a validity date): these become plain records the app
    checks against a file's signer certificate.
    """
    out = []
    for m in re.finditer(r"rule\s+(\w+)\s*\{(.*?)\n\}", text, re.S):
        body = m.group(2)
        desc = re.search(r'description\s*=\s*"([^"]*)"', body)
        serial = re.search(r'\.serial\s*==\s*"([0-9a-fA-F:]+)"', body)
        subject = re.search(r'\.subject\s+contains\s+"((?:[^"\\]|\\.)*)"', body)
        if not serial:
            continue
        out.append({"s": serial.group(1).replace(":", "").lower().lstrip("0") or "0",
                    # the "pe" module prints non-ASCII subject bytes as \xNN (OpenSSL style), so a second pass decodes them
                    "n": yara_text(yara_text(subject.group(1) if subject else ""))[:120],
                    "d": (desc.group(1) if desc else "")[:120]})
    return out


def build(out_path, source=None, rl_dir=None):
    import plyara
    if source is None:
        tag = latest_tag()
        req = urllib.request.Request(FORGE_ASSET.format(tag=tag), headers={"User-Agent": "KovertIntel"})
        with urllib.request.urlopen(req, timeout=300) as resp:
            z = zipfile.ZipFile(io.BytesIO(resp.read()))
        text = z.read(next(n for n in z.namelist() if n.endswith(".yar"))).decode("utf-8", "replace")
        version = tag
    else:
        text, version = open(source, encoding="utf-8", errors="replace").read(), os.path.basename(source)
    rules = plyara.Plyara().parse_string(text)
    try:
        rl, certs = rl_rules(rl_dir)
        rules += rl
        blocked = cert_blocklist(certs)
        if blocked:
            json.dump({"source": "ReversingLabs YARA rules certificate blocklist (MIT)", "certs": blocked},
                      open(os.path.join(os.path.dirname(out_path), "certs.json"), "w"), separators=(",", ":"))
        print(f"ReversingLabs: {len(rl)} rules, {len(blocked)} blocklisted certificates")
    except Exception as e:
        print("ReversingLabs rules not fetched:", e)
    out, skipped, reasons = convert(rules)
    seen = set()
    out = [r for r in out if not (r["name"] in seen or seen.add(r["name"]))]
    json.dump({"source": "YARA Forge core (YARAHQ) + ReversingLabs YARA rules — rules keep their authors' licences; see THIRD_PARTY_NOTICES.md",
               "version": version, "rules": out}, open(out_path, "w"), separators=(",", ":"))
    print(f"YARA: {len(out)} rules converted, {skipped} skipped:",
          ", ".join(f"{k} {v}" for k, v in sorted(reasons.items(), key=lambda kv: -kv[1])[:12]))
    return len(out)


if __name__ == "__main__":
    build(sys.argv[2] if len(sys.argv) > 2 else os.path.join(os.path.dirname(__file__), "..", "intel", "build", "yara.json"),
          sys.argv[1] if len(sys.argv) > 1 and sys.argv[1] != "-" else None)
