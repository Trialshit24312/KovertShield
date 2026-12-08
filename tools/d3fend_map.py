#!/usr/bin/env python3
"""
ATT&CK technique -> D3FEND countermeasures, inferred the way D3FEND's own matrix does it: an offensive technique and a
defensive technique are linked when they act on the same digital artifact (or the defence covers a broader artifact).
Source: d3fend/d3fend-ontology (MIT, (c) The MITRE Corporation). Build-time only; the result goes into ATT&CK notes.
"""
import collections
import os
import subprocess
import sys

D3_REPO = "https://github.com/d3fend/d3fend-ontology"
TTL_PATH = "src/ontology/d3fend-protege.ttl"


def fetch_ttl(workdir):
    dst = os.path.join(workdir, "d3fend-ontology")
    if not os.path.isdir(dst):
        subprocess.run(["git", "clone", "-q", "--depth", "1", D3_REPO, dst], check=True)
    return os.path.join(dst, TTL_PATH)


def build_map(ttl):
    import rdflib
    from rdflib.namespace import RDFS, OWL
    g = rdflib.Graph()
    g.parse(ttl, format="turtle")
    D3 = rdflib.Namespace("http://d3fend.mitre.org/ontologies/d3fend.owl#")
    label = lambda s: str(g.value(s, RDFS.label) or str(s).split("#")[-1])
    attack = {s: str(o).strip() for s, o in g.subject_objects(D3["attack-id"]) if str(o).strip().startswith("T")}
    defend = {s: str(o).strip() for s, o in g.subject_objects(D3["d3fend-id"])}

    parents = collections.defaultdict(set)
    children = collections.defaultdict(set)
    for s, o in g.subject_objects(RDFS.subClassOf):
        if isinstance(o, rdflib.URIRef):
            parents[s].add(o)
            children[o].add(s)

    def restrictions(cls, skip=("enables",)):
        out = set()
        for r in g.objects(cls, RDFS.subClassOf):
            p, v = g.value(r, OWL.onProperty), g.value(r, OWL.someValuesFrom)
            if p is not None and isinstance(v, rdflib.URIRef) and str(p).split("#")[-1] not in skip:
                out.add(v)
        return out

    def with_ancestors_restrictions(cls, depth=4):
        out, frontier, seen = set(), {cls}, set()
        for _ in range(depth):
            nxt = set()
            for c in frontier:
                if c in seen:
                    continue
                seen.add(c)
                out |= restrictions(c)
                nxt |= {p for p in parents[c] if p in attack}
            frontier = nxt
        return out

    def descendants(cls, limit=400):
        out, stack = {cls}, [cls]
        while stack and len(out) < limit:
            for ch in children[stack.pop()]:
                if ch not in out:
                    out.add(ch)
                    stack.append(ch)
        return out

    tactic_of = {}
    for s in defend:
        for r in g.objects(s, RDFS.subClassOf):
            if str(g.value(r, OWL.onProperty) or "").endswith("#enables"):
                tactic_of[s] = label(g.value(r, OWL.someValuesFrom))
    for _ in range(6):  # techniques without their own "enables" inherit the tactic from a parent technique
        for s in defend:
            if s not in tactic_of:
                for p in parents[s]:
                    if p in tactic_of:
                        tactic_of[s] = tactic_of[p]
                        break
    def_cover = {s: set().union(*(descendants(a) for a in restrictions(s))) if restrictions(s) else set() for s in defend}

    result = {}
    for s, tid in attack.items():
        arts = with_ancestors_restrictions(s)
        if not arts:  # parent techniques (e.g. T1055) are described through their sub-techniques
            arts = set().union(*(with_ancestors_restrictions(c) for c in children[s] if c in attack)) if children[s] else set()
        if not arts:
            continue
        hits = [(defend[d], label(d), tactic_of.get(d, "")) for d, cov in def_cover.items() if cov & arts]
        if hits:
            result[tid] = sorted(set(hits))
    return result


if __name__ == "__main__":
    import json
    ttl = sys.argv[1] if len(sys.argv) > 1 else fetch_ttl("/tmp")
    m = build_map(ttl)
    print(len(m), "techniques mapped;", sum(len(v) for v in m.values()), "links")
    for k in ("T1055", "T1547.001", "T1566.001", "T1003.001", "T1059.001"):
        print(k, len(m.get(k, [])), m.get(k, [])[:6])
