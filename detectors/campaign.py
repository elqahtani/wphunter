"""Campaign clustering: group infected sites that share attacker infrastructure.

Input: any number of wphunter JSON reports (outside scans, `locate` reports, or both).
Sites are linked when they share a *strong* indicator:

  * a gambling/redirect destination domain,
  * an injected script host,
  * a structural fingerprint of the malicious file (same kit, different strings).

Operator brand names are reported per cluster but never link sites on their own,
because the same big brands are mentioned by unrelated campaigns.
"""
from __future__ import annotations

import json
import os
import re
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from typing import Dict, List, Set
from urllib.parse import urlparse

from detectors.judol_keywords import JUDOL_OPERATOR_BRANDS

_BRANDS = {b.lower() for b in JUDOL_OPERATOR_BRANDS}


@dataclass
class Site:
    name: str
    sources: List[str] = field(default_factory=list)
    strong: Set[str] = field(default_factory=set)   # "domain:x", "script:x", "kit:x"
    brands: Set[str] = field(default_factory=set)
    infected: bool = False


@dataclass
class Cluster:
    sites: List[str]
    shared: List[str]
    brands: List[str]


def _host(u: str) -> str:
    try:
        return urlparse(u if "://" in u else "http://" + u).netloc.lower()
    except ValueError:
        return ""


def load_site(path: str) -> Site:
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    if "findings" in data and "root" in data:               # locate report
        name = data.get("site") or os.path.basename(os.path.normpath(data["root"]))
        s = Site(name=name, sources=[path])
        for fd in data.get("findings", []):
            if fd.get("severity") in ("high", "critical"):
                s.infected = True
                for d in fd.get("iocs", []):
                    s.strong.add("domain:" + d.lower())
                if fd.get("fingerprint"):
                    s.strong.add("kit:" + fd["fingerprint"])
                for ev in fd.get("evidence", []):
                    for b in re.findall(r"[a-z0-9]+", ev.lower()):
                        if b in _BRANDS:
                            s.brands.add(b)
        return s
    j = data.get("judol", data)
    s = Site(name=_host(j.get("target_url", path)) or path, sources=[path],
             infected=bool(j.get("is_infected")))
    content = j.get("content", {})
    for l in content.get("suspicious_links", []):
        if l.get("domain"):
            s.strong.add("domain:" + l["domain"].lower())
    for sc in content.get("suspicious_scripts", []):
        h = _host(sc.split(":", 1)[1] if sc.startswith("iframe:") else sc)
        if h and "." in h and not sc.startswith("obfuscated_js"):
            s.strong.add("script:" + h)
    for p in j.get("perspectives", {}).get("findings", []):
        if p.get("kind") in ("conditional_redirect", "conditional_content", "hidden_page"):
            s.infected = True
        for d in p.get("iocs", []):
            s.strong.add("domain:" + d.lower())
    for kw in j.get("content", {}).get("gambling_keywords", {}):
        if kw.lower() in _BRANDS:
            s.brands.add(kw.lower())
    return s


def cluster(sites: List[Site], min_size: int = 2) -> List[Cluster]:
    # merge reports describing the same site
    merged: Dict[str, Site] = {}
    for s in sites:
        m = merged.setdefault(s.name, Site(name=s.name))
        m.sources += s.sources
        m.strong |= s.strong
        m.brands |= s.brands
        m.infected |= s.infected
    names = list(merged)
    parent = {n: n for n in names}

    def find(x):
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    by_ioc: Dict[str, List[str]] = defaultdict(list)
    for n, s in merged.items():
        for i in s.strong:
            by_ioc[i].append(n)
    for ioc, ns in by_ioc.items():
        for other in ns[1:]:
            a, b = find(ns[0]), find(other)
            if a != b:
                parent[b] = a
    groups: Dict[str, List[str]] = defaultdict(list)
    for n in names:
        groups[find(n)].append(n)
    out = []
    for members in groups.values():
        if len(members) < min_size:
            continue
        cnt = Counter(i for m in members for i in merged[m].strong)
        shared = sorted([i for i, c in cnt.items() if c >= 2], key=lambda i: (-cnt[i], i))
        bcnt = Counter(b for m in members for b in merged[m].brands)
        out.append(Cluster(sites=sorted(members), shared=[f"{i} ({cnt[i]} sites)" for i in shared],
                           brands=[b for b, _ in bcnt.most_common(8)]))
    out.sort(key=lambda c: -len(c.sites))
    return out


def blocklist(clusters: List[Cluster]) -> List[str]:
    doms = set()
    for c in clusters:
        for s in c.shared:
            k = s.split(" ", 1)[0]
            if k.startswith(("domain:", "script:")):
                doms.add(k.split(":", 1)[1])
    return sorted(doms)
