"""Outside view: multi-perspective cloaking detection.

Classic cloaking checkers fetch a page twice (browser UA vs Googlebot UA) and diff.
Modern judol kits defeat that in three ways:

  * they key on the *Referer* (only visitors arriving from Google get redirected),
  * they key on *device* (only mobile visitors get the gambling page),
  * they verify that a "Googlebot" request really comes from Google's IP space
    (reverse DNS / published ranges), so a spoofed UA gets the clean page.

This module requests every URL from several perspectives, attributes each
divergence to the trigger that caused it, and uses search-index evidence as
ground truth: if Google has indexed gambling content that *no* spoofable
perspective can reproduce, the site is very likely gating on real crawler IPs.
"""
from __future__ import annotations

import csv
import json
import os
import re
from dataclasses import dataclass, field, asdict
from typing import Callable, Dict, List, Optional
from urllib.parse import urljoin, urlparse, quote_plus

import requests

from detectors.locator import gambling_terms, external_domains

DESKTOP_UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
              "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")
MOBILE_UA = ("Mozilla/5.0 (Linux; Android 14; SM-A155F) AppleWebKit/537.36 "
             "(KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36")
GOOGLEBOT_UA = "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"
GOOGLEBOT_SMARTPHONE_UA = ("Mozilla/5.0 (Linux; Android 6.0.1; Nexus 5X Build/MMB29P) AppleWebKit/537.36 "
                           "(KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36 "
                           "(compatible; Googlebot/2.1; +http://www.google.com/bot.html)")
BINGBOT_UA = "Mozilla/5.0 (compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm)"


@dataclass
class Profile:
    name: str
    ua: str
    trigger: str                  # what this profile varies vs the baseline
    referer: str = ""             # "{google}" is expanded per URL
    proxy: str = ""


def default_profiles(egress: Optional[Dict[str, str]] = None) -> List[Profile]:
    p = [
        Profile("browser", DESKTOP_UA, "baseline"),
        Profile("mobile", MOBILE_UA, "device"),
        Profile("from-google", DESKTOP_UA, "referrer", referer="{google}"),
        Profile("mobile-from-google", MOBILE_UA, "device+referrer", referer="{google}"),
        Profile("googlebot", GOOGLEBOT_UA, "crawler-ua"),
        Profile("googlebot-smartphone", GOOGLEBOT_SMARTPHONE_UA, "crawler-ua"),
        Profile("bingbot", BINGBOT_UA, "crawler-ua"),
    ]
    for label, proxy in (egress or {}).items():
        p.append(Profile(f"browser@{label}", DESKTOP_UA, f"geo:{label}", proxy=proxy))
        p.append(Profile(f"mobile-from-google@{label}", MOBILE_UA, f"geo:{label}+device+referrer",
                         referer="{google}", proxy=proxy))
    return p


@dataclass
class View:
    profile: str
    url: str
    status: int = 0
    final_url: str = ""
    chain: List[str] = field(default_factory=list)
    title: str = ""
    size: int = 0
    terms: List[str] = field(default_factory=list)
    domains: List[str] = field(default_factory=list)
    meta_refresh: str = ""
    js_redirect: str = ""
    error: str = ""
    body: str = ""


@dataclass
class PerspectiveFinding:
    kind: str           # conditional_redirect | conditional_content | hidden_page | fake_bot_gate | ip_verified_cloaking
    severity: str
    url: str
    trigger: str
    profiles: List[str]
    summary: str
    evidence: List[str]
    iocs: List[str] = field(default_factory=list)


@dataclass
class SerpEvidence:
    url: str
    title: str = ""
    snippet: str = ""

    @property
    def terms(self) -> List[str]:
        return gambling_terms(" ".join([self.url, self.title, self.snippet]))


@dataclass
class PerspectiveResult:
    urls_checked: List[str] = field(default_factory=list)
    profiles: List[str] = field(default_factory=list)
    findings: List[PerspectiveFinding] = field(default_factory=list)
    matrix: Dict[str, Dict[str, dict]] = field(default_factory=dict)  # url -> profile -> summary

    def to_dict(self) -> dict:
        return {"urls_checked": self.urls_checked, "profiles": self.profiles,
                "findings": [asdict(f) for f in self.findings], "matrix": self.matrix}


RE_TITLE = re.compile(r"<title[^>]*>(.*?)</title>", re.I | re.S)
RE_META_REFRESH = re.compile(r"<meta[^>]+http-equiv=['\"]?refresh['\"]?[^>]+content=['\"][^'\"]*url=([^'\"\s>]+)", re.I)
RE_JS_REDIRECT = re.compile(r"(?:window\.|document\.|top\.)?location(?:\.href)?\s*(?:=|\.replace\(|\.assign\()\s*['\"](https?://[^'\"]+)", re.I)


def load_serp_evidence(path: str) -> List[SerpEvidence]:
    """Accepts .json (list of {url,title,snippet} or a wphunter report), .csv (url,title,...)
    e.g. a Search Console 'Pages' export, or plain text with one URL (+ optional tab + title) per line."""
    out: List[SerpEvidence] = []
    ext = os.path.splitext(path)[1].lower()
    with open(path, encoding="utf-8", errors="ignore") as f:
        raw = f.read()
    if ext == ".json":
        data = json.loads(raw)
        if isinstance(data, dict):
            data = data.get("judol", data).get("serp", {}).get("queries", data.get("results", []))
            items = []
            for q in data:
                for u, t in zip(q.get("urls", []), q.get("titles", [])):
                    items.append({"url": u, "title": t})
            data = items
        for d in data:
            if isinstance(d, dict) and d.get("url", "").startswith("http"):
                out.append(SerpEvidence(d["url"], d.get("title", ""), d.get("snippet", "")))
    elif ext == ".csv":
        for row in csv.reader(raw.splitlines()):
            urls = [c for c in row if c.startswith("http")]
            if urls:
                rest = [c for c in row if c != urls[0] and not re.fullmatch(r"[\d.,%\s]*", c)]
                out.append(SerpEvidence(urls[0], rest[0] if rest else ""))
    else:
        for ln in raw.splitlines():
            ln = ln.strip()
            if ln.startswith("http"):
                parts = ln.split("\t", 2)
                out.append(SerpEvidence(parts[0], parts[1] if len(parts) > 1 else "",
                                        parts[2] if len(parts) > 2 else ""))
    return out


class PerspectiveScanner:
    def __init__(self, base_url: str, profiles: Optional[List[Profile]] = None, timeout: int = 10,
                 max_redirects: int = 6, on_progress: Optional[Callable[[str], None]] = None):
        self.base_url = base_url.rstrip("/")
        self.host = urlparse(self.base_url).netloc.lower()
        self.profiles = profiles or default_profiles()
        self.timeout = timeout
        self.max_redirects = max_redirects
        self.log = on_progress or (lambda s: None)
        self.session = requests.Session()

    # ── fetching ──
    def fetch(self, url: str, prof: Profile) -> View:
        v = View(profile=prof.name, url=url)
        headers = {"User-Agent": prof.ua, "Accept": "text/html,application/xhtml+xml",
                   "Accept-Language": "id-ID,id;q=0.9,en;q=0.8"}
        if prof.referer:
            headers["Referer"] = prof.referer.replace(
                "{google}", "https://www.google.com/search?q=" + quote_plus(self.host))
        proxies = {"http": prof.proxy, "https": prof.proxy} if prof.proxy else None
        cur = url
        try:
            for _ in range(self.max_redirects + 1):
                r = self.session.get(cur, headers=headers, timeout=self.timeout, allow_redirects=False,
                                     proxies=proxies)
                v.chain.append(f"{r.status_code} {cur}")
                if r.is_redirect or r.status_code in (301, 302, 303, 307, 308):
                    loc = r.headers.get("Location", "")
                    if not loc:
                        break
                    cur = urljoin(cur, loc)
                    if not self._same_site(urlparse(cur).netloc.lower()):
                        # Record where it goes, but never contact attacker infrastructure.
                        v.chain.append(f"→ {cur} (off-site, not followed)")
                        v.status = r.status_code
                        break
                    continue
                v.status = r.status_code
                v.body = r.text[:2_000_000]
                break
        except requests.RequestException as e:
            v.error = type(e).__name__
        v.final_url = cur
        if v.body:
            m = RE_TITLE.search(v.body)
            v.title = re.sub(r"\s+", " ", m.group(1)).strip()[:200] if m else ""
            v.size = len(v.body)
            v.terms = gambling_terms(v.body, limit=12)
            v.domains = external_domains(v.body, [self.host])
            mr = RE_META_REFRESH.search(v.body)
            v.meta_refresh = mr.group(1) if mr else ""
            jr = RE_JS_REDIRECT.search(v.body)
            if jr and urlparse(jr.group(1)).netloc.lower() not in ("", self.host):
                v.js_redirect = jr.group(1)
        return v

    # ── analysis ──
    def _landing_host(self, v: View) -> str:
        target = v.meta_refresh or v.js_redirect or v.final_url
        return urlparse(target).netloc.lower()

    @staticmethod
    def _served_in_place(v: View) -> bool:
        return len(v.chain) == 1 and v.status == 200

    @staticmethod
    def _pathq(u: str) -> str:
        p = urlparse(u)
        return (p.path.rstrip("/") or "") + (("?" + p.query) if p.query else "")

    def _same_site(self, h: str) -> bool:
        a, b = h.split(":")[0], self.host.split(":")[0]
        strip = lambda x: x[4:] if x.startswith("www.") else x
        return strip(a) == strip(b)

    def scan(self, urls: List[str], serp: Optional[List[SerpEvidence]] = None) -> PerspectiveResult:
        serp = serp or []
        res = PerspectiveResult(profiles=[p.name for p in self.profiles])
        serp_urls = [s.url for s in serp if self._same_site(urlparse(s.url).netloc.lower())]
        todo: List[str] = []
        for u in list(urls) + serp_urls[:25]:
            if u not in todo:
                todo.append(u)
        reproduced: Dict[str, bool] = {}
        for url in todo:
            views = {p.name: self.fetch(url, p) for p in self.profiles}
            res.urls_checked.append(url)
            res.matrix[url] = {n: {"status": v.status, "final": v.final_url, "title": v.title, "size": v.size,
                                   "gambling_terms": v.terms[:6], "error": v.error,
                                   "client_redirect": v.meta_refresh or v.js_redirect}
                               for n, v in views.items()}
            found = self._compare(url, views)
            res.findings.extend(found)
            # "Reproduced" = some perspective received gambling content at this very URL.
            reproduced[url] = any(v.terms and self._served_in_place(v) for v in views.values())
            self.log(f"{url}: {len(found)} divergence(s)")

        # Ground truth: indexed gambling content no spoofable perspective can reproduce.
        gamb_serp = [s for s in serp if s.terms and s.url in res.matrix]
        unreproduced = [s for s in gamb_serp if not reproduced.get(s.url)]
        if unreproduced:
            res.findings.append(PerspectiveFinding(
                kind="ip_verified_cloaking", severity="high", url=unreproduced[0].url, trigger="crawler-ip",
                profiles=[p.name for p in self.profiles],
                summary=(f"{len(unreproduced)} URL(s) are indexed with gambling content, but no spoofed "
                         f"perspective (browser, mobile, referrer, Googlebot UA) can reproduce it. The server "
                         f"is most likely verifying real Googlebot IPs. Confirm with Search Console "
                         f"'URL Inspection > View crawled page', then run `wphunter locate` on the server."),
                evidence=[f"indexed: {s.url} — {s.title[:90]} [{', '.join(s.terms[:3])}]" for s in unreproduced[:8]],
            ))
        return res

    def _compare(self, url: str, views: Dict[str, View]) -> List[PerspectiveFinding]:
        base = views.get("browser") or next(iter(views.values()))
        out: List[PerspectiveFinding] = []
        base_land = self._landing_host(base)
        base_terms = set(base.terms)
        redirects: Dict[str, List[str]] = {}
        contents: Dict[str, List[str]] = {}
        hidden: List[str] = []
        prof_by_name = {p.name: p for p in self.profiles}
        for name, v in views.items():
            if v is base or v.error:
                continue
            land = self._landing_host(v)
            if land and land != base_land and not self._same_site(land):
                redirects.setdefault(land, []).append(name)
                continue
            new_terms = [t for t in v.terms if t not in base_terms]
            if not self._served_in_place(v):
                continue  # bounced elsewhere on the same site: judged by the fake-bot check below
            if base.status in (404, 410, 0) and v.status == 200 and v.terms:
                hidden.append(name)
            elif new_terms and (len(new_terms) >= 2 or v.title != base.title or
                                (base.size and v.size / base.size > 1.3)):
                contents.setdefault(",".join(sorted(new_terms[:4])), []).append(name)

        def trig(names):
            ts = sorted({prof_by_name[n].trigger for n in names if n in prof_by_name})
            return " | ".join(ts)

        for land, names in redirects.items():
            v = views[names[0]]
            how = "client-side (meta/JS)" if (v.meta_refresh or v.js_redirect) else "HTTP"
            out.append(PerspectiveFinding(
                kind="conditional_redirect", severity="critical",
                url=url, trigger=trig(names), profiles=names,
                summary=f"{how} redirect to {land} only for: {', '.join(names)} (browser stays on {base_land or self.host})",
                evidence=v.chain[-4:] + ([f"client redirect → {v.meta_refresh or v.js_redirect}"]
                                         if (v.meta_refresh or v.js_redirect) else []),
                iocs=[land]))
        for key, names in contents.items():
            v = views[names[0]]
            new = [t for t in v.terms if t not in base_terms]
            out.append(PerspectiveFinding(
                kind="conditional_content", severity="high", url=url, trigger=trig(names), profiles=names,
                summary=f"gambling content served only to: {', '.join(names)}",
                evidence=[f"new terms: {', '.join(new[:6])}",
                          f"title: '{base.title[:60]}' → '{v.title[:60]}'",
                          f"size: {base.size} → {v.size} bytes"],
                iocs=[d for d in v.domains if d not in base.domains][:15]))
        if hidden:
            v = views[hidden[0]]
            out.append(PerspectiveFinding(
                kind="hidden_page", severity="high", url=url, trigger=trig(hidden), profiles=hidden,
                summary=f"page returns {base.status or 'error'} to a browser but 200 with gambling content to: {', '.join(hidden)}",
                evidence=[f"terms: {', '.join(v.terms[:6])}", f"title: {v.title[:80]}"],
                iocs=v.domains[:15]))
        # Fake-bot gate: spoofed crawler is bounced to the homepage while the browser is not.
        for name in ("googlebot", "googlebot-smartphone"):
            v = views.get(name)
            if not v or v.error:
                continue
            if len(v.chain) > 1 and self._pathq(v.final_url) == "" and self._pathq(url) != "" \
                    and self._pathq(base.final_url) != "":
                out.append(PerspectiveFinding(
                    kind="fake_bot_gate", severity="medium", url=url, trigger="crawler-ua", profiles=[name],
                    summary="spoofed Googlebot is redirected to the homepage while a browser is not: "
                            "a sign the server checks crawler IPs and punishes fake bots",
                    evidence=v.chain[-3:]))
                break
        return out
