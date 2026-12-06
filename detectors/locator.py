"""Inside view: locate the source of a judol / SEO-spam injection in a WordPress install.

The outside scan proves *that* a site serves gambling spam. This module answers
*where it comes from*: which file, line or database row emits it, and how the
attacker hides it from humans and from fake bots.

Input is read-only: a WordPress document root (a mounted copy, a backup or the
live path) and optionally a SQL dump (``wp db export``). Nothing is executed.

Precision strategy: single weak signals (a plugin mentioning "googlebot") are
common in legitimate SEO plugins, so findings are scored per file by combining
signals, and files that match the official wordpress.org checksums are dropped
entirely when ``verify_checksums`` is on ("known-good subtraction").
"""
from __future__ import annotations

import hashlib
import json
import os
import re
from dataclasses import dataclass, field, asdict
from typing import Dict, Iterable, List, Optional, Set, Tuple

import requests

from detectors.judol_keywords import GAMBLING_KEYWORDS as _KW, JUDOL_OPERATOR_BRANDS

HIGH_TERMS = sorted({t.lower() for t in _KW["high"] + JUDOL_OPERATOR_BRANDS}, key=len, reverse=True)

SCAN_EXT = {".php", ".phtml", ".php5", ".php7", ".php8", ".inc", ".js", ".html", ".htm", ".txt"}
SPECIAL_NAMES = {".htaccess", ".user.ini", "php.ini", "wp-config.php"}
MAX_FILE_BYTES = 5 * 1024 * 1024
SEVERITY_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}

CORE_CHECKSUM_URL = "https://api.wordpress.org/core/checksums/1.0/"
PLUGIN_CHECKSUM_URL = "https://downloads.wordpress.org/plugin-checksums/{slug}/{version}.json"

# ── Signal patterns ──────────────────────────────────────────────────────────

BOT_NAMES = r"(?:googlebot|google-inspectiontool|bingbot|slurp|yandex(?:bot)?|baiduspider|duckduckbot|adsbot-google|mediapartners-google|bot\|crawl|spider)"
RE_UA_READ = re.compile(r"HTTP_USER_AGENT|get_user_agent|\$_SERVER\s*\[\s*['\"]HTTP_USER_AGENT", re.I)
RE_BOT_NAME = re.compile(BOT_NAMES, re.I)
RE_REFERER = re.compile(r"HTTP_REFERER|wp_get_referer|document\.referrer", re.I)
RE_SEARCH_ENGINE = re.compile(r"\b(?:google|bing|yahoo|duckduckgo|yandex|baidu)\b", re.I)
RE_IP_VERIFY = [
    (re.compile(r"gethostbyaddr\s*\(", re.I), "reverse DNS lookup of visitor IP"),
    (re.compile(r"googlebot\.com|\.google\.com['\"]|googleusercontent", re.I), "Google crawler hostname check"),
    (re.compile(r"\b66\.249\.(?:6[4-9]|[7-9]\d)\b|\b66\.249\b", re.I), "hard-coded Googlebot IP range (66.249.x)"),
    (re.compile(r"googlebot\.json|ipranges/goog|special-crawlers\.json", re.I), "fetches Google's published crawler IP list"),
    (re.compile(r"ip2long|inet_pton|cidr|ip_in_range", re.I), "IP range matching"),
]
RE_VISITOR_IP = re.compile(r"REMOTE_ADDR|HTTP_X_FORWARDED_FOR|HTTP_CF_CONNECTING_IP", re.I)
RE_OBFUSCATION = [
    (re.compile(r"eval\s*\(\s*(?:base64_decode|gzinflate|gzuncompress|gzdecode|str_rot13|strrev|hex2bin|rawurldecode)\s*\(", re.I), "eval of decoded payload"),
    (re.compile(r"assert\s*\(\s*\$_(?:POST|GET|REQUEST|COOKIE)", re.I), "assert() on request data"),
    (re.compile(r"preg_replace\s*\(\s*['\"](.).*\1[a-z]*e[a-z]*['\"]", re.I), "preg_replace /e code execution"),
    (re.compile(r"create_function\s*\(", re.I), "create_function()"),
    (re.compile(r"\$\w+\s*\(\s*\$\w+\s*\(\s*\$\w+", re.I), "chained variable functions"),
    (re.compile(r"(?:base64_decode|gzinflate)\s*\(\s*['\"][A-Za-z0-9+/=]{400,}", re.I), "large encoded blob"),
    (re.compile(r"\\x[0-9a-f]{2}(?:\\x[0-9a-f]{2}){30,}", re.I), "long hex-escaped string"),
    (re.compile(r"eval\s*\(\s*atob\s*\(", re.I), "JS eval(atob())"),
    (re.compile(r"String\.fromCharCode\s*\(\s*\d+\s*(?:,\s*\d+\s*){30,}", re.I), "JS fromCharCode blob"),
]
RE_REMOTE_FETCH = re.compile(
    r"(?:file_get_contents|curl_init|curl_setopt|wp_remote_get|wp_remote_retrieve_body|fopen|readfile|include|require)(?:_once)?\s*\(\s*(?:['\"]https?://|\$\w+\s*\.\s*['\"]|base64_decode)",
    re.I)
RE_OUTPUT_HOOK = re.compile(r"add_action\s*\(\s*['\"](wp_footer|wp_head|template_redirect|init|wp_loaded|the_content|send_headers)['\"]|add_filter\s*\(\s*['\"](the_content|the_title|wp_footer)['\"]|ob_start\s*\(", re.I)
RE_REDIRECT = re.compile(r"header\s*\(\s*['\"]Location:|wp_redirect\s*\(|window\.location|location\.(?:href|replace)", re.I)
RE_URL = re.compile(r"https?://([a-z0-9.-]+\.[a-z]{2,})", re.I)
RE_HTACCESS_COND = re.compile(r"RewriteCond\s+%\{(HTTP_USER_AGENT|HTTP_REFERER|REMOTE_ADDR)\}\s+(\S+)", re.I)
RE_HTACCESS_RULE = re.compile(r"RewriteRule\s+(\S+)\s+(\S+)", re.I)
RE_PREPEND = re.compile(r"auto_(?:prepend|append)_file\s*[= ]\s*(\S+)", re.I)

STANDARD_INDEX = re.compile(
    r"^\s*<\?php\s*(?:/\*.*?\*/\s*)?define\s*\(\s*['\"]WP_USE_THEMES['\"]\s*,\s*true\s*\)\s*;\s*"
    r"(?:/\*.*?\*/\s*)?require\s*(?:\(\s*)?__DIR__\s*\.\s*['\"]/wp-blog-header\.php['\"]\s*\)?\s*;\s*$",
    re.S | re.I)

LEGIT_ROOT_FILES = {
    "index.php", "wp-activate.php", "wp-blog-header.php", "wp-comments-post.php", "wp-config.php",
    "wp-config-sample.php", "wp-cron.php", "wp-links-opml.php", "wp-load.php", "wp-login.php",
    "wp-mail.php", "wp-settings.php", "wp-signup.php", "wp-trackback.php", "xmlrpc.php",
}


# ── Data model ───────────────────────────────────────────────────────────────

@dataclass
class Signal:
    kind: str
    detail: str
    line: int = 0


@dataclass
class LocatorFinding:
    rule: str
    severity: str
    location: str            # relative path, or "db:<table>#<id>"
    line: int
    title: str
    techniques: List[str]
    evidence: List[str]
    iocs: List[str] = field(default_factory=list)
    fingerprint: str = ""
    fix: str = ""


@dataclass
class LocatorResult:
    root: str
    wp_version: str = ""
    files_scanned: int = 0
    files_verified_clean: int = 0
    rows_scanned: int = 0
    findings: List[LocatorFinding] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)

    @property
    def worst(self) -> str:
        if not self.findings:
            return "none"
        return max(self.findings, key=lambda f: SEVERITY_ORDER[f.severity]).severity

    @property
    def iocs(self) -> List[str]:
        out: Set[str] = set()
        for f in self.findings:
            out.update(f.iocs)
        return sorted(out)

    def to_dict(self) -> dict:
        return {
            "root": self.root,
            "wp_version": self.wp_version,
            "files_scanned": self.files_scanned,
            "files_verified_clean": self.files_verified_clean,
            "rows_scanned": self.rows_scanned,
            "worst_severity": self.worst,
            "iocs": self.iocs,
            "findings": [asdict(f) for f in self.findings],
            "warnings": self.warnings,
        }


# ── Helpers ──────────────────────────────────────────────────────────────────

def _line_of(text: str, pos: int) -> int:
    return text.count("\n", 0, pos) + 1


_TERM_RE = [(t, re.compile(r"(?<![a-z0-9])" + re.escape(t) + r"(?![a-z0-9])")) for t in HIGH_TERMS]


def gambling_terms(text: str, limit: int = 8) -> List[str]:
    """High-confidence gambling terms / operator brands, matched as whole words."""
    low = text.lower()
    found = []
    for t, rx in _TERM_RE:
        if t in low and rx.search(low) and not any(t in f for f in found):
            found.append(t)
            if len(found) >= limit:
                break
    return found


def _near(text: str, a: "re.Pattern", b: "re.Pattern", window: int = 400):
    """First match of `a` that has a match of `b` within `window` characters."""
    for m in a.finditer(text):
        lo, hi = max(0, m.start() - window), m.end() + window
        if b.search(text, lo, hi):
            return m
    return None


def code_fingerprint(text: str) -> str:
    """Structural hash: same malware kit with different domains/keywords hashes the same."""
    for name in set(re.findall(r"function\s+&?\s*([A-Za-z_]\w*)", text)):
        text = re.sub(r"\b" + re.escape(name) + r"\b", "F", text)
    t = re.sub(r"/\*.*?\*/", "", text, flags=re.S)
    t = re.sub(r"(?m)(?:^|\s)(?://|#).*$", "", t)
    t = re.sub(r"'(?:\\.|[^'\\])*'|\"(?:\\.|[^\"\\])*\"", "S", t)
    t = re.sub(r"\?>.*?<\?php", "?>H<?php", t, flags=re.S)  # inline HTML blocks
    t = re.sub(r"\b\d+\b", "N", t)
    t = re.sub(r"\$[A-Za-z_]\w*", "$v", t)
    t = re.sub(r"\s+", "", t)
    return hashlib.sha1(t.encode("utf-8", "ignore")).hexdigest()[:12]


def external_domains(text: str, own_hosts: Iterable[str] = ()) -> List[str]:
    own = {h.lower() for h in own_hosts}
    skip = ("wordpress.org", "w.org", "gravatar.com", "googleapis.com", "gstatic.com", "google.com",
            "googlebot.com", "schema.org", "w3.org", "php.net", "github.com", "jquery.com", "wp.me")
    out = []
    for m in RE_URL.finditer(text):
        d = m.group(1).lower().rstrip(".")
        if d in own or any(d == s or d.endswith("." + s) for s in skip):
            continue
        if d not in out:
            out.append(d)
    return out


def _md5(path: str) -> str:
    h = hashlib.md5()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def detect_wp_version(root: str) -> str:
    p = os.path.join(root, "wp-includes", "version.php")
    try:
        with open(p, encoding="utf-8", errors="ignore") as f:
            m = re.search(r"\$wp_version\s*=\s*['\"]([^'\"]+)['\"]", f.read())
            return m.group(1) if m else ""
    except OSError:
        return ""


def plugin_header_version(plugin_dir: str) -> Tuple[str, str]:
    """Return (main_file, version) from the plugin header."""
    try:
        names = sorted(n for n in os.listdir(plugin_dir) if n.endswith(".php"))
    except OSError:
        return "", ""
    for n in names:
        try:
            with open(os.path.join(plugin_dir, n), encoding="utf-8", errors="ignore") as f:
                head = f.read(8192)
        except OSError:
            continue
        if re.search(r"Plugin Name\s*:", head):
            m = re.search(r"^\s*\*?\s*Version\s*:\s*([0-9][\w.\-]*)", head, re.M | re.I)
            return n, (m.group(1) if m else "")
    return "", ""


# ── Locator ──────────────────────────────────────────────────────────────────

class InjectionLocator:
    def __init__(self, root: str, sql_dump: Optional[str] = None, verify_checksums: bool = False,
                 known_iocs: Iterable[str] = (), site_hosts: Iterable[str] = (), timeout: int = 15):
        self.root = os.path.abspath(root)
        self.sql_dump = sql_dump
        self.verify = verify_checksums
        self.known_iocs = {i.lower() for i in known_iocs if i}
        self.site_hosts = {h.lower() for h in site_hosts if h}
        self.timeout = timeout
        self.known_good: Dict[str, Set[str]] = {}  # relpath -> acceptable md5s
        self.core_files: Set[str] = set()

    # public
    def run(self) -> LocatorResult:
        res = LocatorResult(root=self.root, wp_version=detect_wp_version(self.root))
        if not os.path.isdir(self.root):
            res.warnings.append(f"not a directory: {self.root}")
            return res
        if not os.path.exists(os.path.join(self.root, "wp-includes")):
            res.warnings.append("wp-includes/ not found: is this a WordPress root? Scanning anyway.")
        if self.verify:
            self._load_checksums(res)
        self._scan_files(res)
        if self.sql_dump:
            self._scan_sql(res)
        res.findings.sort(key=lambda f: (-SEVERITY_ORDER[f.severity], f.location, f.line))
        return res

    # checksums
    def _load_checksums(self, res: LocatorResult):
        s = requests.Session()
        s.headers["User-Agent"] = "wphunter-locate"
        if res.wp_version:
            try:
                r = s.get(CORE_CHECKSUM_URL, params={"version": res.wp_version, "locale": "en_US"}, timeout=self.timeout)
                sums = (r.json() or {}).get("checksums") or {}
                if isinstance(sums, dict) and sums:
                    for rel, md5 in sums.items():
                        self.known_good.setdefault(rel, set()).add(md5)
                    self.core_files = set(sums)
                else:
                    res.warnings.append(f"no core checksums for WordPress {res.wp_version}")
            except (requests.RequestException, ValueError) as e:
                res.warnings.append(f"core checksum fetch failed: {e}")
        pdir = os.path.join(self.root, "wp-content", "plugins")
        if os.path.isdir(pdir):
            for slug in sorted(os.listdir(pdir)):
                full = os.path.join(pdir, slug)
                if not os.path.isdir(full):
                    continue
                _, ver = plugin_header_version(full)
                if not ver:
                    continue
                try:
                    r = s.get(PLUGIN_CHECKSUM_URL.format(slug=slug, version=ver), timeout=self.timeout)
                    if r.status_code != 200:
                        continue  # premium / custom plugin: not verifiable
                    files = (r.json() or {}).get("files") or {}
                except (requests.RequestException, ValueError):
                    continue
                for rel, sums in files.items():
                    md5s = sums.get("md5") if isinstance(sums, dict) else None
                    if isinstance(md5s, str):
                        md5s = [md5s]
                    for m in md5s or []:
                        self.known_good.setdefault(f"wp-content/plugins/{slug}/{rel}", set()).add(m)

    # files
    def _iter_files(self):
        for dp, dns, fns in os.walk(self.root):
            dns[:] = [d for d in dns if d not in (".git", "node_modules", ".svn")]
            for fn in fns:
                full = os.path.join(dp, fn)
                rel = os.path.relpath(full, self.root).replace(os.sep, "/")
                ext = os.path.splitext(fn)[1].lower()
                if fn in SPECIAL_NAMES or ext in SCAN_EXT:
                    yield full, rel, fn, ext

    def _scan_files(self, res: LocatorResult):
        for full, rel, fn, ext in self._iter_files():
            try:
                if os.path.getsize(full) > MAX_FILE_BYTES:
                    continue
            except OSError:
                continue
            res.files_scanned += 1
            if rel in self.known_good:
                try:
                    if _md5(full) in self.known_good[rel]:
                        res.files_verified_clean += 1
                        continue
                except OSError:
                    pass
            try:
                with open(full, encoding="utf-8", errors="ignore") as f:
                    text = f.read()
            except OSError:
                continue
            if fn in (".htaccess", ".user.ini", "php.ini"):
                res.findings.extend(self._htaccess(rel, text))
                continue
            res.findings.extend(self._code_file(rel, fn, ext, text))
        # core integrity: unknown PHP in core dirs
        if self.core_files:
            for full, rel, fn, ext in self._iter_files():
                if ext == ".php" and (rel.startswith("wp-admin/") or rel.startswith("wp-includes/")) \
                        and rel not in self.core_files:
                    res.findings.append(LocatorFinding(
                        rule="WH-L10", severity="high", location=rel, line=0,
                        title="PHP file in a core directory that is not part of WordPress",
                        techniques=["persistence"], evidence=["not present in the official checksum list for this version"],
                        fix="Compare with a clean copy of WordPress; core directories should contain no extra PHP files."))

    def _code_file(self, rel: str, fn: str, ext: str, text: str) -> List[LocatorFinding]:
        sig: List[Signal] = []
        is_php = ext in {".php", ".phtml", ".php5", ".php7", ".php8", ".inc"} or "<?php" in text[:2000]

        def add(kind, pattern_or_pos, detail):
            pos = pattern_or_pos
            sig.append(Signal(kind, detail, _line_of(text, pos)))

        m_bot = _near(text, RE_BOT_NAME, RE_UA_READ)
        if m_bot:
            add("ua_gate", m_bot.start(), f"branches on User-Agent ('{m_bot.group(0)}')")
        m_ref = _near(text, RE_REFERER, RE_SEARCH_ENGINE, 300)
        if m_ref:
            add("referrer_gate", m_ref.start(), "branches on Referer from a search engine")
        if m_bot and (RE_VISITOR_IP.search(text) or "gethostbyaddr" in text.lower()):
            for rx, why in RE_IP_VERIFY[:4]:  # generic IP-range maths alone is not enough
                mm = rx.search(text)
                if mm:
                    add("bot_ip_verify", mm.start(), why)
                    break
        for rx, why in RE_OBFUSCATION:
            mm = rx.search(text)
            if mm:
                add("obfuscation", mm.start(), why)
                break
        mm = RE_REMOTE_FETCH.search(text)
        if mm and is_php:
            add("remote_payload", mm.start(), "fetches/includes remote content at runtime")
        mm = RE_OUTPUT_HOOK.search(text)
        if mm and is_php:
            add("output_hook", mm.start(), f"hooks page output ({(mm.group(1) or mm.group(2) or 'ob_start')})")
        mm = RE_REDIRECT.search(text)
        if mm:
            add("redirect", mm.start(), "issues a redirect")
        terms = gambling_terms(text)
        if terms:
            first = min(text.lower().find(t) for t in terms)
            add("gambling_content", first, "gambling terms: " + ", ".join(terms[:5]))
        doms = external_domains(text, self.site_hosts)
        ioc_hits = [d for d in doms if d in self.known_iocs]
        if ioc_hits:
            pos = text.lower().find(ioc_hits[0])
            add("known_ioc", pos, "emits domain seen from outside: " + ", ".join(ioc_hits[:5]))

        in_uploads = rel.startswith("wp-content/uploads/")
        in_mu = rel.startswith("wp-content/mu-plugins/")
        location_flags = []
        if in_uploads and is_php:
            location_flags.append("PHP inside uploads/ (uploads should never execute)")
        if in_mu and is_php:
            location_flags.append("must-use plugin (auto-loads, hidden from the Plugins screen)")
        if "/" not in rel and fn == "index.php" and not STANDARD_INDEX.match(text):
            location_flags.append("root index.php differs from the stock 2-line loader")
        if "/" not in rel and is_php and fn not in LEGIT_ROOT_FILES:
            location_flags.append("non-standard PHP file in the web root")
        if fn == "wp-config.php" and re.search(r"(?:include|require)(?:_once)?\s*\(?\s*['\"][^'\"]*\.(?:ico|png|jpg|gif|txt|css)['\"]", text, re.I):
            location_flags.append("wp-config.php includes a non-PHP file (common loader trick)")
        if fn in ("functions.php",) and rel.startswith("wp-content/themes/") and (terms or any(s.kind in ("remote_payload", "obfuscation") for s in sig)):
            location_flags.append("theme functions.php (runs on every request)")

        kinds = {s.kind for s in sig}
        cloak = kinds & {"ua_gate", "referrer_gate", "bot_ip_verify"}
        payload = kinds & {"gambling_content", "remote_payload", "known_ioc"}
        sev = None
        # Legit software (security plugins, SEO plugins, core) also reads the UA, verifies
        # Googlebot and redirects. Cloaking only becomes a finding with a payload or a
        # suspicious location.
        if "known_ioc" in kinds:
            sev = "critical"
        elif "bot_ip_verify" in kinds and (payload or (location_flags and kinds & {"output_hook", "redirect"})):
            sev = "critical"
        elif cloak and (payload or "obfuscation" in kinds):
            sev = "high"
        elif cloak and location_flags and kinds & {"redirect", "output_hook"}:
            sev = "high"
        elif "gambling_content" in kinds and (location_flags or "output_hook" in kinds):
            sev = "high"
        elif "obfuscation" in kinds and (location_flags or "remote_payload" in kinds):
            sev = "high"
        elif location_flags and is_php and (kinds - {"redirect"}):
            sev = "medium"
        elif in_uploads and is_php:
            sev = "medium"
        elif "gambling_content" in kinds and len(terms) >= 3 and ext in {".html", ".htm", ".js", ".txt"}:
            sev = "medium"
        elif in_mu and is_php:
            sev = "low"
        if not sev:
            return []

        techniques = []
        if "bot_ip_verify" in kinds:
            techniques.append("IP-verified Googlebot cloaking (defeats User-Agent spoofing scanners)")
        if "ua_gate" in kinds:
            techniques.append("User-Agent cloaking")
        if "referrer_gate" in kinds:
            techniques.append("search-referrer cloaking / redirect")
        if "remote_payload" in kinds:
            techniques.append("remote payload (content pulled from attacker server)")
        if "obfuscation" in kinds:
            techniques.append("obfuscated code")
        if "gambling_content" in kinds:
            techniques.append("embedded gambling content")
        if in_mu:
            techniques.append("mu-plugin persistence")
        title = self._title(kinds, location_flags)
        first_line = min((s.line for s in sig), default=0)
        evidence = location_flags + [f"L{s.line}: {s.detail}" for s in sorted(sig, key=lambda s: s.line)]
        iocs = [d for d in doms if payload or cloak][:20]
        return [LocatorFinding(
            rule=self._rule(kinds, location_flags), severity=sev, location=rel, line=first_line,
            title=title, techniques=techniques, evidence=evidence, iocs=iocs,
            fingerprint=code_fingerprint(text) if is_php else "",
            fix=self._fix(rel, in_mu, in_uploads, fn),
        )]

    @staticmethod
    def _rule(kinds, flags) -> str:
        if "bot_ip_verify" in kinds:
            return "WH-L01"
        if "known_ioc" in kinds:
            return "WH-L02"
        if kinds & {"ua_gate", "referrer_gate"}:
            return "WH-L03"
        if "gambling_content" in kinds:
            return "WH-L04"
        if "obfuscation" in kinds or "remote_payload" in kinds:
            return "WH-L05"
        return "WH-L06"

    @staticmethod
    def _title(kinds, flags) -> str:
        if "bot_ip_verify" in kinds:
            return "Cloaking loader that verifies real Googlebot IPs"
        if "known_ioc" in kinds:
            return "File emits a spam domain observed from outside"
        if "ua_gate" in kinds and "referrer_gate" in kinds:
            return "Cloaking by User-Agent and search referrer"
        if "ua_gate" in kinds:
            return "Search-engine User-Agent cloaking"
        if "referrer_gate" in kinds:
            return "Search-referrer cloaking / conditional redirect"
        if "gambling_content" in kinds:
            return "Gambling spam embedded in site code"
        if "obfuscation" in kinds:
            return "Obfuscated code in a suspicious location"
        if flags:
            return flags[0][0].upper() + flags[0][1:]
        return "Suspicious file"

    @staticmethod
    def _fix(rel, in_mu, in_uploads, fn) -> str:
        if in_mu:
            return f"Delete {rel}, then rotate admin/DB/SFTP credentials and find the entry vector (vulnerable plugin, stolen login)."
        if in_uploads:
            return f"Delete {rel} and block PHP execution in wp-content/uploads/ (web server rule)."
        if fn == "functions.php" or rel.startswith("wp-content/themes/"):
            return "Restore the theme from a clean copy; do not hand-edit the injected block only."
        if rel.startswith("wp-content/plugins/"):
            return "Reinstall the plugin from wordpress.org (or remove it if it is not one you installed)."
        if "/" not in rel or rel.startswith("wp-admin/") or rel.startswith("wp-includes/"):
            return "Reinstall WordPress core files (wp core download --force --skip-content) and remove extra files."
        return "Remove or restore the file from a known-good backup."

    def _htaccess(self, rel: str, text: str) -> List[LocatorFinding]:
        out = []
        lines = text.splitlines()
        conds: List[Tuple[int, str, str]] = []
        for i, ln in enumerate(lines, 1):
            m = RE_HTACCESS_COND.search(ln)
            if m:
                conds.append((i, m.group(1).upper(), m.group(2)))
                continue
            r = RE_HTACCESS_RULE.search(ln)
            if r and conds:
                target = r.group(2)
                gated = [c for c in conds if (c[1] == "HTTP_USER_AGENT" and RE_BOT_NAME.search(c[2]))
                         or (c[1] == "HTTP_REFERER" and RE_SEARCH_ENGINE.search(c[2].replace("\\", "")))
                         or c[1] == "REMOTE_ADDR"]
                suspicious_target = target.startswith("http") or bool(re.search(r"\.php", target)) and "index.php" not in target
                if gated and suspicious_target:
                    kinds = sorted({c[1] for c in gated})
                    doms = external_domains(target, self.site_hosts)
                    out.append(LocatorFinding(
                        rule="WH-L07", severity="critical" if any(d in self.known_iocs for d in doms) else "high",
                        location=rel, line=gated[0][0],
                        title="Conditional rewrite rule (cloaking at web-server level)",
                        techniques=["server-level cloaking on " + ", ".join(kinds)],
                        evidence=[f"L{c[0]}: RewriteCond %{{{c[1]}}} {c[2]}" for c in gated] + [f"L{i}: RewriteRule {r.group(1)} {target}"],
                        iocs=doms, fix=f"Remove the injected rules from {rel}; WordPress only needs its standard # BEGIN WordPress block."))
                conds = []
            elif r:
                conds = []
            m = RE_PREPEND.search(ln)
            if m:
                out.append(LocatorFinding(
                    rule="WH-L08", severity="high", location=rel, line=i,
                    title="auto_prepend_file / auto_append_file loader",
                    techniques=["PHP loader injected into every request"],
                    evidence=[f"L{i}: {ln.strip()[:160]}"],
                    fix=f"Remove the directive from {rel} and delete the file it loads ({m.group(1)})."))
        return out

    # database
    def _scan_sql(self, res: LocatorResult):
        try:
            with open(self.sql_dump, encoding="utf-8", errors="ignore") as f:
                sql = f.read()
        except OSError as e:
            res.warnings.append(f"cannot read SQL dump: {e}")
            return
        ins = re.compile(r"INSERT\s+INTO\s+`?(\w+)`?\s*(?:\([^)]*\))?\s*VALUES\s*(.+?);\s*$", re.I | re.S | re.M)
        for m in ins.finditer(sql):
            table = m.group(1)
            short = re.sub(r"^.*?_(posts|options|postmeta|usermeta|users|comments)$", r"\1", table)
            if short not in ("posts", "options", "postmeta", "comments"):
                continue
            body = m.group(2)
            base_line = _line_of(sql, m.start())
            for row in self._split_rows(body):
                res.rows_scanned += 1
                f = self._sql_row(table, short, row, base_line)
                if f:
                    res.findings.append(f)

    @staticmethod
    def _split_rows(values: str) -> List[str]:
        rows, depth, cur, q, esc = [], 0, [], None, False
        for ch in values:
            if q:
                cur.append(ch)
                if esc:
                    esc = False
                elif ch == "\\":
                    esc = True
                elif ch == q:
                    q = None
                continue
            if ch in "'\"":
                q = ch
                cur.append(ch)
            elif ch == "(":
                depth += 1
                if depth == 1:
                    cur = []
                    continue
                cur.append(ch)
            elif ch == ")":
                depth -= 1
                if depth == 0:
                    rows.append("".join(cur))
                    continue
                cur.append(ch)
            else:
                if depth >= 1:
                    cur.append(ch)
        return rows

    def _sql_row(self, table: str, short: str, row: str, line: int) -> Optional[LocatorFinding]:
        terms = gambling_terms(row)
        doms = external_domains(row, self.site_hosts)
        ioc_hits = [d for d in doms if d in self.known_iocs]
        has_script = bool(re.search(r"<script[^>]+src\s*=\s*\\?['\"]?https?://", row, re.I))
        hidden = bool(re.search(r"display\s*:\s*none|left\s*:\s*-\d{3,}px|font-size\s*:\s*0|opacity\s*:\s*0", row, re.I))
        rid = row.split(",", 1)[0].strip().strip("'\"")
        key = ""
        if short == "options":
            parts = re.findall(r"'((?:\\.|[^'\\])*)'", row)
            key = parts[0] if parts else ""
            if key in ("siteurl", "home") and doms and self.site_hosts and not any(d in self.site_hosts for d in doms):
                return LocatorFinding(rule="WH-L09", severity="critical", location=f"db:{table}#{key}", line=line,
                                      title="siteurl/home points to a foreign domain", techniques=["site hijack redirect"],
                                      evidence=[f"{key} = {', '.join(doms)}"], iocs=doms,
                                      fix=f"Reset with: wp option update {key} https://<your-domain>")
        if not (ioc_hits or (terms and (hidden or has_script or len(terms) >= 2)) or (has_script and short == "options")):
            return None
        sev = "critical" if ioc_hits else ("high" if (terms and (hidden or has_script)) or len(terms) >= 3 else "medium")
        where = f"db:{table}#{key or rid}"
        evidence = []
        if terms:
            evidence.append("gambling terms: " + ", ".join(terms[:5]))
        if hidden:
            evidence.append("content is hidden with CSS")
        if has_script:
            evidence.append("loads external script")
        if ioc_hits:
            evidence.append("domain seen from outside: " + ", ".join(ioc_hits))
        fix = (f"Inspect and clean with: wp option get {key}" if short == "options" and key else
               f"Inspect with: wp post get {rid} --field=post_content (then clean or delete)" if short == "posts" else
               f"Inspect row {rid} in {table}")
        return LocatorFinding(rule="WH-L09", severity=sev, location=where, line=line,
                              title=f"Gambling spam stored in the database ({short})",
                              techniques=["database-stored injection"], evidence=evidence, iocs=doms[:20], fix=fix)


def iocs_from_outside_report(path: str) -> Tuple[List[str], List[str]]:
    """Read a wphunter JSON report and return (gambling domains, site hosts)."""
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    j = data.get("judol", data)
    doms: Set[str] = set()
    for l in j.get("content", {}).get("suspicious_links", []):
        if l.get("domain"):
            doms.add(l["domain"].lower())
    for s in j.get("content", {}).get("suspicious_scripts", []):
        for d in RE_URL.findall(s):
            doms.add(d.lower())
    for p in j.get("perspectives", {}).get("findings", []):
        for d in p.get("iocs", []):
            doms.add(d.lower())
    from urllib.parse import urlparse
    host = urlparse(j.get("target_url", "")).netloc.lower()
    return sorted(doms), ([host] if host else [])
