"""Judol-hunting subcommands: locate, campaign, hunt.

  wphunter locate  <wp-root> [--sql dump.sql] [--verify-checksums] [--from-report outside.json]
  wphunter campaign <report.json ...> [--blocklist out.txt]
  wphunter hunt --targets urls.txt --out-dir reports/ [--serp-dir dir] [--max-pages N]
"""
from __future__ import annotations

import argparse
import glob
import json
import os
import sys
from urllib.parse import urlparse

from rich.console import Console
from rich.panel import Panel
from rich.table import Table

SEV_STYLE = {"critical": "bold red", "high": "red", "medium": "yellow", "low": "dim", "info": "dim"}


def _write_json(obj, path):
    s = json.dumps(obj, indent=2, ensure_ascii=False)
    if path:
        with open(path, "w", encoding="utf-8") as f:
            f.write(s)
        print(f"[*] JSON written to {path}", file=sys.stderr)
    else:
        print(s)


# ── locate ───────────────────────────────────────────────────────────────────

def cmd_locate(argv):
    from detectors.locator import InjectionLocator, iocs_from_outside_report, SEVERITY_ORDER
    ap = argparse.ArgumentParser(prog="wphunter locate",
                                 description="Find the file / DB row that serves a judol injection (read-only).")
    ap.add_argument("root", help="WordPress document root (live path, mounted copy or extracted backup)")
    ap.add_argument("--sql", help="SQL dump to scan as well (wp db export dump.sql)")
    ap.add_argument("--verify-checksums", action="store_true",
                    help="Drop files that match official wordpress.org core/plugin checksums; flag unknown core files")
    ap.add_argument("--from-report", help="Outside scan JSON: domains seen from outside are matched inside")
    ap.add_argument("--site", help="Site name/host to record in the report (for campaign clustering)")
    ap.add_argument("--min-severity", default="medium", choices=["critical", "high", "medium", "low"])
    ap.add_argument("--format", "-f", default="table", choices=["table", "json"])
    ap.add_argument("--output", "-o")
    a = ap.parse_args(argv)

    iocs, hosts = [], []
    if a.from_report:
        iocs, hosts = iocs_from_outside_report(a.from_report)
    if a.site:
        hosts.append(urlparse(a.site if "://" in a.site else "http://" + a.site).netloc.lower())
    res = InjectionLocator(a.root, sql_dump=a.sql, verify_checksums=a.verify_checksums,
                           known_iocs=iocs, site_hosts=hosts).run()
    floor = SEVERITY_ORDER[a.min_severity]
    res.findings = [f for f in res.findings if SEVERITY_ORDER[f.severity] >= floor]
    d = res.to_dict()
    if a.site:
        d["site"] = hosts[-1]
    if a.format == "json" or a.output:
        _write_json(d, a.output)
    if a.format == "table":
        c = Console()
        c.print(Panel(
            f"root: {res.root}\nWordPress: {res.wp_version or 'unknown'}   files scanned: {res.files_scanned}   "
            f"verified clean by checksum: {res.files_verified_clean}   DB rows: {res.rows_scanned}\n"
            f"outside IOCs matched against: {len(iocs)}",
            title="wphunter locate — injection source", border_style="cyan"))
        if not res.findings:
            c.print("[green]No injection source found at this severity.[/green]")
        for f in res.findings:
            loc = f"{f.location}:{f.line}" if f.line else f.location
            c.print(f"\n[{SEV_STYLE[f.severity]}]{f.severity.upper():8}[/] [cyan]{f.rule}[/] [bold]{f.title}[/]")
            c.print(f"         [magenta]{loc}[/]")
            if f.techniques:
                c.print(f"         techniques: {'; '.join(f.techniques)}")
            for e in f.evidence[:8]:
                c.print(f"         [dim]• {e}[/]")
            if f.iocs:
                c.print(f"         IOCs: {', '.join(f.iocs[:8])}")
            if f.fingerprint:
                c.print(f"         [dim]kit fingerprint: {f.fingerprint}[/]")
            c.print(f"         [green]fix:[/] {f.fix}")
        for w in res.warnings:
            c.print(f"[yellow]warning: {w}[/]")
    sys.exit(2 if any(f.severity in ("critical", "high") for f in res.findings) else 0)


# ── campaign ─────────────────────────────────────────────────────────────────

def cmd_campaign(argv):
    from detectors.campaign import load_site, cluster, blocklist
    ap = argparse.ArgumentParser(prog="wphunter campaign",
                                 description="Cluster infected sites by shared attacker infrastructure.")
    ap.add_argument("reports", nargs="+", help="wphunter JSON reports (outside scans and/or locate); globs ok")
    ap.add_argument("--min-size", type=int, default=2)
    ap.add_argument("--blocklist", help="Write shared attacker domains to this file")
    ap.add_argument("--format", "-f", default="table", choices=["table", "json"])
    ap.add_argument("--output", "-o")
    a = ap.parse_args(argv)
    paths = []
    for r in a.reports:
        paths += sorted(glob.glob(r)) or [r]
    sites = []
    for p in paths:
        try:
            sites.append(load_site(p))
        except (OSError, ValueError, KeyError) as e:
            print(f"[!] skip {p}: {e}", file=sys.stderr)
    clusters = cluster(sites, a.min_size)
    bl = blocklist(clusters)
    if a.blocklist:
        with open(a.blocklist, "w") as f:
            f.write("\n".join(bl) + ("\n" if bl else ""))
    out = {"reports": len(paths), "sites": len({s.name for s in sites}),
           "infected": len({s.name for s in sites if s.infected}),
           "clusters": [c.__dict__ for c in clusters], "blocklist": bl}
    if a.format == "json" or a.output:
        _write_json(out, a.output)
    if a.format == "table":
        c = Console()
        c.print(Panel(f"{out['sites']} sites from {out['reports']} reports, {out['infected']} infected, "
                      f"{len(clusters)} campaign cluster(s)", title="wphunter campaign", border_style="cyan"))
        for i, cl in enumerate(clusters, 1):
            t = Table(title=f"Campaign #{i}: {len(cl.sites)} sites", show_lines=False)
            t.add_column("Sites", style="cyan")
            t.add_column("Shared infrastructure", style="red")
            t.add_column("Brands", style="yellow")
            t.add_row("\n".join(cl.sites[:20]) + ("\n…" if len(cl.sites) > 20 else ""),
                      "\n".join(cl.shared[:12]), ", ".join(cl.brands))
            c.print(t)
        if a.blocklist:
            c.print(f"[green]{len(bl)} domains written to {a.blocklist}[/]")


# ── hunt (batch outside scan) ────────────────────────────────────────────────

def cmd_hunt(argv):
    from detectors.judol import JudolDetector
    ap = argparse.ArgumentParser(prog="wphunter hunt",
                                 description="Outside-scan a list of sites you are authorised to test, then cluster.")
    ap.add_argument("--targets", required=True, help="File with one URL per line")
    ap.add_argument("--out-dir", required=True)
    ap.add_argument("--serp-dir", help="Directory with <host>.txt/.csv/.json index evidence per site")
    ap.add_argument("--max-pages", type=int, default=20, help="Sitemap pages to crawl per site (default 20)")
    ap.add_argument("--delay", type=int, default=300, help="Delay between requests in ms (default 300)")
    a = ap.parse_args(argv)
    os.makedirs(a.out_dir, exist_ok=True)
    with open(a.targets) as f:
        targets = [l.strip() for l in f if l.strip() and not l.startswith("#")]
    written = []
    for i, t in enumerate(targets, 1):
        url = t if "://" in t else "https://" + t
        host = urlparse(url).netloc
        print(f"\n[{i}/{len(targets)}] {url}", file=sys.stderr)
        serp = None
        if a.serp_dir:
            for ext in (".txt", ".csv", ".json"):
                cand = os.path.join(a.serp_dir, host + ext)
                if os.path.exists(cand):
                    serp = cand
        try:
            r = JudolDetector(url, delay_ms=a.delay, serp_file=serp, max_pages=a.max_pages).scan()
        except Exception as e:  # keep the batch going
            print(f"[!] {url}: {e}", file=sys.stderr)
            continue
        p = os.path.join(a.out_dir, host.replace(":", "_") + ".json")
        with open(p, "w", encoding="utf-8") as f:
            json.dump({"judol": r.to_dict()}, f, indent=2, ensure_ascii=False)
        written.append(p)
    print(f"\n[*] {len(written)} report(s) in {a.out_dir}; clustering…", file=sys.stderr)
    if written:
        cmd_campaign(written)


COMMANDS = {"locate": cmd_locate, "campaign": cmd_campaign, "hunt": cmd_hunt}
