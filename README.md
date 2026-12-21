# wphunter

**Hunt cloaked gambling-spam (judol) injections in WordPress: prove them from outside, locate them inside, cluster the campaign.**

[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](https://www.python.org/downloads/)
[![CI](https://github.com/elqahtani/wphunter/actions/workflows/ci.yml/badge.svg)](https://github.com/elqahtani/wphunter/actions)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)

<p align="center">
  <img src="docs/banner.png" alt="wphunter banner" width="600">
</p>

## The problem

Thousands of Indonesian government (`.go.id`) and university (`.ac.id`) sites rank on Google for
"slot gacor" and "togel". Site owners open their homepage, see nothing wrong, and close the ticket.
The spam is **cloaked**: it is served only to whoever the attacker wants to monetise.

Modern judol kits defeat the usual "fetch as Googlebot and diff" check:

| Kit behaviour | What a User-Agent–only checker sees |
|---|---|
| Spam only for **mobile visitors arriving from Google** (redirect to a gambling site) | Clean |
| Spam only for **verified Googlebot IPs** (reverse DNS / Google IP ranges); spoofed bots are bounced to the homepage | Clean |
| Spam stored in the **database** (widgets, options) or a **mu-plugin** hidden from the admin UI | Nothing to point at |

wphunter is built for exactly this.

## How it works

```
 OUTSIDE (no access needed)            INSIDE (read-only server/backup access)      MANY SITES
 ─────────────────────────────         ──────────────────────────────────────      ─────────────────────
 7+ perspectives per URL:              Walk the WordPress root + SQL dump:          Link sites that share:
  browser · mobile · from-Google ·      • cloaking logic (UA / referrer /             • redirect & link domains
  mobile-from-Google · Googlebot ·        verified-Googlebot-IP checks)               • injected script hosts
  Googlebot-smartphone · Bingbot ·      • remote payload loaders, obfuscation         • kit fingerprint (same
  (+ geo egress proxies)                • mu-plugins, PHP in uploads/, .htaccess,       malware, renamed)
                                          auto_prepend, non-stock index.php         → campaign clusters
 Divergence → attributed to its         • spam in wp_options / wp_posts             → shared blocklist
 trigger (device, referrer, crawler)    • drop files matching wordpress.org
                                          checksums (known-good subtraction)
 Index evidence (site: results /
 Search Console) that no spoofed        Outside IOCs are matched inside, so the
 request can reproduce                  file that emits the observed domain is
 → "IP-verified cloaking"               flagged CRITICAL.
```

### 1. Prove it from outside: `--detect-judol`

```bash
python scanner.py --url https://ft.example.ac.id --detect-judol \
    --serp-file evidence.txt          # optional: indexed URLs/titles (ground truth)
    --egress id=socks5://127.0.0.1:1080   # optional: extra vantage point(s)
```

Each finding says **who** gets the spam and **how**:

| Finding | Meaning |
|---|---|
| `conditional_redirect [device+referrer]` | Mobile visitors from Google are sent to a gambling domain (recorded, never contacted) |
| `conditional_content [crawler-ua]` | Crawlers get gambling content humans don't |
| `hidden_page` | Page is 404 for browsers but 200 + gambling for some perspective |
| `fake_bot_gate` | A spoofed Googlebot is bounced to the homepage: the server is checking crawler IPs |
| `ip_verified_cloaking` | Gambling content is indexed for this site, but **no** spoofable perspective can reproduce it |

`--serp-file` accepts a text file (`URL<TAB>title` per line, e.g. copied from a `site:example.ac.id slot`
search), a CSV (e.g. a Search Console *Pages* export) or JSON. With `GOOGLE_CSE_API_KEY`/`GOOGLE_CSE_ID`
set, SERP results are fetched automatically and used the same way.

### 2. Find the source inside: `locate`

```bash
wp db export dump.sql                         # on the server (or use a backup)
python scanner.py locate /var/www/html --sql dump.sql \
    --from-report outside.json --verify-checksums --site ft.example.ac.id
```

```
CRITICAL WH-L01 Cloaking loader that verifies real Googlebot IPs
         wp-content/mu-plugins/wp-cache-helper.php:8
         techniques: IP-verified Googlebot cloaking; remote payload; mu-plugin persistence
         • L10: reverse DNS lookup of visitor IP
         • L22: fetches/includes remote content at runtime
         IOCs: cdn-wdbos-panel.test      kit fingerprint: 0aa713ee6a9e
         fix: Delete wp-content/mu-plugins/wp-cache-helper.php, then rotate credentials …
CRITICAL WH-L07 Conditional rewrite rule (cloaking at web-server level)        .htaccess:3
CRITICAL WH-L09 Gambling spam stored in the database (options)  db:wp_options#widget_custom_html
```

Read-only: nothing on the server is executed or modified. Exit code `2` when a high/critical source is found.

| Rule | Detects |
|---|---|
| WH-L01 | Cloaking code that verifies real Googlebot IPs (reverse DNS, 66.249.x, Google IP lists) |
| WH-L02 | A file that emits a domain observed from outside (`--from-report`) |
| WH-L03 | User-Agent / search-referrer cloaking combined with payload, redirect or obfuscation |
| WH-L04 | Gambling content embedded in code that hooks page output |
| WH-L05 | Obfuscated loaders / remote payloads in suspicious locations |
| WH-L06 | Other suspicious PHP (mu-plugins, web root, uploads) |
| WH-L07 | `.htaccess` rewrites gated on UA / referrer / IP |
| WH-L08 | `auto_prepend_file` / `auto_append_file` loaders |
| WH-L09 | Spam or hijacked `siteurl`/`home` in the database |
| WH-L10 | Extra PHP files in `wp-admin/` / `wp-includes/` (with `--verify-checksums`) |

### 3. Cluster the campaign: `campaign` / `hunt`

```bash
python scanner.py campaign reports/*.json --blocklist judol-infra.txt
python scanner.py hunt --targets authorised-sites.txt --out-dir reports/   # batch outside scan + cluster
```

Sites are linked only by **strong** indicators (destination/script domains, kit fingerprints). Shared
operator brand names are shown but never link sites on their own.

> **Scope and ethics.** Only scan sites you own or are authorised to assess. `hunt` performs ordinary
> page requests with a delay; it does not exploit anything and does not follow redirects off-site.
> Report findings on government/education sites through the national CSIRT (e.g. BSSN / ID-SIRTII).

## Try it in 60 seconds (lab, no Docker)

```bash
pip install -r requirements.txt
./lab/demo.sh
```

The lab ([lab/](lab/)) contains a cloaking simulator that reproduces UA, referrer and IP-verified kits on
`127.0.0.1`, and an inert infected WordPress tree. The demo shows the legacy UA-only diff reporting
**CLEAN** while wphunter proves the infection, locates five planted sources and clusters two sites
infected with the same renamed kit.

## Validation so far

| Test | Result |
|---|---|
| Lab kit with IP-verified + referrer cloaking | Legacy UA diff: **CLEAN**. wphunter: conditional redirect, fake-bot gate, `ip_verified_cloaking` |
| `locate` on clean WordPress 6.4.3 + Wordfence, Yoast SEO, Elementor, LiteSpeed Cache, Redirection (4,592 files) | **0 findings** (also 0 without `--verify-checksums`) |
| Same install with 5 planted sources (mu-plugin, tampered plugin, extra core file, `.htaccess`, PHP in uploads) | **5 / 5 found**, 0 false positives; `--verify-checksums` skips the 4,591 untouched files |

Real-world numbers on live infections are still to come (see [docs/ARSENAL.md](docs/ARSENAL.md)).

## Supporting features

Kept because they help explain **how** the site got infected; not the focus of the tool:

- CVE lookup for plugins/themes/core (WPVulnerability.net, WPScan) to point at the likely entry vector
- Public exploit / POC lookup (CISA KEV, EPSS, Exploit-DB, nomi-sec, Nuclei, NVD)
- Optional Claude summary of findings (`--ai`)

---

## Full feature reference

### Vulnerability Scanning
- **Offline scanning** — no access to your WordPress site required, just the plugin/theme list
- **Remote scanning** — scan a live WordPress site by URL with automatic fingerprinting
- **Plugins, themes & core** — scan all three WordPress component types for known CVEs
- **Multiple vulnerability sources** — WPScan API, WPVulnerability.net, or both combined
- **Free by default** — WPVulnerability.net requires no API key and aggregates 6 databases (CVE, WPScan, Wordfence, Patchstack, EUVD, JVN)
- **Smart deduplication** — when using both sources, duplicates are merged keeping the richest data
- **Version-aware matching** — only reports vulnerabilities that affect your installed version

### Judol (Gambling Spam) Detection
- **200+ known operator brands** — database of judol brands (WDBOS, Arena303, Slot88, etc.) sourced from law enforcement raids, security research, and hacker databases
- **Full sitemap crawling** — crawls every page in the WordPress sitemap to find hidden infections
- **Cloaking detection** — compares Googlebot vs human responses to detect SEO cloaking
- **Hidden element analysis** — finds CSS-hidden gambling content (display:none, position:absolute, font-size:0, opacity:0)
- **Suspicious link/script detection** — identifies gambling domains, external scripts, and hacker C2 infrastructure
- **Keyword database** — high/medium/low confidence keyword matching with multilingual support (Indonesian, English, Polish)

### AI-Powered Analysis (Claude)
- **Intelligent threat assessment** — Claude AI analyzes scan findings and provides structured security reports
- **Executive summaries** — bilingual (English + Bahasa Indonesia) summaries for non-technical stakeholders
- **Infection vector analysis** — AI identifies the likely attack vector based on detected vulnerabilities and infection patterns
- **Actionable remediation steps** — prioritized, step-by-step cleanup instructions tailored to the specific infection
- **Two auth options** — use your Anthropic API key (pay-per-token, Sonnet 4) or Claude Pro/Max subscription via Claude Code SDK (no extra cost)
- **Token usage tracking** — shows input/output tokens and estimated cost after each AI call

### POC / Exploit Lookup
- **Public exploit detection** — checks if ready-to-use exploit code exists for each CVE found
- **6 free sources** — Shodan CVEDB, CISA KEV, Exploit-DB, nomi-sec PoC-in-GitHub, Nuclei Templates, NVD exploit references
- **EPSS scoring** — exploit probability (0–100%) from the authoritative **FIRST.org** EPSS API (batched + cached); Shodan CVEDB is a per-CVE fallback
- **CISA KEV matching** — flags CVEs that are actively exploited in the wild (patch immediately)
- **Fix-first prioritization** — joins CVSS + KEV + EPSS + public-exploit signals into one ranked, plugin-named list (tiers P0–P3) so a medium-CVSS *exploited* flaw is surfaced above an untouched critical
- **Priority classification** — each CVE is classified: Exploited in Wild > Public Exploit > Public POC > Nuclei Template > Exploit Refs > No Known POC
- **Smart caching** — CISA KEV catalog (24h TTL), EPSS scores (24h TTL) and Exploit-DB CSV (7d TTL) are cached locally in `~/.wphunter/cache/`
- **No API keys needed** — all 6 sources are free and require no authentication

### General
- **Multiple input formats** — simple CSV, `wp-cli` CSV output, or tab-separated
- **Multiple output formats** — terminal table, JSON, or CSV
- **NVD enrichment** — optionally fetches CVSS scores from NIST NVD for entries missing scores
- **Concurrent requests** — parallel API calls with `--threads` for fast scanning of large lists
- **API key rotation** — rotate multiple WPScan API keys to bypass the 25 req/day limit
- **Severity filtering** — `--min-severity` flag for CI/CD pipelines
- **CI/CD friendly** — exits with code 1 when vulnerabilities are found, code 2 for judol infection

## Quick Start

### Installation

```bash
git clone https://github.com/elqahtani/wphunter.git
cd wphunter
pip install -r requirements.txt
```

### Basic Scan (no API key needed)

```bash
python scanner.py -i plugins.csv
```

That's it. This uses WPVulnerability.net which is completely free.

### With POC Lookup

```bash
# Check if public exploits exist for discovered CVEs
python scanner.py -i plugins.csv --poc
```

### Remote Scan (from URL)

```bash
# Scan a live WordPress site
python scanner.py --url https://example.com

# With judol detection
python scanner.py --url https://example.com --detect-judol

# Full scan: aggressive + POC lookup + judol + AI analysis
python scanner.py --url https://example.com --aggressive --poc --detect-judol --ai
```

### Get Your Plugin/Theme List & Core Version

On your WordPress server:

```bash
# Plugins
wp plugin list --format=csv > plugins.csv

# Themes
wp theme list --format=csv > themes.csv

# Core version
wp core version
# Output: 6.4.3
```

Transfer the CSV files to your machine (scp, rsync, copy-paste). Then scan.

## Usage

### Offline Scanning (from exported lists)

```bash
# Scan plugins with free source (default)
python scanner.py -i plugins.csv

# Scan themes
python scanner.py -i themes.csv --type theme

# Scan WordPress core version
python scanner.py --wp-version 6.4.3

# Combined: plugins + core
python scanner.py -i plugins.csv --wp-version 6.4.3

# Combined: themes + core
python scanner.py -i themes.csv --type theme --wp-version 6.4.3

# Scan with WPScan API
python scanner.py -i plugins.csv --source wpscan

# Maximum coverage: both sources, deduplicated
python scanner.py -i plugins.csv --source both

# JSON output
python scanner.py -i plugins.csv -f json -o report.json

# CSV output for spreadsheets
python scanner.py -i plugins.csv -f csv -o report.csv

# Skip NVD enrichment (faster)
python scanner.py -i plugins.csv --no-enrich

# Parallel requests (faster for large lists)
python scanner.py -i plugins.csv --threads 10

# Only critical + high (CI/CD: fail build on serious vulns only)
python scanner.py -i plugins.csv --min-severity high

# POC lookup: check if public exploits exist for found CVEs
python scanner.py -i plugins.csv --poc

# POC lookup + both sources + core version
python scanner.py -i plugins.csv --wp-version 6.4.3 --source both --poc

# POC lookup with JSON output
python scanner.py -i plugins.csv --poc --format json -o report.json
```

### Remote Scanning (from URL)

```bash
# Fingerprint a WordPress site and scan detected plugins/themes
python scanner.py --url https://example.com

# Aggressive mode: brute-force top 100 plugins
python scanner.py --url https://example.com --aggressive

# Add judol (gambling spam) detection
python scanner.py --url https://example.com --detect-judol

# Full scan: aggressive + POC lookup + judol + AI analysis
python scanner.py --url https://example.com --aggressive --poc --detect-judol --ai

# Custom delay between requests (ms)
python scanner.py --url https://example.com --aggressive --delay 200

# Skip confirmation prompt
python scanner.py --url https://example.com --yes
```

### Authentication (for AI analysis)

```bash
# Connect with Anthropic API key
python scanner.py connect

# Check auth status
python scanner.py auth-status

# Disconnect
python scanner.py disconnect
```

### CLI Options

| Flag | Default | Description |
|------|---------|-------------|
| `-i, --input` | — | Plugin/theme list file path |
| `-t, --type` | `plugin` | Component type: `plugin` or `theme` |
| `--wp-version` | — | WordPress core version to scan (e.g. `6.4.3`) |
| `--url` | — | WordPress site URL for remote scanning |
| `-s, --source` | `wpvulndb` | Vulnerability source: `wpscan`, `wpvulndb`, or `both` |
| `-f, --format` | `table` | Output format: `table`, `json`, or `csv` |
| `-o, --output` | *(stdout)* | Write results to file |
| `--no-enrich` | `false` | Skip NVD CVSS enrichment |
| `--no-banner` | `false` | Skip ASCII banner |
| `--threads` | `1` | Number of concurrent API requests |
| `--min-severity` | — | Minimum severity: `critical`, `high`, `medium`, or `low` |
| `--aggressive` | `false` | Aggressive plugin enumeration (remote scan) |
| `--delay` | `100` | Delay between requests in ms (remote scan) |
| `--detect-judol` | `false` | Enable judol (gambling spam) detection |
| `--poc` | `false` | Look up public exploits/POCs for discovered CVEs |
| `--ai` | `false` | Enable AI-powered analysis (requires auth) |
| `--ai-model` | `claude-sonnet-4-20250514` | Claude model for AI analysis |
| `--yes` | `false` | Skip confirmation prompts |

At least one of `--input`, `--wp-version`, or `--url` is required.

### Subcommands

| Command | Description |
|---------|-------------|
| `connect` | Set up Anthropic API authentication |
| `auth-status` | Show current authentication status |
| `disconnect` | Remove saved credentials |

## Input Formats

The tool auto-detects the format from your file. The same formats work for both plugins and themes.

**Simple CSV** (manual):
```
elementor,3.6.0
contact-form-7,5.5.0
woocommerce,6.0.0
```

**wp-cli CSV output** (`wp plugin list --format=csv` or `wp theme list --format=csv`):
```
name,status,update,version,update_version,auto_update
elementor,active,none,3.6.0,,off
contact-form-7,active,none,5.5.0,,off
```

**Tab-separated** (`wp plugin list` or `wp theme list`):
```
elementor	active	none	3.6.0
contact-form-7	active	none	5.5.0
```

Lines starting with `#` are treated as comments and ignored.

## Vulnerability Sources

| Source | Vulns Found* | API Key? | Rate Limit | Databases |
|--------|:-----------:|:--------:|:----------:|-----------|
| **WPVulnerability.net** | 108 | No | None | CVE + WPScan + Wordfence + Patchstack + EUVD + JVN |
| **WPScan API** | 74 | Required | 25 req/day/key | WPScan curated database |
| **Both (deduplicated)** | 120 | WPScan only | Combined | All of the above |

*\*Tested with the same 8 plugins (elementor, woocommerce, jetpack, etc.)*

**Recommendation:** use `--source both` for maximum coverage. The tool deduplicates automatically.

### WPScan API Setup

1. Register a free account at [wpscan.com](https://wpscan.com/register)
2. Get your API token (25 requests/day on free tier)
3. Set the environment variable:

```bash
export WPSCAN_API_KEYS="your_key_here"
```

**Key rotation:** register multiple accounts and provide comma-separated keys:

```bash
export WPSCAN_API_KEYS="key1,key2,key3"
```

The tool rotates between keys using round-robin and automatically skips exhausted ones.

### NVD Enrichment (Optional)

Some vulnerability entries are missing CVSS scores. The tool can fetch them from NIST NVD:

```bash
# Without key: 1 request per 6 seconds
python scanner.py -i plugins.csv

# With key: 10x faster
export NVD_API_KEY="your_nvd_key"
python scanner.py -i plugins.csv
```

Get a free NVD API key at [nvd.nist.gov](https://nvd.nist.gov/developers/request-an-api-key).

Skip enrichment entirely with `--no-enrich`.

## Output

### Table (default)

<p align="center">
  <img src="docs/output.png" alt="wphunter table output" width="700">
</p>

Color-coded severity levels with CVSS scores, fix versions, and a summary panel.

<details>
<summary>Full scan output (text)</summary>

```
┬ ┬┌─┐┬ ┬┬ ┬┌┐┌┌┬┐┌─┐┬─┐
│││├─┘├─┤│ ││││ │ ├┤ ├┬┘
└┴┘┴  ┴ ┴└─┘┘└┘ ┴ └─┘┴└─

WordPress Plugin, Theme & Core Vulnerability Scanner
Sources: WPScan API | WPVulnerability.net | NVD

[*] Found 8 plugins in live-plugins.csv
    akismet@5.3.1
    all-in-one-seo-pack@4.2.0
    elementor@3.6.0
    hello@1.7.2
    jetpack@11.0
    really-simple-ssl@6.0.0
    updraftplus@1.22.24
    woocommerce@6.0.0

[*] --- WPVulnerability.net ---
[*] WPVulnerability.net: free API, no key required
    [+] akismet@5.3.1: 0 vulns
    [+] all-in-one-seo-pack@4.2.0: 10 vulns
    [+] elementor@3.6.0: 31 vulns
    [+] hello@1.7.2: 0 vulns
    [+] jetpack@11.0: 16 vulns
    [+] really-simple-ssl@6.0.0: 4 vulns
    [+] updraftplus@1.22.24: 12 vulns
    [+] woocommerce@6.0.0: 35 vulns
[*] WPVulnerability.net: 108 vulnerabilities

  wphunter -- live-plugins.csv (Critical + High)
┏━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━┳━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━┓
┃ CVE              ┃ Plugin                  ┃  CVSS  ┃  Severity  ┃ Summary                                ┃ Fix      ┃
┡━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━╇━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━┩
│ CVE-2023-48777   │ elementor@3.6.0         │ 9.9 C  │  CRITICAL  │ Contributor+ Arbitrary File Upload to  │ 3.18.2   │
│                  │                         │        │            │ RCE                                    │          │
├──────────────────┼─────────────────────────┼────────┼────────────┼────────────────────────────────────────┼──────────┤
│ CVE-2024-10924   │ really-simple-ssl@6.0.0 │ 9.8 C  │  CRITICAL  │ Authentication Bypass (admin takeover) │ 9.1.1.1  │
├──────────────────┼─────────────────────────┼────────┼────────────┼────────────────────────────────────────┼──────────┤
│ CVE-2022-1329    │ elementor@3.6.0         │ 8.8 H  │    HIGH    │ Subscriber+ Arbitrary File Upload      │ 3.6.2    │
├──────────────────┼─────────────────────────┼────────┼────────────┼────────────────────────────────────────┼──────────┤
│ CVE-2024-10957   │ updraftplus@1.22.24     │ 8.8 H  │    HIGH    │ PHP Object Injection via Backup        │ 1.24.12  │
├──────────────────┼─────────────────────────┼────────┼────────────┼────────────────────────────────────────┼──────────┤
│ CVE-2024-24934   │ elementor@3.6.0         │ 8.5 H  │    HIGH    │ Contributor+ Arbitrary File Upload     │ 3.19.1   │
├──────────────────┼─────────────────────────┼────────┼────────────┼────────────────────────────────────────┼──────────┤
│ CVE-2023-47504   │ elementor@3.6.0         │ 7.5 H  │    HIGH    │ Missing Authorization to Setting       │ 3.16.5   │
│                  │                         │        │            │ Change                                 │          │
├──────────────────┼─────────────────────────┼────────┼────────────┼────────────────────────────────────────┼──────────┤
│ CVE-2023-32960   │ updraftplus@1.22.24     │ 7.1 H  │    HIGH    │ Sensitive Data Exposure via Backup Log │ 1.23.4   │
└──────────────────┴─────────────────────────┴────────┴────────────┴────────────────────────────────────────┴──────────┘

  Total: 108 vulnerabilities (2 CRITICAL, 5 HIGH, 37 MEDIUM, 1 LOW)
  Source: wpvulndb (WPVulnerability.net)
  Recommended: elementor -> 3.18.2, really-simple-ssl -> 9.1.1.1
```
</details>

### JSON

```bash
python scanner.py -i plugins.csv -f json -o report.json
```

<details>
<summary>Example JSON output</summary>

```json
{
  "scan": {
    "input_file": "plugins.csv",
    "source": "wpvulndb",
    "type": "wordpress"
  },
  "summary": {
    "total": 108,
    "critical": 2,
    "high": 5,
    "medium": 37,
    "low": 1,
    "unknown": 63
  },
  "vulnerabilities": [
    {
      "plugin": "elementor",
      "version": "3.6.0",
      "cve_id": "CVE-2023-48777",
      "cvss_score": 9.9,
      "severity": "CRITICAL",
      "summary": "Contributor+ Arbitrary File Upload to RCE",
      "fix_version": "3.18.2",
      "url": "https://nvd.nist.gov/vuln/detail/CVE-2023-48777",
      "source": "wpvulndb",
      "references": [
        "https://www.wordfence.com/threat-intel/vulnerabilities/id/...",
        "https://patchstack.com/database/vulnerability/elementor/..."
      ]
    },
    {
      "plugin": "really-simple-ssl",
      "version": "6.0.0",
      "cve_id": "CVE-2024-10924",
      "cvss_score": 9.8,
      "severity": "CRITICAL",
      "summary": "Authentication Bypass (admin takeover)",
      "fix_version": "9.1.1.1",
      "url": "https://nvd.nist.gov/vuln/detail/CVE-2024-10924",
      "source": "wpvulndb",
      "references": ["..."]
    }
  ]
}
```
</details>

### CSV

```bash
python scanner.py -i plugins.csv -f csv -o report.csv
```

Opens in any spreadsheet application. References are semicolon-separated within cells.

### POC Lookup Output

When using `--poc`, an additional table shows exploit/POC availability for each CVE:

```
                         POC / Exploit Lookup
┌──────────────────┬──────┬────────────────────┬─────────────────────────┐
│ CVE              │ EPSS │ Status             │ Details                 │
├──────────────────┼──────┼────────────────────┼─────────────────────────┤
│ CVE-2023-48777   │ 0.94 │ 🔴 EXPLOITED IN    │ CISA KEV, 3 GitHub      │
│                  │      │    WILD            │ repos (★47)             │
├──────────────────┼──────┼────────────────────┼─────────────────────────┤
│ CVE-2024-27956   │ 0.91 │ 🟠 PUBLIC EXPLOIT  │ EDB-51942               │
├──────────────────┼──────┼────────────────────┼─────────────────────────┤
│ CVE-2023-6553    │ 0.72 │ 🟡 PUBLIC POC      │ 5 GitHub repos (★47)    │
├──────────────────┼──────┼────────────────────┼─────────────────────────┤
│ CVE-2024-1234    │ 0.15 │ 🟡 NUCLEI TEMPLATE │ nuclei template         │
├──────────────────┼──────┼────────────────────┼─────────────────────────┤
│ CVE-2024-5678    │ 0.03 │ ⚪ NO KNOWN POC    │ —                       │
└──────────────────┴──────┴────────────────────┴─────────────────────────┘

  3/5 CVEs have public exploits or POCs
  1 CVE actively exploited in the wild (CISA KEV)
  Top EPSS: CVE-2023-48777 (94% exploit probability)
```

**POC Status Classification (priority order):**

| Status | Icon | Source | Meaning |
|--------|------|--------|---------|
| Exploited in Wild | 🔴 | CISA KEV | Actively exploited, patch ASAP |
| Public Exploit | 🟠 | Exploit-DB | Ready-to-use exploit code exists |
| Public POC | 🟡 | nomi-sec PoC-in-GitHub | POC repository on GitHub |
| Nuclei Template | 🟡 | nuclei-templates | Detection template exists |
| Exploit Refs | 🔵 | NVD API | References tagged "Exploit" |
| No Known POC | ⚪ | (none matched) | No public exploit found |

**EPSS** (Exploit Prediction Scoring System) indicates the probability a CVE will be exploited in the next 30 days. Scores above 0.5 (50%) are highlighted in red.

<details>
<summary>JSON output with POC data</summary>

When using `--poc --format json`, a `poc` key is added:

```json
{
  "scan": { "..." : "..." },
  "summary": { "..." : "..." },
  "vulnerabilities": ["..."],
  "poc": {
    "CVE-2023-48777": {
      "cve_id": "CVE-2023-48777",
      "status": "EXPLOITED IN WILD",
      "epss_score": 0.9421,
      "epss_percentile": 0.9935,
      "exploited_in_wild": true,
      "ransomware_use": "Known",
      "exploit_db": [{"id": "51234", "title": "Elementor RCE", "url": "..."}],
      "github_pocs": [{"url": "...", "name": "user/repo", "stars": 47, "description": "..."}],
      "has_nuclei_template": true,
      "nuclei_template_url": "https://raw.githubusercontent.com/...",
      "nvd_exploit_refs": ["https://..."]
    },
    "CVE-2024-5678": {
      "cve_id": "CVE-2024-5678",
      "status": "NO KNOWN POC",
      "epss_score": 0.03,
      "exploited_in_wild": false,
      "exploit_db": [],
      "github_pocs": [],
      "has_nuclei_template": false
    }
  }
}
```
</details>

## Exit Codes

| Code | Meaning |
|:----:|---------|
| `0` | Clean — no vulnerabilities or infections found |
| `1` | Vulnerabilities found |
| `2` | Judol (gambling spam) infection detected |

Use this in CI/CD pipelines to fail builds when vulnerable plugins are detected. Combine with `--min-severity high` to only fail on critical and high severity vulnerabilities.

## Severity Levels

Based on CVSS v3 scores:

| Level | CVSS Range | Indicator |
|-------|:----------:|:---------:|
| Critical | 9.0 - 10.0 | `9.8 C` |
| High | 7.0 - 8.9 | `8.8 H` |
| Medium | 4.0 - 6.9 | `5.3 M` |
| Low | 0.1 - 3.9 | `2.1 L` |
| Unknown | No score | `? ?` |

## How It Works

### Mode 1: Offline (from exported lists)

```
  [WordPress Server]              [Your Machine]
        |                              |
   wp plugin list                  wphunter/
   wp theme list                    scanner.py
   wp core version                     |
        |                              v
        v                     +------------------+
  +--------------+            | Parse plugins/   |
  | plugins.csv  | --------> | themes from      |
  | themes.csv   |    scp    | CSV/TXT          |
  | core: 6.4.3  |           +---+----+---------+
  +--------------+                |    |
                     +------------+    +--------+
                     |                          |
                     v                          v
            +----------------+       +-----------------+
            | WPVulnerability|       |   WPScan API    |
            | .net (FREE)    |       |   (API key)     |
            +-------+--------+       +--------+--------+
                    |                          |
                    v                          v
              [Deduplicate + NVD Enrich] --> [POC Lookup (--poc)] --> [Table/JSON/CSV]
```

### Mode 2: Remote (from URL)

```
  [Target WordPress Site]          [Your Machine]
        |                              |
        |  <--- HTTP requests ---  scanner.py --url
        |                              |
        v                              v
  +--------------+            +------------------+
  | HTML source  | --------> | Remote Scanner   |
  | REST API     |            | (fingerprint)    |
  | readme.txt   |            +--------+---------+
  +--------------+                     |
                              +--------+--------+
                              |                 |
                              v                 v
                     +-----------------+  +-------------+
                     | Vuln Scanning   |  | Judol       |
                     | (same as above) |  | Detection   |
                     +--------+--------+  +------+------+
                              |                  |
                              v                  v
                     [Combined Report: vulns + POC + judol + AI]
```

### Full Site Audit Example

```bash
# On WordPress server: export everything
wp plugin list --format=csv > plugins.csv
wp theme list --format=csv > themes.csv
wp core version > wp-version.txt

# On your machine: scan all components
WP_VER=$(cat wp-version.txt)

# Plugins + core + POC lookup
python scanner.py -i plugins.csv --wp-version $WP_VER --source both --poc

# Themes (separate run because --type is different)
python scanner.py -i themes.csv --type theme --source both --poc
```

## Project Structure

```
wphunter/
├── scanner.py              # CLI entry point
├── config.py               # API keys, URLs, rate limits
├── models.py               # VulnResult dataclass
├── reporter.py             # Output: table, JSON, CSV, judol reports
├── auth.py                 # Authentication system (API key, OAuth)
├── requirements.txt        # requests, rich, beautifulsoup4, lxml, claude-agent-sdk
├── .env.example            # Environment variable template
├── apis/
│   ├── wpscan.py           # WPScan API v3 client
│   ├── wpvulndb.py         # WPVulnerability.net client
│   ├── nvd.py              # NVD CVSS enrichment
│   ├── poc_lookup.py       # POC/exploit lookup (6 sources)
│   ├── ai_analyzer.py      # Claude AI analysis
│   └── token_tracker.py    # API token usage & cost tracking
├── parsers/
│   ├── wordpress.py        # Plugin/theme list parser (3 formats)
│   └── remote.py           # Remote WordPress fingerprinting
├── detectors/
│   └── judol.py            # Judol (gambling spam) injection detector
├── tests/                  # pytest test suite (111 tests)
├── test_fixtures/          # HTML fixtures for testing
├── docker-test/            # Docker WordPress for testing
│   └── docker-compose.yml
└── .github/workflows/
    └── ci.yml              # GitHub Actions CI (Python 3.10-3.13)
```

## Docker Test Environment

Want to test with a real WordPress? Spin one up with Docker:

```bash
cd docker-test
docker compose up -d db wordpress

# Install WordPress
docker compose run --rm wpcli core install \
  --url=http://localhost:8888 \
  --title="Test Site" \
  --admin_user=admin \
  --admin_password=admin123 \
  --admin_email=admin@test.local \
  --skip-email

# Install some old plugins
docker compose run --rm wpcli plugin install elementor --version=3.6.0 --activate
docker compose run --rm wpcli plugin install contact-form-7 --version=5.5.0 --activate
docker compose run --rm wpcli plugin install woocommerce --version=6.0.0 --activate

# Export and scan
docker compose run --rm wpcli plugin list --format=csv > live-plugins.csv
docker compose run --rm wpcli theme list --format=csv > live-themes.csv
WP_VER=$(docker compose run --rm wpcli core version | tr -d '\r')
cd ..

# Scan plugins + core
python scanner.py -i docker-test/live-plugins.csv --wp-version $WP_VER --source both

# Scan themes
python scanner.py -i docker-test/live-themes.csv --type theme --source both
```

## POC / Exploit Lookup

After vulnerability scanning, the `--poc` flag checks whether public exploit code or proof-of-concept exists for each discovered CVE. This helps prioritize patching — a CVE with a ready-to-use exploit is far more dangerous than one with no known POC.

### How It Works

The tool queries **6 free public sources** (no API keys required):

| Source | What It Provides | Cache |
|--------|-----------------|-------|
| **FIRST.org EPSS** | EPSS score (exploit probability) — authoritative, batched | Local, 24h TTL |
| **Shodan CVEDB** | EPSS fallback + KEV flag | Live per-CVE |
| **CISA KEV** | Actively exploited in the wild confirmation | Local, 24h TTL (~2MB) |
| **Exploit-DB** | Ready-to-use exploit code entries | Local, 7d TTL (~12MB) |
| **nomi-sec PoC-in-GitHub** | GitHub POC repositories with star counts | Live per-CVE |
| **Nuclei Templates** | Detection template existence | Live HEAD check |
| **NVD API** | References tagged "Exploit" | Live per-CVE |

On first run, CISA KEV, EPSS and Exploit-DB are downloaded and cached in `~/.wphunter/cache/`. Subsequent runs reuse the cache until TTL expires.

**Attribution:** EPSS data is provided by the [FIRST.org EPSS project](https://www.first.org/epss/) (attribution requested for use in a product). CISA KEV is a U.S. Government work in the public domain.

### Rate Limiting

- **Shodan CVEDB / nomi-sec**: 0.5s between requests (conservative)
- **NVD API**: Uses existing NVD rate limit (6s without key, 0.6s with key)
- **Nuclei / KEV / Exploit-DB**: No per-request limit (cached or HEAD-only)

For a scan with ~20 CVEs, total POC lookup time is approximately 30–40 seconds.

### Usage

```bash
# Basic POC lookup
python scanner.py -i plugins.csv --poc

# Combined with remote scan
python scanner.py --url https://example.com --poc -y

# Skip NVD enrichment but still do POC lookup
python scanner.py -i plugins.csv --no-enrich --poc

# Full pipeline: both sources + POC + judol + AI
python scanner.py --url https://example.com --source both --poc --detect-judol --ai -y
```

## Judol Detection

> **What is Judol?** "Judol" (judi online) is a massive attack campaign targeting WordPress sites, especially in Indonesia and Southeast Asia. Attackers compromise WordPress sites and inject **hidden gambling spam content** to manipulate search engine rankings. The site owner often doesn't notice because the gambling content is invisible to human visitors — it only appears to search engine crawlers (Googlebot).

### What This Tool Detects

wphunter's `--detect-judol` flag checks whether a WordPress site **has already been infected** with gambling spam injection. It does NOT prevent attacks — it detects existing infections so you can clean them up.

The detection works across **all pages** via WordPress sitemap crawling, not just the homepage.

### Detection Layers

| Layer | What it checks | How |
|-------|---------------|-----|
| **1. SERP Check** | Are gambling pages indexed on Google? | Queries Google CSE API or generates manual search URLs |
| **2. Cloaking** | Does the site serve different content to Googlebot? | Compares responses with human vs Googlebot User-Agent |
| **3. Content Analysis** | Is there hidden gambling content in pages? | Scans for keywords, hidden CSS elements, suspicious links |
| **4. Sitemap Crawl** | Are individual pages infected? | Fetches sitemap.xml/wp-sitemap.xml, crawls pages, analyzes each |
| **5. Spam Directories** | Did attackers create gambling directories? | HEAD requests to common spam paths (/slot/, /togel/, /casino/, etc.) |
| **6. AI Analysis** | Deeper contextual analysis (optional) | Sends findings to Claude API for expert-level assessment |

### Usage

```bash
# Basic judol scan
python scanner.py --url https://example.com --detect-judol

# With AI analysis
python scanner.py --url https://example.com --detect-judol --ai

# Full scan: vuln + judol + aggressive fingerprint
python scanner.py --url https://example.com --aggressive --detect-judol

# JSON output for integration
python scanner.py --url https://example.com --detect-judol -f json -o report.json
```

### Attack Vectors (How Sites Get Infected)

wphunter also helps identify **how** the attacker likely got in by scanning for known CVEs in your plugins, themes, and WordPress core. Common attack vectors for judol injection:

| Attack Vector | Example | wphunter detects? |
|---------------|---------|:-----------------:|
| **Vulnerable plugins** | Elementor RCE (CVE-2023-48777, CVSS 9.9) | Yes — `--url` or `-i plugins.csv` |
| **Vulnerable themes** | Theme file upload vulnerabilities | Yes — `--type theme` |
| **Outdated WordPress core** | Core XSS/CSRF/auth bypass | Yes — `--wp-version` or auto-detected via `--url` |
| **Authentication bypass** | Really Simple SSL (CVE-2024-10924, CVSS 9.8) | Yes — CVE scanning |
| **Weak credentials** | Brute-forced admin password | No — use Wordfence/WPScan |
| **Compromised hosting** | Shared hosting neighbor attack | No — server-level check needed |
| **Supply chain** | Nulled/pirated plugins/themes | No — requires filesystem access |
| **File upload abuse** | Malicious files in wp-content/uploads/ | No — requires filesystem access |
| **Database injection** | Modified wp_options, wp_posts | No — requires database access |

> **Important:** wphunter detects the **infection** and identifies **possible** attack vectors through CVE scanning, but it cannot determine the **exact** entry point with certainty. A full forensic investigation requires server access.

### Remediation Guide (If Infected)

If wphunter reports your site as INFECTED, follow these steps:

**1. Immediate Actions**
- Take a **full backup** of the site (files + database) before making changes — you may need it for forensics
- Put the site in **maintenance mode** to stop serving gambling content to Google

**2. Remove the Infection**
- Check `wp-content/mu-plugins/` — attackers commonly drop auto-loading PHP files here
- Check `wp-content/uploads/` — look for `.php` files (there should be none in uploads)
- Check modified theme files: `functions.php`, `header.php`, `footer.php`, `index.php`
- Check `.htaccess` in the root and `wp-content/` — look for suspicious rewrite rules
- Search the database `wp_options` table for suspicious entries:
  ```sql
  SELECT * FROM wp_options WHERE option_value LIKE '%slot%' OR option_value LIKE '%togel%' OR option_value LIKE '%gacor%';
  ```
- Check `wp_posts` and `wp_postmeta` for injected gambling content:
  ```sql
  SELECT ID, post_title FROM wp_posts WHERE post_content LIKE '%slot gacor%' OR post_content LIKE '%judi online%';
  ```

**3. Close the Attack Vector**
- **Update all plugins** to latest versions — `wp plugin update --all`
- **Update all themes** — `wp theme update --all`
- **Update WordPress core** — `wp core update`
- **Delete unused plugins and themes** — attackers often exploit inactive but installed components
- Consider **replacing WordPress core files** entirely: `wp core download --force`

**4. Secure Credentials**
- **Change all WordPress admin passwords** — assume they are compromised
- **Change database password** and update `wp-config.php`
- **Regenerate WordPress salts** — add new salts from [api.wordpress.org/secret-key](https://api.wordpress.org/secret-key/1.1/salt/)
- **Change hosting/FTP/SSH passwords**
- **Review user accounts** — delete any unknown admin users:
  ```sql
  SELECT * FROM wp_users;
  SELECT * FROM wp_usermeta WHERE meta_key = 'wp_capabilities' AND meta_value LIKE '%administrator%';
  ```

**5. Harden the Site**
- Install a security plugin (Wordfence, Sucuri, or iThemes Security)
- Enable two-factor authentication for all admin accounts
- Disable file editing in WordPress: add `define('DISALLOW_FILE_EDIT', true);` to `wp-config.php`
- Set correct file permissions: directories `755`, files `644`, `wp-config.php` `440`
- Block PHP execution in uploads: add `php_flag engine off` to `wp-content/uploads/.htaccess`

**6. Request Re-indexing**
- Submit a **reconsideration request** in Google Search Console if your site was flagged
- Use the **URL Inspection tool** to request re-crawling of cleaned pages
- Monitor Google Search Console for "Security Issues" warnings

### AI Analysis Setup

To use `--ai`, you need either an **Anthropic API key** or a **Claude Code OAuth token**:

```bash
# Option 1: API key (pay-per-token)
export ANTHROPIC_API_KEY="sk-ant-api03-..."

# Option 2: OAuth token (uses Claude Pro/Max subscription quota)
python scanner.py connect
# -> Select option [2] and paste your OAuth token
# -> Get token via: claude setup-token

# Option 3: Interactive setup (saves to ~/.wphunter/auth.json)
python scanner.py connect
```

**Two authentication paths:**

| Auth Method | How It Works | Model |
|---|---|---|
| **API Key** (`sk-ant-api03-*`) | Direct Anthropic API calls | Claude Sonnet 4 (any model via `--ai-model`) |
| **OAuth Token** (`sk-ant-oat01-*`) | Via Claude Agent SDK → Claude Code CLI | Claude Sonnet 4 (uses subscription quota) |

Get an API key at [console.anthropic.com](https://console.anthropic.com/), or use your Claude Pro/Max subscription via OAuth. Both paths are included in `requirements.txt`.

### Docker Test Environment (Judol Simulation)

The `docker-test/` directory includes a test malware file (`judol-infection.php`) that simulates a real judol attack for testing purposes. See `docker-test/test-commands.sh` for the full test procedure.

## Limitations

- **Known CVEs only** — this tool checks public vulnerability databases. It cannot detect zero-day vulnerabilities, custom code bugs, or misconfigurations.
- **Slugs must match** — the slug in your CSV must match the WordPress.org slug (e.g., `wordpress-seo` not `yoast-seo` for plugins).
- **Remote scanning is best-effort** — not all plugins/themes can be detected from the HTML source. Use aggressive mode (`--aggressive`) for broader coverage.
- **Judol detection is heuristic-based** — may produce false positives on sites with legitimate gambling content.
- **No filesystem access** — wphunter works externally. It cannot check uploaded files, database entries, or server configurations. For deep forensics, you need server-side tools like Wordfence CLI or manual investigation.
- **Sitemap required for full page crawl** — if the site has no sitemap.xml or wp-sitemap.xml, only the homepage and common spam directories are checked.

## Requirements

- Python 3.10+
- `requests` >= 2.28.0
- `rich` >= 13.0.0
- `beautifulsoup4` >= 4.12 (for HTML parsing)
- `lxml` >= 5.0 (for fast HTML parsing)
- `claude-agent-sdk` >= 0.1.0 (for AI analysis via Claude Code subscription)

## Related

- [WPScan](https://github.com/wpscanteam/wpscan) — WordPress security scanner (live site scanning, Ruby)
- [wordpress-vulnerable-scanner](https://github.com/robdotec/wordpress-vulnerable-scanner) — WordPress CVE scanner (Rust, live site + manifest)
- [WPVulnerability.net](https://www.wpvulnerability.net/) — Free WordPress vulnerability database (6 aggregated sources)

## License

MIT License — see [LICENSE](LICENSE) for details.

## Disclaimer

This tool is for **authorized security testing and auditing only**. By using this tool, you agree that:

- You will **only scan websites you own** or have explicit written authorization to test.
- Remote scanning (`--url`) sends HTTP requests to the target site. While non-destructive, it may be logged by the target's WAF or security plugins.
- Aggressive mode (`--aggressive`) sends approximately 100+ HTTP requests to the target. Use responsibly and respect rate limits.
- The **judol detection test files** (`docker-test/judol-infection.php`) are provided for testing purposes only. They simulate real attack patterns and must **never** be deployed on production sites.
- Judol detection results are **heuristic-based** and may contain false positives or false negatives. Always verify findings manually before taking action.
- This tool **does not prevent attacks** — it detects existing infections and known vulnerabilities. Use it as part of a broader security strategy.
- The authors are **not responsible** for any misuse, damage, or unauthorized access resulting from the use of this tool.
