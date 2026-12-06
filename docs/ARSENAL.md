# Black Hat Arsenal submission draft

**Title:** wphunter: Unmasking Cloaked Gambling-Spam Injections in WordPress

**Track:** Web AppSec / Threat Hunting   **Format:** Major update (open source, MIT)

## Abstract (≈ 200 words)

SEO-spam injection has become an industrial operation. In Indonesia, online-gambling ("judol")
operators compromise thousands of government and university WordPress sites to borrow their search
ranking. Site owners rarely notice: the spam is cloaked. Recent kits redirect only *mobile visitors
arriving from Google*, and serve the gambling pages only to *verified Googlebot IPs*, bouncing any
spoofed crawler to a clean homepage. The classic "fetch as Googlebot and diff" check, used by most
free checkers, reports these sites as clean.

wphunter treats the problem as a hunt in three steps. **Outside**, it requests each URL from seven
or more perspectives (browser, mobile, search referrer, crawler user agents, optional geo egress) and
attributes every divergence to its trigger. It uses search-index evidence as ground truth, so it can
infer IP-verified cloaking even when no request can reproduce it. **Inside**, given read-only access to
the document root and a database dump, it locates the responsible file, rewrite rule or database row,
drops files matching official wordpress.org checksums, and matches outside indicators against the code.
**Across sites**, it fingerprints the malware's structure and clusters infections into campaigns that
share infrastructure, producing blocklists for national CSIRTs.

## What attendees will see (demo, ~5 min, fully offline)

1. Legacy UA-diff check: **CLEAN** on a lab site running an IP-verified + referrer kit.
2. wphunter outside scan: conditional redirect for `mobile-from-google`, fake-bot gate, and
   `ip_verified_cloaking` inferred from index evidence.
3. `wphunter locate`: the mu-plugin that does reverse-DNS Googlebot verification, the `.htaccess`
   referrer rule, the injected theme hook, the PHP loader in `uploads/` and the widget row in
   `wp_options`. A benign SEO plugin that also reads the UA is correctly not flagged.
4. `wphunter campaign`: two sites infected by renamed copies of the same kit are linked by
   structural fingerprint, and the shared domains are exported as a blocklist.

## Why it is new

- Existing cloaking checkers (online services, SEO tools) diff two User-Agents and stop at "cloaking
  detected". wphunter attributes the trigger, handles referrer/device/IP-gated kits, and goes inside
  to the exact source.
- Existing WordPress malware scanners work inside only and do not use the outside view as evidence.
  wphunter links both: the domain seen from outside identifies the file inside.
- Campaign clustering by structural kit fingerprint, not by brand names that unrelated operators share.

## Before submitting (to do)

- [ ] Real-world numbers: outside scan of a defined, authorised set of `.go.id` / `.ac.id` sites
      (`wphunter hunt`), with coordinated disclosure through BSSN / ID-SIRTII **before** publishing.
      Report only aggregate numbers (infected %, technique mix, number of campaigns).
- [ ] At least one confirmed real-world IP-verified kit (sanitised sample added to the lab).
- [ ] Short demo video (asciinema) of `lab/demo.sh`.
- [ ] Tag a release (e.g. v2.0.0) so the submission points to a stable version.

## Presenter bio (fill in)

DevSecOps engineer based in Indonesia …
