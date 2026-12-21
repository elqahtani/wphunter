"""Risk-based 'fix-first' prioritization.

Severity gates (CVSS) answer "how bad *could* it be"; they do not answer "is it
being exploited *right now*". A medium-CVSS flaw with a public exploit and a high
EPSS score is a more urgent fix than an untouched critical. This module joins
what wphunter already collects — CVSS (``VulnResult``) with CISA KEV + EPSS +
public-PoC signals (``PocResult``) — into one ranked, plugin-named list.

Tiers (most to least urgent):
  P0  in CISA KEV (actively exploited in the wild)
  P1  high EPSS (>= HIGH_EPSS) OR a public exploit/PoC exists
  P2  notable EPSS (>= NOTABLE_EPSS) OR CVSS >= 7.0
  P3  everything else

Within a tier: KEV first, then EPSS score, then CVSS — all descending.
"""

from dataclasses import dataclass
from typing import Dict, List, Optional

HIGH_EPSS = 0.5     # >=50% chance of exploitation in 30 days
NOTABLE_EPSS = 0.1  # >=10%

_TIER_RANK = {"P0": 0, "P1": 1, "P2": 2, "P3": 3}


@dataclass
class RankedFinding:
    cve_id: str
    package: str
    version: str
    cvss_score: Optional[float]
    severity: str
    epss_score: Optional[float]
    epss_percentile: Optional[float]
    exploited_in_wild: bool
    has_public_exploit: bool
    fix_version: str
    tier: str
    reason: str
    url: str = ""

    @property
    def tier_rank(self) -> int:
        return _TIER_RANK.get(self.tier, 3)

    def to_dict(self) -> dict:
        return {
            "cve_id": self.cve_id,
            "package": self.package,
            "version": self.version,
            "cvss_score": self.cvss_score,
            "severity": self.severity,
            "epss_score": self.epss_score,
            "epss_percentile": self.epss_percentile,
            "exploited_in_wild": self.exploited_in_wild,
            "has_public_exploit": self.has_public_exploit,
            "fix_version": self.fix_version,
            "tier": self.tier,
            "reason": self.reason,
            "url": self.url,
        }


def _classify(cvss: Optional[float], epss: Optional[float],
              kev: bool, public_exploit: bool):
    """Return (tier, human-readable reason)."""
    reasons: List[str] = []
    if kev:
        reasons.append("CISA KEV: actively exploited")
    if epss is not None and epss >= HIGH_EPSS:
        reasons.append(f"EPSS {epss:.0%} (high)")
    elif epss is not None and epss >= NOTABLE_EPSS:
        reasons.append(f"EPSS {epss:.0%}")
    if public_exploit:
        reasons.append("public exploit/PoC")
    if cvss is not None:
        reasons.append(f"CVSS {cvss}")

    if kev:
        tier = "P0"
    elif (epss is not None and epss >= HIGH_EPSS) or public_exploit:
        tier = "P1"
    elif (epss is not None and epss >= NOTABLE_EPSS) or (cvss is not None and cvss >= 7.0):
        tier = "P2"
    else:
        tier = "P3"

    return tier, "; ".join(reasons) if reasons else "no exploitation signal"


def rank(vulns, poc_results: Optional[Dict] = None) -> List[RankedFinding]:
    """Join vulns with PoC/KEV/EPSS signals and return a fix-first ordering."""
    poc_results = poc_results or {}
    ranked: List[RankedFinding] = []

    for v in vulns:
        poc = poc_results.get(v.cve_id)
        epss = getattr(poc, "epss_score", None) if poc else None
        percentile = getattr(poc, "epss_percentile", None) if poc else None
        kev = bool(getattr(poc, "exploited_in_wild", False)) if poc else False
        public = bool(poc and (getattr(poc, "exploit_db", None)
                               or getattr(poc, "github_pocs", None)))

        tier, reason = _classify(v.cvss_score, epss, kev, public)
        ranked.append(RankedFinding(
            cve_id=v.cve_id,
            package=v.package,
            version=v.version,
            cvss_score=v.cvss_score,
            severity=v.severity,
            epss_score=epss,
            epss_percentile=percentile,
            exploited_in_wild=kev,
            has_public_exploit=public,
            fix_version=v.fix_version,
            tier=tier,
            reason=reason,
            url=v.url,
        ))

    ranked.sort(key=lambda r: (
        r.tier_rank,
        not r.exploited_in_wild,
        -(r.epss_score or 0.0),
        -(r.cvss_score or 0.0),
        r.package,
    ))
    return ranked
