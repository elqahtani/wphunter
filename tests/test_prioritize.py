"""Unit tests for apis.prioritize.rank — pure, no network."""

from dataclasses import dataclass, field
from typing import List, Optional

from models import VulnResult
from apis.prioritize import rank


@dataclass
class FakePoc:
    """Mimics the fields apis.prioritize reads off PocResult."""
    epss_score: Optional[float] = None
    epss_percentile: Optional[float] = None
    exploited_in_wild: bool = False
    exploit_db: list = field(default_factory=list)
    github_pocs: list = field(default_factory=list)


def _vuln(pkg, cve, cvss):
    return VulnResult(package=pkg, version="1.0.0", cve_id=cve, cvss_score=cvss)


def test_kev_is_p0_even_with_low_cvss():
    vulns = [_vuln("plugin-a", "CVE-2020-0001", 5.3)]
    poc = {"CVE-2020-0001": FakePoc(epss_score=0.02, exploited_in_wild=True)}
    r = rank(vulns, poc)[0]
    assert r.tier == "P0"
    assert "KEV" in r.reason


def test_high_epss_is_p1_over_untouched_critical():
    vulns = [
        _vuln("untouched", "CVE-2020-1111", 9.8),   # critical, no signal
        _vuln("exploited", "CVE-2020-2222", 6.1),   # medium, high EPSS
    ]
    poc = {"CVE-2020-2222": FakePoc(epss_score=0.92)}
    ranked = rank(vulns, poc)
    # the medium-but-high-EPSS one must come first
    assert ranked[0].cve_id == "CVE-2020-2222"
    assert ranked[0].tier == "P1"
    assert ranked[1].tier == "P2"  # cvss>=7


def test_public_exploit_promotes_to_p1():
    vulns = [_vuln("p", "CVE-2020-3333", 4.0)]
    poc = {"CVE-2020-3333": FakePoc(exploit_db=[{"id": "1"}])}
    r = rank(vulns, poc)[0]
    assert r.tier == "P1"
    assert r.has_public_exploit is True


def test_no_signal_low_cvss_is_p3():
    vulns = [_vuln("p", "CVE-2020-4444", 3.1)]
    r = rank(vulns, {})[0]
    assert r.tier == "P3"
    assert r.epss_score is None  # absent, not zero


def test_ordering_is_kev_then_epss_then_cvss():
    vulns = [
        _vuln("a", "CVE-1", 2.0),
        _vuln("b", "CVE-2", 2.0),
        _vuln("c", "CVE-3", 9.9),
        _vuln("d", "CVE-4", 2.0),
    ]
    poc = {
        "CVE-1": FakePoc(epss_score=0.10, exploited_in_wild=True),  # P0
        "CVE-2": FakePoc(epss_score=0.80),                          # P1
        "CVE-4": FakePoc(epss_score=0.30),                          # P2 (epss>=0.1)
    }
    order = [r.cve_id for r in rank(vulns, poc)]
    assert order == ["CVE-1", "CVE-2", "CVE-4", "CVE-3"]
