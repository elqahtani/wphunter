"""Tests for the judol hunting pipeline: perspectives (outside), locator (inside), campaign.

Network use is limited to a cloaking simulator bound to 127.0.0.1.
"""
import json
import os
import subprocess
import sys
import threading
from http.server import ThreadingHTTPServer

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "lab"))

import cloak_server  # noqa: E402
from detectors.campaign import Site, cluster, load_site  # noqa: E402
from detectors.judol import JudolDetector  # noqa: E402
from detectors.locator import InjectionLocator, code_fingerprint, gambling_terms  # noqa: E402
from detectors.perspectives import (PerspectiveScanner, SerpEvidence, default_profiles,  # noqa: E402
                                    load_serp_evidence)

LAB = os.path.join(ROOT, "lab")


# ── cloaking simulator fixture ───────────────────────────────────────────────

@pytest.fixture
def lab_site():
    servers = []

    def start(modes):
        handler = type("H", (cloak_server.Handler,), {"modes": set(modes)})
        srv = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        servers.append(srv)
        return f"http://127.0.0.1:{srv.server_address[1]}"

    yield start
    for s in servers:
        s.shutdown()


def _serp(base):
    return [SerpEvidence(base + "/slot-gacor-hari-ini/", "SLOT GACOR HARI INI Situs Slot88 Maxwin"),
            SerpEvidence(base + "/?p=wdbos", "WDBOS Login - Link Alternatif Slot Gacor")]


def _kinds(res):
    return {(f.kind, f.trigger) for f in res.findings}


class TestPerspectives:

    def test_clean_site_has_no_divergence(self, lab_site):
        base = lab_site([])
        res = PerspectiveScanner(base, timeout=5).scan([base + "/", base + "/page/2/"])
        assert res.findings == []

    def test_ua_cloaking(self, lab_site):
        base = lab_site(["ua"])
        res = PerspectiveScanner(base, timeout=5).scan([base + "/"])
        assert ("conditional_content", "crawler-ua") in _kinds(res)

    def test_referrer_redirect_attributed_to_device_and_referrer(self, lab_site):
        base = lab_site(["referrer"])
        res = PerspectiveScanner(base, timeout=5).scan([base + "/"])
        red = [f for f in res.findings if f.kind == "conditional_redirect"]
        assert red and red[0].trigger == "device+referrer"
        assert red[0].profiles == ["mobile-from-google"]
        assert red[0].iocs == ["wdbos-login.test"]
        # off-site target recorded but never contacted
        assert any("not followed" in e for e in red[0].evidence)

    def test_ip_verified_cloaking_needs_index_evidence(self, lab_site):
        base = lab_site(["ipverify"])
        without = PerspectiveScanner(base, timeout=5).scan([base + "/"])
        assert not any(f.kind == "ip_verified_cloaking" for f in without.findings)
        with_serp = PerspectiveScanner(base, timeout=5).scan([base + "/"], _serp(base))
        kinds = {f.kind for f in with_serp.findings}
        assert "ip_verified_cloaking" in kinds
        assert "fake_bot_gate" in kinds
        # a bounce to the homepage must not be mistaken for a hidden page
        assert "hidden_page" not in kinds

    def test_legacy_ua_diff_misses_ip_verified_kit(self, lab_site):
        base = lab_site(["ipverify"])
        legacy = JudolDetector(base, timeout=5, delay_ms=0, legacy_cloaking=True)
        from detectors.judol import JudolScanResult
        r = JudolScanResult(target_url=base)
        legacy._detect_cloaking(r)
        assert r.cloaked_pages == []

    def test_detector_verdict_with_evidence_file(self, lab_site, tmp_path):
        base = lab_site(["ipverify", "referrer"])
        ev = tmp_path / "serp.txt"
        ev.write_text("\n".join(f"{s.url}\t{s.title}" for s in _serp(base)))
        r = JudolDetector(base, timeout=5, delay_ms=0, serp_file=str(ev), max_pages=0).scan()
        assert r.is_infected
        kinds = {f["kind"] for f in r.perspectives["findings"]}
        assert {"ip_verified_cloaking", "conditional_redirect"} <= kinds

    def test_geo_egress_profiles(self):
        names = [p.name for p in default_profiles({"id": "socks5://127.0.0.1:1"})]
        assert "browser@id" in names and "mobile-from-google@id" in names


class TestSerpEvidence:

    def test_formats(self, tmp_path):
        t = tmp_path / "e.txt"
        t.write_text("# c\nhttps://a.go.id/x/\tSlot Gacor Maxwin\n")
        c = tmp_path / "e.csv"
        c.write_text("Top pages,Clicks,Impressions\nhttps://a.go.id/y/,3,120\n")
        j = tmp_path / "e.json"
        j.write_text(json.dumps([{"url": "https://a.go.id/z/", "title": "Togel Hongkong"}]))
        assert load_serp_evidence(str(t))[0].terms == ["slot gacor", "maxwin"]
        assert load_serp_evidence(str(c))[0].url == "https://a.go.id/y/"
        assert load_serp_evidence(str(j))[0].terms == ["togel hongkong"]


@pytest.fixture(scope="module")
def lab_result():
    return InjectionLocator(os.path.join(LAB, "wp-infected"),
                            sql_dump=os.path.join(LAB, "wp-infected", "dump.sql"),
                            site_hosts=["ft.contoh.ac.id"]).run()


class TestLocator:

    def test_finds_every_planted_source(self, lab_result):
        locs = {f.location: f for f in lab_result.findings}
        assert locs["wp-content/mu-plugins/wp-cache-helper.php"].rule == "WH-L01"
        assert locs["wp-content/mu-plugins/wp-cache-helper.php"].severity == "critical"
        assert locs[".htaccess"].rule == "WH-L07"
        assert locs["wp-content/themes/twentytwentyfour/functions.php"].rule == "WH-L03"
        assert locs["wp-content/uploads/2024/03/thumb.php"].severity == "high"
        assert "db:wp_options#widget_custom_html" in locs

    def test_benign_seo_plugin_not_flagged(self, lab_result):
        assert not any("seo-booster" in f.location for f in lab_result.findings)

    def test_stock_index_and_siteurl_not_flagged(self, lab_result):
        assert not any(f.location in ("index.php", "db:wp_options#siteurl") for f in lab_result.findings)

    def test_outside_iocs_escalate(self):
        r = InjectionLocator(os.path.join(LAB, "wp-infected"), known_iocs=["wdbos-login.test"]).run()
        fn = [f for f in r.findings if f.location.endswith("functions.php")][0]
        assert fn.rule == "WH-L02" and fn.severity == "critical"

    def test_kit_fingerprint_survives_renaming(self):
        a = open(os.path.join(LAB, "wp-infected/wp-content/mu-plugins/wp-cache-helper.php")).read()
        b = open(os.path.join(LAB, "wp-infected-2/wp-content/mu-plugins/object-cache-lite.php")).read()
        assert code_fingerprint(a) == code_fingerprint(b)
        assert code_fingerprint(a) != code_fingerprint("<?php echo 1;")

    def test_sql_rows_with_parentheses_in_strings(self):
        rows = InjectionLocator._split_rows("(1,'a (b) c','x'),(2,'it\\'s (ok)','y')")
        assert len(rows) == 2 and rows[1].startswith("2,")

    def test_siteurl_hijack(self, tmp_path):
        d = tmp_path / "wp"
        d.mkdir()
        sql = tmp_path / "d.sql"
        sql.write_text("INSERT INTO `wp_options` VALUES (1,'siteurl','https://slot-gacor.test','yes');\n")
        r = InjectionLocator(str(d), sql_dump=str(sql), site_hosts=["ft.contoh.ac.id"]).run()
        assert r.findings[0].severity == "critical"

    def test_gambling_terms_dedup(self):
        assert gambling_terms("Togel Hongkong hari ini") == ["togel hongkong"]


class TestCampaign:

    def test_brand_only_overlap_does_not_link(self):
        a = Site("a", strong={"domain:x.test"}, brands={"slot88"}, infected=True)
        b = Site("b", strong={"domain:y.test"}, brands={"slot88"}, infected=True)
        assert cluster([a, b]) == []

    def test_shared_kit_links_sites(self):
        a = Site("a", strong={"kit:abc", "domain:x.test"}, infected=True)
        b = Site("b", strong={"kit:abc"}, infected=True)
        c = Site("c", strong={"domain:x.test"}, infected=True)
        cl = cluster([a, b, c])
        assert len(cl) == 1 and cl[0].sites == ["a", "b", "c"]


def test_cli_locate_and_campaign(tmp_path):
    py = sys.executable
    l1, l2 = tmp_path / "l1.json", tmp_path / "l2.json"
    r = subprocess.run([py, "scanner.py", "locate", "lab/wp-infected", "--site", "a.test", "-o", str(l1),
                        "-f", "json"], cwd=ROOT, capture_output=True, text=True)
    assert r.returncode == 2, r.stderr
    subprocess.run([py, "scanner.py", "locate", "lab/wp-infected-2", "--site", "b.test", "-o", str(l2),
                    "-f", "json"], cwd=ROOT, capture_output=True, check=False)
    out = subprocess.run([py, "scanner.py", "campaign", str(l1), str(l2), "-f", "json"], cwd=ROOT,
                         capture_output=True, text=True)
    data = json.loads(out.stdout)
    assert data["clusters"] and sorted(data["clusters"][0]["sites"]) == ["a.test", "b.test"]
    assert load_site(str(l1)).name == "a.test"


class TestPrecision:
    """Regressions from scanning a clean WordPress 6.4.3 + Wordfence/Yoast/Elementor (0 findings)."""

    def test_short_brands_match_whole_words_only(self):
        assert gambling_terms("var aw8x=1; utf8m88; edit-site eu9a") == []
        assert "m88" in gambling_terms("daftar di m88 sekarang")

    def test_security_plugin_verifying_googlebot_is_not_flagged(self, tmp_path):
        d = tmp_path / "wp" / "wp-content" / "plugins" / "guard"
        d.mkdir(parents=True)
        (d / "guard.php").write_text(
            "<?php\nadd_action('init', 'guard_check');\nfunction guard_check() {\n"
            "  $ua = $_SERVER['HTTP_USER_AGENT'];\n  if (stripos($ua, 'Googlebot') !== false) {\n"
            "    $h = gethostbyaddr($_SERVER['REMOTE_ADDR']);\n"
            "    if (!preg_match('/googlebot\\.com$/', $h)) { wp_redirect('/blocked'); exit; }\n  }\n}\n")
        r = InjectionLocator(str(tmp_path / "wp")).run()
        assert r.findings == []

    def test_same_logic_in_mu_plugin_is_flagged(self, tmp_path):
        d = tmp_path / "wp" / "wp-content" / "mu-plugins"
        d.mkdir(parents=True)
        (d / "x.php").write_text(
            "<?php\nadd_action('init', function () {\n  $ua = $_SERVER['HTTP_USER_AGENT'];\n"
            "  if (stripos($ua, 'Googlebot') !== false) {\n    $h = gethostbyaddr($_SERVER['REMOTE_ADDR']);\n"
            "    if (!preg_match('/googlebot\\.com$/', $h)) { wp_redirect('/'); exit; }\n  }\n});\n")
        r = InjectionLocator(str(tmp_path / "wp")).run()
        assert r.findings and r.findings[0].severity == "critical"

    def test_referrer_far_from_search_engine_name_is_ignored(self, tmp_path):
        d = tmp_path / "wp" / "wp-content" / "plugins" / "p"
        d.mkdir(parents=True)
        (d / "p.php").write_text("<?php\n$r = wp_get_referer();\nheader('Location: /x');\n" + "\n" * 5
                                 + "/*" + ("x" * 2000) + "*/\n// works with google analytics\n")
        assert InjectionLocator(str(tmp_path / "wp")).run().findings == []
