"""Unit tests for apis.epss.EpssClient — fully mocked, no network."""

import json

import pytest

from apis.epss import EpssClient, EpssScore


class FakeResponse:
    def __init__(self, payload, status=200):
        self._payload = payload
        self.status_code = status

    def raise_for_status(self):
        if self.status_code >= 400:
            import requests
            raise requests.HTTPError(f"status {self.status_code}")

    def json(self):
        return self._payload


class FakeSession:
    """Records calls and replays canned EPSS payloads."""

    def __init__(self, rows_by_cve):
        self._rows = rows_by_cve
        self.calls = []

    def get(self, url, params=None, headers=None, timeout=None):
        requested = (params or {}).get("cve", "").split(",")
        self.calls.append(requested)
        data = [self._rows[c] for c in requested if c in self._rows]
        return FakeResponse({"status": "OK", "data": data})


def _row(cve, epss, pct, date="2026-12-20"):
    # API returns strings, deliberately
    return {"cve": cve, "epss": str(epss), "percentile": str(pct), "date": date}


def test_casts_strings_to_float(tmp_path):
    session = FakeSession({"CVE-2021-44228": _row("CVE-2021-44228", "0.97400", "0.99989")})
    client = EpssClient(cache_dir=str(tmp_path), session=session)
    out = client.fetch(["CVE-2021-44228"])

    assert isinstance(out["CVE-2021-44228"], EpssScore)
    assert out["CVE-2021-44228"].score == pytest.approx(0.974)
    assert out["CVE-2021-44228"].percentile == pytest.approx(0.99989)
    assert out["CVE-2021-44228"].date == "2026-12-20"


def test_missing_cve_is_absent_not_zero(tmp_path):
    session = FakeSession({"CVE-2020-0001": _row("CVE-2020-0001", "0.1", "0.5")})
    client = EpssClient(cache_dir=str(tmp_path), session=session)
    out = client.fetch(["CVE-2020-0001", "CVE-2099-9999"])

    assert "CVE-2020-0001" in out
    assert "CVE-2099-9999" not in out  # unscored -> absent, caller sees None


def test_cache_prevents_second_request(tmp_path):
    session = FakeSession({"CVE-2021-44228": _row("CVE-2021-44228", "0.9", "0.99")})
    client = EpssClient(cache_dir=str(tmp_path), session=session)
    client.fetch(["CVE-2021-44228"])
    assert len(session.calls) == 1

    # New client, same cache dir, fresh file -> served from disk, no new call.
    session2 = FakeSession({})
    client2 = EpssClient(cache_dir=str(tmp_path), session=session2)
    out = client2.fetch(["CVE-2021-44228"])
    assert out["CVE-2021-44228"].score == pytest.approx(0.9)
    assert session2.calls == []


def test_normalizes_and_dedups(tmp_path):
    session = FakeSession({"CVE-2021-44228": _row("CVE-2021-44228", "0.5", "0.9")})
    client = EpssClient(cache_dir=str(tmp_path), session=session)
    client.fetch([" cve-2021-44228 ", "CVE-2021-44228", "not-a-cve", ""])

    # one batch, deduped+uppercased, junk dropped
    assert session.calls == [["CVE-2021-44228"]]


def test_batches_over_100(tmp_path, monkeypatch):
    monkeypatch.setattr("apis.epss.EPSS_RATE_LIMIT", 0.0)
    cves = [f"CVE-2020-{i:05d}" for i in range(250)]
    rows = {c: _row(c, "0.01", "0.2") for c in cves}
    session = FakeSession(rows)
    client = EpssClient(cache_dir=str(tmp_path), session=session)
    out = client.fetch(cves)

    assert len(out) == 250
    assert len(session.calls) == 3            # 100 + 100 + 50
    assert all(len(c) <= 100 for c in session.calls)
