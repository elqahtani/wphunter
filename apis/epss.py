"""Authoritative EPSS enrichment via FIRST.org.

EPSS (Exploit Prediction Scoring System) estimates the probability that a CVE
will be exploited in the wild within the next 30 days. FIRST.org publishes the
canonical model and refreshes it daily. This client is the *primary* EPSS
source for wphunter; the Shodan CVEDB lookup in ``poc_lookup`` is kept only as
a per-CVE fallback because it returns 404 for a large share of CVEs.

Free, public, no API key. FIRST.org requests attribution when EPSS data is used
in a product (see README). https://www.first.org/epss/

Design notes:
  * Scores are fetched in batches (API caps a response at 100 rows).
  * Results are cached to disk for 24h (the model only updates daily).
  * The API *omits* CVEs it has no score for, so a missing CVE stays absent
    (caller sees ``None``) — it is never silently treated as 0.
  * Raw ``epss``/``percentile`` arrive as strings and are cast to float.
"""

import json
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, Iterable, List, Optional

import requests

from config import (
    EPSS_API_URL,
    EPSS_BATCH_SIZE,
    EPSS_RATE_LIMIT,
    EPSS_CACHE_TTL_HOURS,
    POC_CACHE_DIR,
    DEFAULT_USER_AGENT,
)


@dataclass
class EpssScore:
    cve_id: str
    score: float       # 0.0–1.0 — probability of exploitation in next 30 days
    percentile: float  # 0.0–1.0 — rank relative to all scored CVEs
    date: str = ""     # EPSS model date, e.g. "2026-12-20"


class EpssClient:
    """Batch EPSS lookups against FIRST.org with a 24h on-disk cache."""

    def __init__(self, cache_dir: Optional[str] = None, session=None):
        self.cache_dir = Path(cache_dir or POC_CACHE_DIR)
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        self.cache_file = self.cache_dir / "epss.json"
        self._session = session or requests
        self._cache: Dict[str, dict] = self._load_cache()
        self._last_request = 0.0

    # ── public API ───────────────────────────────────────────────────────

    def fetch(self, cve_ids: Iterable[str]) -> Dict[str, EpssScore]:
        """Return {CVE-ID: EpssScore} for every CVE that FIRST.org scores.

        CVEs with no EPSS score are simply absent from the returned dict.
        """
        want = self._normalize(cve_ids)
        result: Dict[str, EpssScore] = {}
        missing: List[str] = []

        for cve in want:
            row = self._cache.get(cve)
            if row is not None:
                result[cve] = EpssScore(cve, row["score"], row["percentile"],
                                        row.get("date", ""))
            else:
                missing.append(cve)

        if missing:
            fetched = self._fetch_remote(missing)
            result.update(fetched)
            if fetched:
                self._save_cache()

        return result

    # ── internals ────────────────────────────────────────────────────────

    @staticmethod
    def _normalize(cve_ids: Iterable[str]) -> List[str]:
        seen = set()
        out = []
        for raw in cve_ids:
            cve = (raw or "").strip().upper()
            if cve.startswith("CVE-") and cve not in seen:
                seen.add(cve)
                out.append(cve)
        return out

    def _fetch_remote(self, cve_ids: List[str]) -> Dict[str, EpssScore]:
        out: Dict[str, EpssScore] = {}
        headers = {"User-Agent": DEFAULT_USER_AGENT}

        for start in range(0, len(cve_ids), EPSS_BATCH_SIZE):
            chunk = cve_ids[start:start + EPSS_BATCH_SIZE]
            self._rate_limit()
            try:
                resp = self._session.get(
                    EPSS_API_URL,
                    params={"cve": ",".join(chunk)},
                    headers=headers,
                    timeout=20,
                )
                resp.raise_for_status()
                payload = resp.json()
            except (requests.RequestException, ValueError) as exc:
                print(f"[!] EPSS fetch failed for {len(chunk)} CVEs: {exc}")
                continue

            for row in payload.get("data", []):
                cve = (row.get("cve") or "").upper()
                try:
                    score = float(row["epss"])
                    percentile = float(row["percentile"])
                except (KeyError, TypeError, ValueError):
                    continue
                date = row.get("date", "")
                self._cache[cve] = {"score": score, "percentile": percentile,
                                    "date": date}
                out[cve] = EpssScore(cve, score, percentile, date)

        return out

    def _load_cache(self) -> Dict[str, dict]:
        if not self.cache_file.exists():
            return {}
        age_hours = (time.time() - self.cache_file.stat().st_mtime) / 3600
        if age_hours >= EPSS_CACHE_TTL_HOURS:
            return {}
        try:
            with open(self.cache_file, "r") as fh:
                data = json.load(fh)
            return data if isinstance(data, dict) else {}
        except (json.JSONDecodeError, OSError):
            return {}

    def _save_cache(self) -> None:
        try:
            with open(self.cache_file, "w") as fh:
                json.dump(self._cache, fh)
        except OSError:
            pass

    def _rate_limit(self) -> None:
        wait = EPSS_RATE_LIMIT - (time.time() - self._last_request)
        if wait > 0:
            time.sleep(wait)
        self._last_request = time.time()
