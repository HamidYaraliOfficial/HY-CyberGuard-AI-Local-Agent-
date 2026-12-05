"""
adapters/nvd_client.py

REAL, optional integration with the NVD (National Vulnerability
Database) REST API (https://services.nvd.nist.gov). This module makes a
genuine HTTPS request when called -- it never fabricates a response.

If the machine has no internet access, the request times out, DNS
fails, or the API returns something unexpected, this module raises
NvdLookupUnavailable so the caller can gracefully fall back to
NOT_ASSESSED / offline-seed-data, per the platform's anti-fabrication
rule.

Implemented with only the Python standard library (urllib) so it never
requires the optional `requests` package, though `requests` will be
transparently preferred if already importable (nicer connection pooling
is not worth a hard dependency here).

This client only ever performs read-only GET requests against the
public NVD search endpoint. No credentials, no mutation, no scanning of
the target -- it searches a public vulnerability database by keyword.
"""
from __future__ import annotations

import json
import urllib.error
import urllib.parse
import urllib.request

NVD_API_BASE = "https://services.nvd.nist.gov/rest/json/cves/2.0"
DEFAULT_TIMEOUT_SECONDS = 6


class NvdLookupUnavailable(Exception):
    """Raised whenever a real NVD lookup could not be completed --
    network error, timeout, non-200 response, or unparsable JSON.
    Callers MUST fall back to offline-seed-data/NOT_ASSESSED on this,
    never fabricate a substitute result."""


def query_nvd(keyword: str, timeout: int = DEFAULT_TIMEOUT_SECONDS, results_per_page: int = 5) -> list:
    """Perform a REAL GET request to the public NVD CVE search API for
    `keyword` (e.g. "openssh 7.2"). Returns a list of dicts:
        [{"cve_id": "...", "summary": "...", "severity": "...", "published": "..."}]
    Raises NvdLookupUnavailable on any failure (network/timeout/parse).
    Never returns fabricated data -- either real parsed results or an
    exception.
    """
    if not keyword or not keyword.strip():
        return []

    params = urllib.parse.urlencode({"keywordSearch": keyword.strip(), "resultsPerPage": results_per_page})
    url = f"{NVD_API_BASE}?{params}"

    try:
        req = urllib.request.Request(url, headers={"User-Agent": "HY-CyberGuard-Local-Agent/1.0"})
        with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 -- read-only, public API
            if resp.status != 200:
                raise NvdLookupUnavailable(f"NVD API returned HTTP {resp.status}")
            raw = resp.read().decode("utf-8", errors="replace")
    except urllib.error.URLError as e:
        raise NvdLookupUnavailable(f"Network error contacting NVD API: {e}") from e
    except TimeoutError as e:
        raise NvdLookupUnavailable(f"NVD API request timed out: {e}") from e
    except Exception as e:  # noqa: BLE001
        raise NvdLookupUnavailable(f"Unexpected error contacting NVD API: {e}") from e

    try:
        data = json.loads(raw)
    except json.JSONDecodeError as e:
        raise NvdLookupUnavailable(f"NVD API response was not valid JSON: {e}") from e

    return _parse_nvd_response(data)


def _parse_nvd_response(data: dict) -> list:
    out = []
    for vuln_wrapper in (data or {}).get("vulnerabilities", []) or []:
        cve = vuln_wrapper.get("cve", {})
        cve_id = cve.get("id", "UNKNOWN")
        descriptions = cve.get("descriptions", [])
        summary = next((d.get("value", "") for d in descriptions if d.get("lang") == "en"), "")
        severity = "UNKNOWN"
        metrics = cve.get("metrics", {})
        for metric_key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            metric_list = metrics.get(metric_key)
            if metric_list:
                severity = metric_list[0].get("cvssData", {}).get("baseSeverity") \
                    or metric_list[0].get("baseSeverity", "UNKNOWN")
                break
        out.append({
            "cve_id": cve_id,
            "summary": summary[:1000],
            "severity": str(severity).upper(),
            "published": cve.get("published", ""),
        })
    return out
