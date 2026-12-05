"""
Tests for the offline CVE seed correlation and the optional real NVD API
integration. No real network call is ever made in these tests -- the NVD
client is fully mocked, and we additionally verify the graceful-fallback
path on a simulated network failure.
"""
import sys
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from adapters.cve_correlation import correlate_service_to_cves
from adapters.cve_seed_data import seed_lookup
from adapters.nvd_client import NvdLookupUnavailable
from models import VerificationStatus


def test_seed_lookup_matches_known_vsftpd_backdoor_version():
    matches = seed_lookup("vsftpd", "2.3.4")
    assert matches
    assert matches[0]["cve_id"] == "CVE-2011-2523"


def test_seed_lookup_no_match_for_unknown_product():
    assert seed_lookup("totally-made-up-product-xyz", "9.9.9") == []


def test_seed_lookup_no_match_without_version():
    assert seed_lookup("vsftpd", "") == []


def test_correlate_returns_empty_without_product():
    findings = correlate_service_to_cves("10.0.0.5", "ftp", "", "2.3.4")
    assert findings == []


def test_correlate_seed_match_is_always_suspected_never_confirmed():
    findings = correlate_service_to_cves("10.0.0.5", "ftp", "vsftpd", "2.3.4")
    assert len(findings) == 1
    f = findings[0]
    assert f.verification_status == VerificationStatus.SUSPECTED
    assert "offline seed data" in f.confidence_note_en
    assert "CVE-2011-2523" in f.title_en


def test_correlate_nvd_lookup_opt_in_success_is_mocked():
    fake_results = [{"cve_id": "CVE-9999-0001", "summary": "fake", "severity": "HIGH", "published": "2024-01-01"}]
    with patch("adapters.cve_correlation.query_nvd", return_value=fake_results):
        findings = correlate_service_to_cves(
            "10.0.0.5", "ftp", "vsftpd", "2.3.4", nvd_lookup=True,
        )
    titles = " ".join(f.title_en for f in findings)
    assert "CVE-9999-0001" in titles
    nvd_findings = [f for f in findings if f.source_tool == "cve_correlation(nvd_api)"]
    assert all(f.verification_status == VerificationStatus.SUSPECTED for f in nvd_findings)


def test_correlate_nvd_lookup_falls_back_honestly_on_network_failure():
    with patch("adapters.cve_correlation.query_nvd", side_effect=NvdLookupUnavailable("simulated: no network")):
        findings = correlate_service_to_cves(
            "10.0.0.5", "ftp", "vsftpd", "2.3.4", nvd_lookup=True,
        )
    fallback = [f for f in findings if f.source_tool == "cve_correlation(nvd_api)"]
    assert len(fallback) == 1
    assert fallback[0].verification_status == VerificationStatus.NOT_VERIFIED
    assert "NOT performed" in fallback[0].title_en or "NOT_ASSESSED" in fallback[0].confidence_note_en
    # The offline seed match must STILL be present -- failure of the live
    # lookup never removes/replaces the honest offline-seed-based result.
    seed_findings = [f for f in findings if f.source_tool == "cve_correlation(offline_seed)"]
    assert len(seed_findings) == 1
