"""
Tests for adapters/nvd_client.py. Never performs a real network call --
urllib.request.urlopen is fully mocked, including a simulated timeout/
network-error path that must raise NvdLookupUnavailable (never fabricate
a substitute result).
"""
import json
import sys
import urllib.error
from pathlib import Path
from unittest.mock import MagicMock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from adapters.nvd_client import NvdLookupUnavailable, query_nvd


def _fake_response(payload: dict, status: int = 200):
    mock_resp = MagicMock()
    mock_resp.status = status
    mock_resp.read.return_value = json.dumps(payload).encode("utf-8")
    mock_resp.__enter__.return_value = mock_resp
    mock_resp.__exit__.return_value = False
    return mock_resp


def test_query_nvd_empty_keyword_returns_empty_without_network_call():
    with patch("urllib.request.urlopen") as mock_urlopen:
        result = query_nvd("")
    mock_urlopen.assert_not_called()
    assert result == []


def test_query_nvd_parses_real_shaped_response():
    payload = {
        "vulnerabilities": [
            {
                "cve": {
                    "id": "CVE-2020-0001",
                    "descriptions": [{"lang": "en", "value": "A fake but realistically shaped description."}],
                    "metrics": {"cvssMetricV31": [{"cvssData": {"baseSeverity": "HIGH"}}]},
                    "published": "2020-01-01T00:00:00.000",
                }
            }
        ]
    }
    with patch("urllib.request.urlopen", return_value=_fake_response(payload)):
        result = query_nvd("openssh 7.2")
    assert len(result) == 1
    assert result[0]["cve_id"] == "CVE-2020-0001"
    assert result[0]["severity"] == "HIGH"


def test_query_nvd_raises_nvdlookupunavailable_on_network_error():
    with patch("urllib.request.urlopen", side_effect=urllib.error.URLError("simulated: no network")):
        try:
            query_nvd("openssh 7.2")
            assert False, "expected NvdLookupUnavailable to be raised"
        except NvdLookupUnavailable:
            pass


def test_query_nvd_raises_on_non_200_status():
    bad_resp = _fake_response({}, status=503)
    with patch("urllib.request.urlopen", return_value=bad_resp):
        try:
            query_nvd("openssh 7.2")
            assert False, "expected NvdLookupUnavailable to be raised"
        except NvdLookupUnavailable:
            pass


def test_query_nvd_raises_on_unparsable_json():
    mock_resp = MagicMock()
    mock_resp.status = 200
    mock_resp.read.return_value = b"not json at all"
    mock_resp.__enter__.return_value = mock_resp
    mock_resp.__exit__.return_value = False
    with patch("urllib.request.urlopen", return_value=mock_resp):
        try:
            query_nvd("openssh 7.2")
            assert False, "expected NvdLookupUnavailable to be raised"
        except NvdLookupUnavailable:
            pass
