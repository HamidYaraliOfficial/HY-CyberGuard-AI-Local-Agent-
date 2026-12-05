"""
Tests for adapters/tls_deep_adapter.py. No real network/TLS connection is
made -- socket.create_connection and ssl wrapping are mocked so these
tests are fast and deterministic in any sandbox, with or without
internet access.
"""
import sys
from pathlib import Path
from unittest.mock import MagicMock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from adapters.tls_deep_adapter import TlsDeepAdapter, _split_host_port
from models import ToolStatus
from scope import ScopeManifest, ScopeTarget


def _approved_manifest(targets):
    m = ScopeManifest(owner_name="tester", authorization_statement="I own these", targets=targets)
    m.approved = True
    return m


def test_split_host_port_defaults_to_443():
    assert _split_host_port("example.test") == ("example.test", 443)


def test_split_host_port_parses_explicit_port():
    assert _split_host_port("example.test:8443") == ("example.test", 8443)


def test_tls_deep_rejects_out_of_scope_target():
    manifest = _approved_manifest([ScopeTarget(identifier="10.0.0.5", asset_type="network_host")])
    adapter = TlsDeepAdapter()
    result = adapter.run("10.0.0.99", manifest)  # not in scope
    assert result.status == ToolStatus.SKIPPED_OUT_OF_SCOPE


def test_tls_deep_reports_error_on_connection_failure():
    manifest = _approved_manifest([ScopeTarget(identifier="10.0.0.5", asset_type="network_host")])
    adapter = TlsDeepAdapter()
    with patch("socket.create_connection", side_effect=OSError("simulated: connection refused")):
        result = adapter.run("10.0.0.5", manifest)
    assert result.status == ToolStatus.ERROR


def test_tls_deep_reports_cert_and_protocol_on_successful_handshake():
    manifest = _approved_manifest([ScopeTarget(identifier="10.0.0.5", asset_type="network_host")])
    adapter = TlsDeepAdapter()

    fake_cert = {"notAfter": "Jan  1 00:00:00 2099 GMT", "subject": [[("commonName", "example.test")]]}
    fake_ssock = MagicMock()
    fake_ssock.getpeercert.return_value = fake_cert
    fake_ssock.version.return_value = "TLSv1.3"
    fake_ssock.cipher.return_value = ("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256)
    fake_ssock.__enter__.return_value = fake_ssock
    fake_ssock.__exit__.return_value = False

    fake_sock = MagicMock()
    fake_sock.__enter__.return_value = fake_sock
    fake_sock.__exit__.return_value = False

    fake_ctx = MagicMock()
    fake_ctx.wrap_socket.return_value = fake_ssock

    with patch("socket.create_connection", return_value=fake_sock), \
         patch("ssl.create_default_context", return_value=fake_ctx), \
         patch.object(TlsDeepAdapter, "_probe_protocol", return_value=(False, "not accepted")):
        result = adapter.run("10.0.0.5", manifest)

    assert result.status == ToolStatus.SUCCESS
    titles = " ".join(f.title_en for f in result.findings)
    assert "TLS handshake succeeded" in titles


def test_tls_deep_flags_weak_protocol_when_server_accepts_it():
    manifest = _approved_manifest([ScopeTarget(identifier="10.0.0.5", asset_type="network_host")])
    adapter = TlsDeepAdapter()

    fake_cert = {"notAfter": "Jan  1 00:00:00 2099 GMT"}
    fake_ssock = MagicMock()
    fake_ssock.getpeercert.return_value = fake_cert
    fake_ssock.version.return_value = "TLSv1.3"
    fake_ssock.cipher.return_value = ("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256)
    fake_ssock.__enter__.return_value = fake_ssock
    fake_ssock.__exit__.return_value = False
    fake_sock = MagicMock()
    fake_sock.__enter__.return_value = fake_sock
    fake_sock.__exit__.return_value = False
    fake_ctx = MagicMock()
    fake_ctx.wrap_socket.return_value = fake_ssock

    with patch("socket.create_connection", return_value=fake_sock), \
         patch("ssl.create_default_context", return_value=fake_ctx), \
         patch.object(TlsDeepAdapter, "_probe_protocol", return_value=(True, "accepted TLSv1.0")):
        result = adapter.run("10.0.0.5", manifest)

    titles = " ".join(f.title_en for f in result.findings)
    assert "still accepted" in titles or "Deprecated protocol" in titles
