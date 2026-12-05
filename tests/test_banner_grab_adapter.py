"""
Tests for adapters/banner_grab_adapter.py. All socket I/O is mocked --
no real network connection is ever attempted, and we confirm the adapter
never sends any data (read-only recv() probe), plus confirm scope
rejection.
"""
import sys
from pathlib import Path
from unittest.mock import MagicMock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from adapters.banner_grab_adapter import BannerGrabAdapter
from models import ToolStatus
from scope import ScopeManifest, ScopeTarget


def _approved_manifest(targets):
    m = ScopeManifest(owner_name="tester", authorization_statement="I own these", targets=targets)
    m.approved = True
    return m


def test_banner_grab_rejects_out_of_scope_target():
    manifest = _approved_manifest([ScopeTarget(identifier="10.0.0.5", asset_type="network_host")])
    adapter = BannerGrabAdapter()
    result = adapter.run("10.0.0.99", manifest)
    assert result.status == ToolStatus.SKIPPED_OUT_OF_SCOPE


def test_banner_grab_never_calls_send_or_sendall():
    manifest = _approved_manifest([ScopeTarget(identifier="10.0.0.5", asset_type="network_host")])
    adapter = BannerGrabAdapter()

    fake_sock = MagicMock()
    fake_sock.__enter__.return_value = fake_sock
    fake_sock.__exit__.return_value = False
    fake_sock.recv.return_value = b"SSH-2.0-OpenSSH_8.2\r\n"

    with patch("socket.create_connection", return_value=fake_sock):
        result = adapter.run("10.0.0.5", manifest, ports=[22])

    fake_sock.send.assert_not_called()
    fake_sock.sendall.assert_not_called()
    assert result.status == ToolStatus.SUCCESS
    assert any("OpenSSH" in f.evidence for f in result.findings)


def test_banner_grab_reports_open_with_no_banner():
    manifest = _approved_manifest([ScopeTarget(identifier="10.0.0.5", asset_type="network_host")])
    adapter = BannerGrabAdapter()

    fake_sock = MagicMock()
    fake_sock.__enter__.return_value = fake_sock
    fake_sock.__exit__.return_value = False
    fake_sock.recv.side_effect = TimeoutError()

    with patch("socket.create_connection", return_value=fake_sock):
        result = adapter.run("10.0.0.5", manifest, ports=[445])

    assert result.status == ToolStatus.SUCCESS
    titles = " ".join(f.title_en for f in result.findings)
    assert "no banner" in titles.lower()


def test_banner_grab_skips_closed_ports_without_findings():
    manifest = _approved_manifest([ScopeTarget(identifier="10.0.0.5", asset_type="network_host")])
    adapter = BannerGrabAdapter()

    with patch("socket.create_connection", side_effect=ConnectionRefusedError()):
        result = adapter.run("10.0.0.5", manifest, ports=[9999])

    assert result.status == ToolStatus.SUCCESS
    assert result.findings == []
