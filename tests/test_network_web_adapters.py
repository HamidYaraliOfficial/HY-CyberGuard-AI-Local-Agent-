"""
Tests for adapter argv-building (nmap, zap) using mocking -- no real
binaries required -- and confirmation that scope rejection blocks
out-of-scope targets even for these new adapters.
"""
import sys
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from adapters.nmap_adapter import NmapAdapter
from adapters.zap_adapter import ZapBaselineAdapter
from models import ToolStatus
from scope import ScopeManifest, ScopeTarget


def _approved_manifest(targets):
    m = ScopeManifest(owner_name="tester", authorization_statement="I own these targets", targets=targets)
    m.approved = True
    return m


def test_nmap_build_argv_structure():
    adapter = NmapAdapter()
    with patch("platform_utils.resolve_tool", return_value="/usr/bin/nmap"):
        argv = adapter.build_argv("10.0.0.5", max_rate=100)
    assert argv[0] == "/usr/bin/nmap"
    assert "-sV" in argv
    assert "-T3" in argv
    assert "--max-rate" in argv
    assert "100" in argv
    assert argv[-1] == "10.0.0.5"
    assert "-oX" in argv and "-" in argv


def test_nmap_build_argv_rate_is_capped():
    adapter = NmapAdapter()
    with patch("platform_utils.resolve_tool", return_value="nmap"):
        argv = adapter.build_argv("10.0.0.5", max_rate=99999)
    idx = argv.index("--max-rate")
    assert int(argv[idx + 1]) <= 200


def test_nmap_argv_never_contains_prohibited_nse_categories():
    adapter = NmapAdapter()
    with patch("platform_utils.resolve_tool", return_value="nmap"):
        argv = adapter.build_argv("10.0.0.5")
    joined = " ".join(argv)
    for forbidden in ("vuln", "exploit", "dos", "brute"):
        assert forbidden not in joined.lower()


def test_nmap_rejects_out_of_scope_target_without_running_subprocess():
    manifest = _approved_manifest([ScopeTarget(identifier="10.0.0.5", asset_type="network_host")])
    adapter = NmapAdapter()
    with patch("adapters.base.BaseAdapter.run_subprocess") as mock_run:
        result = adapter.run("10.0.0.99", manifest)  # NOT in scope
    mock_run.assert_not_called()
    assert result.status == ToolStatus.SKIPPED_OUT_OF_SCOPE


def test_nmap_runs_only_when_tool_available_and_in_scope():
    manifest = _approved_manifest([ScopeTarget(identifier="10.0.0.5", asset_type="network_host")])
    adapter = NmapAdapter()

    class FakeProc:
        returncode = 0
        stdout = "<nmaprun></nmaprun>"
        stderr = ""

    with patch("platform_utils.resolve_tool", return_value="/usr/bin/nmap"), \
         patch("adapters.base.BaseAdapter.run_subprocess", return_value=FakeProc()) as mock_run:
        result = adapter.run("10.0.0.5", manifest)

    mock_run.assert_called_once()
    called_argv = mock_run.call_args[0][0]
    assert called_argv[-1] == "10.0.0.5"
    assert result.status == ToolStatus.SUCCESS


def test_zap_build_argv_structure():
    adapter = ZapBaselineAdapter()
    with patch("platform_utils.resolve_tool", return_value="/usr/local/bin/zap-baseline.py"):
        argv = adapter.build_argv("https://example-authorized.test", "/tmp/report.json")
    assert argv[0] == "/usr/local/bin/zap-baseline.py"
    assert "-t" in argv and "https://example-authorized.test" in argv
    assert "-J" in argv and "/tmp/report.json" in argv


def test_zap_rejects_out_of_scope_url_without_running_subprocess():
    manifest = _approved_manifest([ScopeTarget(identifier="https://inscope.test", asset_type="web_url")])
    adapter = ZapBaselineAdapter()
    with patch("adapters.base.BaseAdapter.run_subprocess") as mock_run:
        result = adapter.run("https://not-in-scope.test", manifest)
    mock_run.assert_not_called()
    assert result.status == ToolStatus.SKIPPED_OUT_OF_SCOPE


def test_tool_unavailable_when_binary_missing_for_nmap():
    manifest = _approved_manifest([ScopeTarget(identifier="10.0.0.5", asset_type="network_host")])
    adapter = NmapAdapter()
    with patch("platform_utils.resolve_tool", return_value=None):
        result = adapter.run("10.0.0.5", manifest)
    assert result.status == ToolStatus.TOOL_UNAVAILABLE
    assert result.install_hint is not None
