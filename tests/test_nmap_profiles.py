"""
Tests for the deepened nmap adapter: multiple safe scan profiles, the
safe-NSE-category allowlist, that the OS-fingerprint profile is wired as
`sensitive=True` and gated at Gate 3, and that the PROHIBITED_OPERATIONS
guard rejects dangerous NSE categories (including the newly added
"intrusive").
"""
import sys
from pathlib import Path
from unittest.mock import patch

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from adapters.nmap_adapter import NmapAdapter
from models import ToolStatus
from orchestrator import Orchestrator
from scope import ProhibitedOperation, ScopeManifest, ScopeTarget, enforce_prohibited_guard
from tool_broker import ToolBroker, adapters_for_asset_type


def _approved_manifest(targets):
    m = ScopeManifest(owner_name="tester", authorization_statement="I own these targets", targets=targets)
    m.approved = True
    return m


def test_quick_profile_argv():
    adapter = NmapAdapter(profile="quick")
    with patch("platform_utils.resolve_tool", return_value="/usr/bin/nmap"):
        argv = adapter.build_argv("10.0.0.5")
    assert "-T4" in argv and "-F" in argv
    assert "-sV" not in argv
    assert argv[-1] == "10.0.0.5"


def test_standard_profile_argv_matches_original_behavior():
    adapter = NmapAdapter(profile="standard")
    with patch("platform_utils.resolve_tool", return_value="/usr/bin/nmap"):
        argv = adapter.build_argv("10.0.0.5", max_rate=100)
    assert "-sV" in argv and "-T3" in argv and "--max-rate" in argv and "100" in argv


def test_safe_scripts_profile_only_adds_default_and_safe_categories():
    adapter = NmapAdapter(profile="safe_scripts")
    with patch("platform_utils.resolve_tool", return_value="nmap"):
        argv = adapter.build_argv("10.0.0.5")
    script_arg = next(a for a in argv if a.startswith("--script="))
    assert script_arg == "--script=default,safe"
    joined = " ".join(argv).lower()
    for forbidden in ("vuln", "exploit", "dos", "brute", "intrusive"):
        assert forbidden not in joined


def test_os_fingerprint_profile_uses_dash_o_and_is_marked_sensitive():
    adapter = NmapAdapter(profile="os_fingerprint", sensitive=True)
    assert adapter.sensitive is True
    with patch("platform_utils.resolve_tool", return_value="nmap"):
        argv = adapter.build_argv("10.0.0.5")
    assert "-O" in argv


def test_unknown_profile_rejected_at_construction():
    with pytest.raises(ValueError):
        NmapAdapter(profile="not_a_real_profile")


def test_max_rate_still_capped_for_every_profile():
    for profile in ("standard", "safe_scripts", "os_fingerprint"):
        adapter = NmapAdapter(profile=profile)
        with patch("platform_utils.resolve_tool", return_value="nmap"):
            argv = adapter.build_argv("10.0.0.5", max_rate=99999)
        idx = argv.index("--max-rate")
        assert int(argv[idx + 1]) <= 200


def test_prohibited_guard_blocks_intrusive_nse_category():
    with pytest.raises(ProhibitedOperation):
        enforce_prohibited_guard("nmap --script=intrusive 10.0.0.5")


def test_prohibited_guard_blocks_vuln_category_variant_with_prefix():
    with pytest.raises(ProhibitedOperation):
        enforce_prohibited_guard("nmap --script=http-vuln-cve2017 10.0.0.5")


def test_prohibited_guard_allows_safe_default_categories():
    enforce_prohibited_guard("nmap --script=default,safe -sV -T3 10.0.0.5")  # must not raise


def test_orchestrator_gates_os_fingerprint_behind_gate3_even_with_approve_all():
    manifest = _approved_manifest([ScopeTarget(identifier="10.0.0.5", asset_type="network_host")])
    orch = Orchestrator(manifest, approve_all_nonsensitive=True)

    os_fp_adapter = next(a for a in adapters_for_asset_type("network_host") if a.name == "nmap_os_fingerprint")
    assert os_fp_adapter.sensitive is True

    with patch("socket.create_connection", side_effect=OSError("simulated: no network in sandbox")), \
         patch.object(Orchestrator, "gate3_sensitive_action_check", return_value=False) as mock_gate3:
        results = orch.run_all()
    mock_gate3.assert_called()
    os_fp_results = [r for r in results if r.adapter_name == "nmap_os_fingerprint"]
    assert len(os_fp_results) == 1
    assert os_fp_results[0].status == ToolStatus.BLOCKED_PROHIBITED


def test_non_sensitive_nmap_profiles_do_not_trigger_gate3():
    manifest = _approved_manifest([ScopeTarget(identifier="10.0.0.5", asset_type="network_host")])
    orch = Orchestrator(manifest, approve_all_nonsensitive=True)

    class FakeProc:
        returncode = 0
        stdout = "<nmaprun></nmaprun>"
        stderr = ""

    with patch("platform_utils.resolve_tool", return_value="/usr/bin/nmap"), \
         patch("adapters.base.BaseAdapter.run_subprocess", return_value=FakeProc()), \
         patch("socket.create_connection", side_effect=OSError("simulated: no network in sandbox")), \
         patch.object(Orchestrator, "gate3_sensitive_action_check") as mock_gate3:
        results = orch.run_all()

    standard_result = next(r for r in results if r.adapter_name == "nmap")
    assert standard_result.status == ToolStatus.SUCCESS
    # Gate 3 must only have been invoked for the sensitive os_fingerprint
    # adapter, never for the standard/safe_scripts profiles.
    for call in mock_gate3.call_args_list:
        assert "os_fingerprint" in call.args[0] or "nmap_os_fingerprint" in call.args[0]
