"""
Tests for the npm-audit integration added to DependencyCveAdapter, and
for the new SbomInventoryAdapter. All subprocess calls are mocked --
npm/pip-audit/osv-scanner are not required to be installed in this
sandbox.
"""
import json
import sys
from pathlib import Path
from unittest.mock import MagicMock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from adapters.dependency_cve_adapter import DependencyCveAdapter
from adapters.sbom_inventory_adapter import SbomInventoryAdapter
from models import ToolStatus
from scope import ScopeManifest, ScopeTarget


def _approved_manifest(targets):
    m = ScopeManifest(owner_name="tester", authorization_statement="I own these", targets=targets)
    m.approved = True
    return m


def test_dependency_adapter_not_assessed_when_nothing_installed_or_recognized(tmp_path):
    manifest = _approved_manifest([ScopeTarget(identifier=str(tmp_path), asset_type="source_path")])
    adapter = DependencyCveAdapter()
    with patch("platform_utils.resolve_tool", return_value=None):
        result = adapter.run(str(tmp_path), manifest)
    assert result.status == ToolStatus.NOT_ASSESSED
    assert result.install_hint is not None


def test_npm_audit_runs_when_package_json_present_and_npm_installed(tmp_path):
    (tmp_path / "package.json").write_text('{"dependencies": {"lodash": "4.17.0"}}')
    manifest = _approved_manifest([ScopeTarget(identifier=str(tmp_path), asset_type="source_path")])
    adapter = DependencyCveAdapter()

    npm_report = {
        "vulnerabilities": {
            "lodash": {"severity": "high", "via": ["GHSA-fake-1234"]},
        }
    }
    fake_proc = MagicMock()
    fake_proc.stdout = json.dumps(npm_report)
    fake_proc.stderr = ""
    fake_proc.returncode = 1  # npm audit exits non-zero when vulns found -- expected, not an error

    def fake_resolve(tool_key):
        return "/usr/bin/npm" if tool_key == "npm" else None

    with patch("platform_utils.resolve_tool", side_effect=fake_resolve), \
         patch.object(DependencyCveAdapter, "_run_subprocess_in_dir", return_value=fake_proc) as mock_run:
        result = adapter.run(str(tmp_path), manifest)

    mock_run.assert_called_once()
    assert result.status == ToolStatus.SUCCESS
    assert len(result.findings) == 1
    assert "lodash" in result.findings[0].title_en


def test_npm_audit_never_runs_npm_audit_fix():
    """Defense-in-depth: confirm the argv built for npm never contains a
    mutating subcommand like 'fix'."""
    adapter = DependencyCveAdapter()
    captured = {}

    def fake_run_subprocess_in_dir(self, argv, cwd, timeout):
        captured["argv"] = argv
        fake_proc = MagicMock()
        fake_proc.stdout = json.dumps({"vulnerabilities": {}})
        fake_proc.stderr = ""
        fake_proc.returncode = 0
        return fake_proc

    with patch.object(DependencyCveAdapter, "_run_subprocess_in_dir", fake_run_subprocess_in_dir):
        adapter._run_npm_audit("/usr/bin/npm", "/tmp/proj", 60)

    assert "fix" not in captured["argv"]
    assert captured["argv"] == ["/usr/bin/npm", "audit", "--json"]


def test_dependency_adapter_rejects_out_of_scope_path(tmp_path):
    in_scope = tmp_path / "scoped"
    in_scope.mkdir()
    manifest = _approved_manifest([ScopeTarget(identifier=str(in_scope), asset_type="source_path")])
    adapter = DependencyCveAdapter()
    result = adapter.run(str(tmp_path / "unscoped"), manifest)
    assert result.status == ToolStatus.SKIPPED_OUT_OF_SCOPE


# ---------------------------------------------------------------------
# SbomInventoryAdapter
# ---------------------------------------------------------------------
def test_sbom_inventory_parses_requirements_txt(tmp_path):
    (tmp_path / "requirements.txt").write_text("flask==2.0.1\n# comment\nrequests>=2.25\n\n")
    manifest = _approved_manifest([ScopeTarget(identifier=str(tmp_path), asset_type="source_path")])
    adapter = SbomInventoryAdapter()
    result = adapter.run(str(tmp_path), manifest)
    assert result.status == ToolStatus.SUCCESS
    evidence = result.findings[0].evidence
    assert "flask" in evidence and "requests" in evidence


def test_sbom_inventory_parses_package_json(tmp_path):
    (tmp_path / "package.json").write_text(json.dumps({"dependencies": {"lodash": "^4.17.0"}}))
    manifest = _approved_manifest([ScopeTarget(identifier=str(tmp_path), asset_type="source_path")])
    adapter = SbomInventoryAdapter()
    result = adapter.run(str(tmp_path), manifest)
    assert result.status == ToolStatus.SUCCESS
    assert "lodash" in result.findings[0].evidence


def test_sbom_inventory_not_assessed_without_manifest_files(tmp_path):
    manifest = _approved_manifest([ScopeTarget(identifier=str(tmp_path), asset_type="source_path")])
    adapter = SbomInventoryAdapter()
    result = adapter.run(str(tmp_path), manifest)
    assert result.status == ToolStatus.NOT_ASSESSED
