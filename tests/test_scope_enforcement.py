"""
Tests confirming scope enforcement blocks out-of-scope targets at both the
ToolBroker layer and the BaseAdapter layer (defense in depth), for source
and APK adapters too -- and that the PROHIBITED_OPERATIONS guard works.
"""
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from adapters.python_ast_linter import PythonAstLinter
from models import ToolStatus
from scope import (
    ProhibitedOperation, ScopeManifest, ScopeTarget, ScopeViolation,
    enforce_prohibited_guard, is_in_scope, require_in_scope,
)
from tool_broker import ToolBroker, adapters_for_asset_type


def _approved_manifest(targets):
    m = ScopeManifest(owner_name="tester", authorization_statement="I own these", targets=targets)
    m.approved = True
    return m


def test_unapproved_manifest_blocks_everything():
    m = ScopeManifest(owner_name="x", authorization_statement="y",
                       targets=[ScopeTarget(identifier="/tmp/proj", asset_type="source_path")])
    assert not is_in_scope("/tmp/proj", "source_path", m)  # not approved yet


def test_source_path_in_scope_allows_subpaths(tmp_path):
    project_dir = tmp_path / "myproject"
    project_dir.mkdir()
    sub_file = project_dir / "app.py"
    sub_file.write_text("print('hi')\n")

    manifest = _approved_manifest([ScopeTarget(identifier=str(project_dir), asset_type="source_path")])
    assert is_in_scope(str(sub_file), "source_path", manifest)
    assert is_in_scope(str(project_dir), "source_path", manifest)


def test_source_path_rejects_sibling_directory(tmp_path):
    project_dir = tmp_path / "myproject"
    project_dir.mkdir()
    sibling_dir = tmp_path / "unrelated_project"
    sibling_dir.mkdir()

    manifest = _approved_manifest([ScopeTarget(identifier=str(project_dir), asset_type="source_path")])
    assert not is_in_scope(str(sibling_dir), "source_path", manifest)


def test_require_in_scope_raises_for_rejected_target(tmp_path):
    manifest = _approved_manifest([ScopeTarget(identifier=str(tmp_path / "a"), asset_type="source_path")])
    with pytest.raises(ScopeViolation):
        require_in_scope(str(tmp_path / "b"), "source_path", manifest)


def test_python_ast_linter_rejects_out_of_scope_path(tmp_path):
    in_scope_dir = tmp_path / "scoped"
    in_scope_dir.mkdir()
    out_of_scope_dir = tmp_path / "not_scoped"
    out_of_scope_dir.mkdir()
    (out_of_scope_dir / "evil.py").write_text("eval('1+1')\n")

    manifest = _approved_manifest([ScopeTarget(identifier=str(in_scope_dir), asset_type="source_path")])
    adapter = PythonAstLinter()
    result = adapter.run(str(out_of_scope_dir), manifest)
    assert result.status == ToolStatus.SKIPPED_OUT_OF_SCOPE
    assert result.findings == []


def test_python_ast_linter_finds_real_issues_in_scope(tmp_path):
    project_dir = tmp_path / "scoped_proj"
    project_dir.mkdir()
    (project_dir / "risky.py").write_text(
        "import subprocess\n"
        "password = 'Sup3rSecretValue123456'\n"
        "subprocess.run('ls ' + 'x', shell=True)\n"
        "eval('2+2')\n"
    )
    manifest = _approved_manifest([ScopeTarget(identifier=str(project_dir), asset_type="source_path")])
    adapter = PythonAstLinter()
    result = adapter.run(str(project_dir), manifest)
    assert result.status == ToolStatus.SUCCESS
    titles = " ".join(f.title_en for f in result.findings)
    assert "eval" in titles.lower()
    assert "shell=True" in titles


def test_tool_broker_rejects_out_of_scope_target(tmp_path):
    in_scope_dir = tmp_path / "scoped"
    in_scope_dir.mkdir()
    manifest = _approved_manifest([ScopeTarget(identifier=str(in_scope_dir), asset_type="source_path")])
    broker = ToolBroker(manifest)
    adapter = adapters_for_asset_type("source_path")[0]  # PythonAstLinter
    result = broker.dispatch(adapter, str(tmp_path / "other_dir"))
    assert result.status == ToolStatus.SKIPPED_OUT_OF_SCOPE


def test_prohibited_operations_guard_blocks_exploit_keyword():
    with pytest.raises(ProhibitedOperation):
        enforce_prohibited_guard("run metasploit exploit module against host")


def test_prohibited_operations_guard_allows_safe_action():
    enforce_prohibited_guard("nmap -sV -T3 --max-rate 100 -oX - 10.0.0.5")  # should not raise
