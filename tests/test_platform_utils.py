"""Smoke tests for platform_utils OS detection."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import platform_utils


def test_detect_os_returns_known_value():
    os_name = platform_utils.detect_os()
    assert os_name in ("windows", "linux", "darwin", "unknown")


def test_which_returns_none_for_nonexistent_binary():
    assert platform_utils.which(["definitely_not_a_real_binary_xyz123"]) is None


def test_which_finds_python_itself():
    # python/python3 should be resolvable in any environment running these tests
    found = platform_utils.which(["python3", "python"])
    assert found is not None


def test_resolve_tool_structure():
    # Should not raise even for unknown tool key, falls back to raw name lookup
    result = platform_utils.resolve_tool("totally_unknown_tool_key")
    assert result is None or isinstance(result, str)


def test_install_hint_always_returns_string():
    for tool_key in platform_utils.INSTALL_HINTS:
        hint = platform_utils.install_hint(tool_key)
        assert isinstance(hint, str) and len(hint) > 0


def test_install_hint_unknown_tool_has_fallback():
    hint = platform_utils.install_hint("some_tool_not_in_table")
    assert "install" in hint.lower()
