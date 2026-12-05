"""
Tests for adapters/api_security_checker.py and agents/api_security_agent.py.

All real network calls are mocked -- this sandbox has no network access
and there is no real API to test against. These tests verify:
  - The safe checker only ever builds/sends GET or OPTIONS requests --
    never POST/PUT/DELETE/TRACE (asserted on the method actually passed
    to the mocked HTTP layer).
  - An out-of-scope api_base_url is rejected BEFORE any HTTP call (the
    HTTP layer is mock-verified to never be invoked).
  - CORS wildcard-origin + credentials=true is correctly flagged.
  - A documented-secured endpoint that answers unauthenticated is flagged
    SUSPECTED, never CONFIRMED.
  - NOT_APPLICABLE / TOOL_UNAVAILABLE status semantics.
"""
import json
import sys
import tempfile
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from adapters.api_security_checker import (
    UnsafeMethodError,
    build_probe_url,
    check_cors_misconfiguration,
    check_rate_limit_headers_present,
    check_verbose_error_leak,
    is_object_id_like_path_param,
    parse_allow_header,
    send_safe_request,
    unexpected_methods_enabled,
)
from agents.api_security_agent import ApiSecurityAgent, assess_not_applicable, has_api_asset_target
from models import ToolStatus, VerificationStatus
from scope import ScopeManifest, ScopeTarget

SAMPLE_SPEC = {
    "openapi": "3.0.0",
    "components": {"securitySchemes": {"bearerAuth": {"type": "http", "scheme": "bearer"}}},
    "security": [{"bearerAuth": []}],
    "paths": {
        "/users/{id}": {
            "get": {"operationId": "getUser", "parameters": [{"name": "id", "in": "path", "required": True}],
                     "responses": {"200": {}}},
        },
        "/public/ping": {
            "get": {"operationId": "ping", "security": [], "responses": {"200": {}}},
        },
    },
}


def _write_spec(spec: dict) -> str:
    fd, path = tempfile.mkstemp(suffix=".json")
    Path(path).write_text(json.dumps(spec), encoding="utf-8")
    return path


def _approved_manifest(targets):
    m = ScopeManifest(owner_name="tester", authorization_statement="I own these targets", targets=targets)
    m.approved = True
    return m


# ---------------------------------------------------------------------------
# Pure function-level tests -- no network, no scope, just logic.
# ---------------------------------------------------------------------------
def test_send_safe_request_rejects_post():
    try:
        send_safe_request("https://example-authorized.test/users", method="POST")
        assert False, "expected UnsafeMethodError"
    except UnsafeMethodError:
        pass


def test_send_safe_request_rejects_put_delete_trace():
    for method in ("PUT", "DELETE", "TRACE", "PATCH"):
        try:
            send_safe_request("https://example-authorized.test/users", method=method)
            assert False, f"expected UnsafeMethodError for {method}"
        except UnsafeMethodError:
            pass


def test_build_probe_url_never_inserts_real_or_guessed_id():
    url = build_probe_url("https://api.example-authorized.test", "/users/{id}")
    assert url == "https://api.example-authorized.test/users/1"
    url2 = build_probe_url("https://api.example-authorized.test", "/orders/{orderId}/items", placeholder="not-a-valid-id")
    assert url2 == "https://api.example-authorized.test/orders/not-a-valid-id/items"


def test_cors_wildcard_with_credentials_is_flagged():
    headers = {"access-control-allow-origin": "*", "access-control-allow-credentials": "true"}
    issue = check_cors_misconfiguration(headers)
    assert issue is not None
    assert issue["check"] == "cors_wildcard_with_credentials"


def test_cors_wildcard_without_credentials_is_not_flagged():
    headers = {"access-control-allow-origin": "*"}
    assert check_cors_misconfiguration(headers) is None


def test_cors_specific_origin_with_credentials_is_not_flagged():
    headers = {"access-control-allow-origin": "https://trusted.example", "access-control-allow-credentials": "true"}
    assert check_cors_misconfiguration(headers) is None


def test_rate_limit_header_detection():
    assert check_rate_limit_headers_present({"x-ratelimit-limit": "100"}) is True
    assert check_rate_limit_headers_present({"retry-after": "30"}) is True
    assert check_rate_limit_headers_present({"content-type": "application/json"}) is False


def test_verbose_error_leak_detection():
    assert check_verbose_error_leak("Traceback (most recent call last):\n  File ...") == "traceback (most recent call last)"
    assert check_verbose_error_leak("{\"error\": \"not found\"}") is None


def test_unexpected_methods_flags_trace_and_undocumented():
    allow = ["GET", "OPTIONS", "TRACE", "PUT"]
    unexpected = unexpected_methods_enabled(allow, documented_methods=["GET"])
    assert "TRACE" in unexpected
    assert "PUT" in unexpected
    assert "GET" not in unexpected
    assert "OPTIONS" not in unexpected


def test_bola_like_param_detection():
    assert is_object_id_like_path_param("id") is True
    assert is_object_id_like_path_param("orderId") is True
    assert is_object_id_like_path_param("userId") is True
    assert is_object_id_like_path_param("category") is False


def test_allow_header_parsing():
    assert parse_allow_header({"allow": "GET, POST, OPTIONS"}) == ["GET", "POST", "OPTIONS"]
    assert parse_allow_header({}) == []


# ---------------------------------------------------------------------------
# Agent-level tests -- scope gating and finding synthesis, HTTP mocked.
# ---------------------------------------------------------------------------
def test_not_applicable_when_no_api_asset_declared():
    manifest = _approved_manifest([ScopeTarget(identifier="10.0.0.5", asset_type="network_host")])
    assert has_api_asset_target(manifest) is False
    result = assess_not_applicable(manifest)
    assert result.status == ToolStatus.NOT_APPLICABLE


def test_tool_unavailable_when_api_asset_has_no_usable_fields():
    target = ScopeTarget(identifier="placeholder", asset_type="api_asset")
    manifest = _approved_manifest([target])
    agent = ApiSecurityAgent()
    result = agent.run("placeholder", manifest)
    assert result.status == ToolStatus.TOOL_UNAVAILABLE


def test_out_of_scope_base_url_rejected_without_any_http_call():
    spec_path = _write_spec(SAMPLE_SPEC)
    target = ScopeTarget(identifier="https://api.example-authorized.test", asset_type="api_asset",
                          openapi_spec_path=spec_path, api_base_url="https://api.example-authorized.test")
    manifest = _approved_manifest([target])
    agent = ApiSecurityAgent()
    with patch("agents.api_security_agent.send_safe_request") as mock_send:
        result = agent.run("https://totally-not-in-scope.test", manifest)
    mock_send.assert_not_called()
    assert result.status == ToolStatus.SKIPPED_OUT_OF_SCOPE


def test_openapi_only_run_flags_unsecured_operation_without_any_http_call():
    spec_path = _write_spec(SAMPLE_SPEC)
    target = ScopeTarget(identifier=spec_path, asset_type="api_asset", openapi_spec_path=spec_path)
    manifest = _approved_manifest([target])
    agent = ApiSecurityAgent()
    with patch("agents.api_security_agent.send_safe_request") as mock_send:
        result = agent.run(spec_path, manifest)
    mock_send.assert_not_called()
    assert result.status == ToolStatus.SUCCESS
    titles = " ".join(f.title_en for f in result.findings)
    assert "NO security requirement" in titles
    assert "/public/ping" in titles


def test_safe_http_checks_only_ever_send_get_and_options():
    spec_path = _write_spec(SAMPLE_SPEC)
    base_url = "https://api.example-authorized.test"
    target = ScopeTarget(identifier=base_url, asset_type="api_asset",
                          openapi_spec_path=spec_path, api_base_url=base_url)
    manifest = _approved_manifest([target])
    agent = ApiSecurityAgent()

    def fake_send(url, method="GET", timeout=10, headers=None):
        assert method in ("GET", "OPTIONS")
        if method == "OPTIONS":
            return 200, {"allow": "GET, OPTIONS"}, ""
        return 200, {"content-type": "application/json"}, "{}"

    with patch("agents.api_security_agent.send_safe_request", side_effect=fake_send) as mock_send:
        result = agent.run(base_url, manifest)

    assert mock_send.called
    for call in mock_send.call_args_list:
        method_used = call.kwargs.get("method", call.args[1] if len(call.args) > 1 else "GET")
        assert method_used in ("GET", "OPTIONS")
    assert result.status == ToolStatus.SUCCESS


def test_cors_wildcard_with_credentials_flagged_through_full_agent_run():
    spec_path = _write_spec(SAMPLE_SPEC)
    base_url = "https://api.example-authorized.test"
    target = ScopeTarget(identifier=base_url, asset_type="api_asset",
                          openapi_spec_path=spec_path, api_base_url=base_url)
    manifest = _approved_manifest([target])
    agent = ApiSecurityAgent()

    def fake_send(url, method="GET", timeout=10, headers=None):
        if method == "OPTIONS":
            return 200, {"allow": "GET, OPTIONS"}, ""
        return 200, {
            "access-control-allow-origin": "*",
            "access-control-allow-credentials": "true",
        }, "{}"

    with patch("agents.api_security_agent.send_safe_request", side_effect=fake_send):
        result = agent.run(base_url, manifest)

    cors_findings = [f for f in result.findings if f.source_tool == "api_security_checker"
                      and "CORS" in f.title_en]
    assert cors_findings
    assert cors_findings[0].verification_status == VerificationStatus.CONFIRMED


def test_missing_auth_on_documented_secured_endpoint_is_suspected_not_confirmed():
    spec_path = _write_spec(SAMPLE_SPEC)
    base_url = "https://api.example-authorized.test"
    target = ScopeTarget(identifier=base_url, asset_type="api_asset",
                          openapi_spec_path=spec_path, api_base_url=base_url)
    manifest = _approved_manifest([target])
    agent = ApiSecurityAgent()

    def fake_send(url, method="GET", timeout=10, headers=None):
        if method == "OPTIONS":
            return 200, {"allow": "GET, OPTIONS"}, ""
        # The /users/{id} operation requires bearerAuth per the spec, but
        # we deliberately simulate an unauthenticated 200 here.
        return 200, {"content-type": "application/json"}, "{\"id\": 1}"

    with patch("agents.api_security_agent.send_safe_request", side_effect=fake_send):
        result = agent.run(base_url, manifest)

    broken_auth_findings = [f for f in result.findings if "Unauthenticated request succeeded" in f.title_en]
    assert broken_auth_findings
    f = broken_auth_findings[0]
    assert f.verification_status == VerificationStatus.SUSPECTED
    assert f.verification_status != VerificationStatus.CONFIRMED
    assert "[SUSPECTED]" in f.title_en


def test_agent_never_issues_a_write_or_delete_call_end_to_end():
    """Belt-and-suspenders end-to-end check: across a full agent run with
    a spec containing a POST operation, no call to send_safe_request ever
    uses anything other than GET/OPTIONS."""
    spec_with_post = dict(SAMPLE_SPEC)
    spec_with_post["paths"] = dict(SAMPLE_SPEC["paths"])
    spec_with_post["paths"]["/orders"] = {
        "post": {"operationId": "createOrder", "responses": {"201": {}}}
    }
    spec_path = _write_spec(spec_with_post)
    base_url = "https://api.example-authorized.test"
    target = ScopeTarget(identifier=base_url, asset_type="api_asset",
                          openapi_spec_path=spec_path, api_base_url=base_url)
    manifest = _approved_manifest([target])
    agent = ApiSecurityAgent()

    seen_methods = []

    def fake_send(url, method="GET", timeout=10, headers=None):
        seen_methods.append(method)
        if method == "OPTIONS":
            return 200, {"allow": "GET, OPTIONS"}, ""
        return 200, {}, "{}"

    with patch("agents.api_security_agent.send_safe_request", side_effect=fake_send):
        agent.run(base_url, manifest)

    assert seen_methods, "expected at least one HTTP call"
    assert set(seen_methods) <= {"GET", "OPTIONS"}
    assert "POST" not in seen_methods and "PUT" not in seen_methods and "DELETE" not in seen_methods
