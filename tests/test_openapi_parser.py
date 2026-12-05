"""
Tests for adapters/openapi_parser.py:
  - OpenAPI JSON parsing extracts paths/methods, security schemes, and
    flags operations with no security requirement.
  - A minimal inline YAML fixture is also parsed correctly (exercises
    the stdlib-only fallback reader directly, independent of whether
    PyYAML happens to be installed in the test environment).
  - Postman Collection v2 JSON parsing extracts requests (including from
    nested folders) and per-request auth type.
  - Parse errors are raised honestly (never a fabricated empty result)
    for a missing/invalid file.
"""
import json
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from adapters.openapi_parser import (
    OpenApiParseError,
    _MinimalYamlReader,
    extract_openapi_summary,
    extract_postman_requests,
    load_openapi_file,
    load_postman_collection,
)

SAMPLE_OPENAPI_SPEC = {
    "openapi": "3.0.0",
    "info": {"title": "Sample API", "version": "1.0"},
    "components": {
        "securitySchemes": {
            "bearerAuth": {"type": "http", "scheme": "bearer", "bearerFormat": "JWT"},
            "apiKeyAuth": {"type": "apiKey", "in": "header", "name": "X-API-Key"},
        }
    },
    "security": [{"bearerAuth": []}],
    "paths": {
        "/users/{id}": {
            "get": {
                "operationId": "getUser",
                "parameters": [{"name": "id", "in": "path", "required": True, "schema": {"type": "string"}}],
                "responses": {"200": {"description": "ok"}},
                # no own `security` key -> inherits global (bearerAuth required)
            },
            "delete": {
                "operationId": "deleteUser",
                "security": [],  # explicitly overrides global -> NO auth required
                "parameters": [{"name": "id", "in": "path", "required": True, "schema": {"type": "string"}}],
                "responses": {"204": {"description": "no content"}},
            },
        },
        "/public/ping": {
            "get": {
                "operationId": "ping",
                "security": [{}],  # explicit "no auth is an allowed alternative"
                "responses": {"200": {"description": "ok"}},
            }
        },
        "/orders/{orderId}/items": {
            "post": {
                "operationId": "addItem",
                "parameters": [{"name": "orderId", "in": "path", "required": True, "schema": {"type": "string"}}],
                "requestBody": {"content": {"application/json": {"schema": {"type": "object"}}}},
                "responses": {"201": {"description": "created"}},
            }
        },
    },
}

SAMPLE_OPENAPI_YAML = """\
openapi: "3.0.0"
info:
  title: Sample YAML API
  version: "1.0"
security:
  - apiKeyAuth: []
components:
  securitySchemes:
    apiKeyAuth:
      type: apiKey
      in: header
      name: X-API-Key
paths:
  /items:
    get:
      operationId: listItems
      responses:
        "200":
          description: ok
  /items/{itemId}:
    delete:
      operationId: deleteItem
      security: []
      parameters:
        - name: itemId
          in: path
          required: true
"""

SAMPLE_POSTMAN_COLLECTION = {
    "info": {"name": "Demo Collection", "schema": "https://schema.getpostman.com/json/collection/v2.1.0/"},
    "item": [
        {
            "name": "Auth",
            "item": [
                {
                    "name": "Login",
                    "request": {
                        "method": "POST",
                        "header": [],
                        "url": {"raw": "https://api.example-authorized.test/auth/login"},
                    },
                }
            ],
        },
        {
            "name": "Get Widget",
            "request": {
                "method": "GET",
                "header": [{"key": "Authorization", "value": "Bearer {{token}}"}],
                "url": "https://api.example-authorized.test/widgets/1",
            },
        },
        {
            "name": "Public Health Check",
            "request": {
                "method": "GET",
                "header": [],
                "url": "https://api.example-authorized.test/health",
                "auth": {"type": "noauth"},
            },
        },
    ],
}


def _write_tmp(content: str, suffix: str) -> str:
    fd, path = tempfile.mkstemp(suffix=suffix)
    Path(path).write_text(content, encoding="utf-8")
    return path


def test_load_openapi_json_file():
    path = _write_tmp(json.dumps(SAMPLE_OPENAPI_SPEC), ".json")
    spec = load_openapi_file(path)
    assert spec["openapi"] == "3.0.0"


def test_extract_openapi_summary_paths_and_methods():
    summary = extract_openapi_summary(SAMPLE_OPENAPI_SPEC)
    ops_by_key = {(op["method"], op["path"]): op for op in summary["operations"]}
    assert ("GET", "/users/{id}") in ops_by_key
    assert ("DELETE", "/users/{id}") in ops_by_key
    assert ("POST", "/orders/{orderId}/items") in ops_by_key
    assert len(summary["operations"]) == 4


def test_extract_openapi_summary_security_schemes():
    summary = extract_openapi_summary(SAMPLE_OPENAPI_SPEC)
    assert "bearerAuth" in summary["security_schemes"]
    assert summary["security_schemes"]["bearerAuth"]["type"] == "http"
    assert summary["security_schemes"]["bearerAuth"]["scheme"] == "bearer"
    assert "apiKeyAuth" in summary["security_schemes"]
    assert summary["security_schemes"]["apiKeyAuth"]["in_"] == "header"


def test_operation_without_own_security_inherits_global_and_is_secured():
    summary = extract_openapi_summary(SAMPLE_OPENAPI_SPEC)
    get_user = next(op for op in summary["operations"] if op["method"] == "GET" and op["path"] == "/users/{id}")
    assert get_user["has_security_requirement"] is True


def test_operation_with_empty_security_list_is_flagged_unsecured():
    summary = extract_openapi_summary(SAMPLE_OPENAPI_SPEC)
    delete_user = next(op for op in summary["operations"] if op["method"] == "DELETE" and op["path"] == "/users/{id}")
    assert delete_user["has_security_requirement"] is False


def test_operation_with_optional_empty_object_security_is_flagged_unsecured():
    summary = extract_openapi_summary(SAMPLE_OPENAPI_SPEC)
    ping = next(op for op in summary["operations"] if op["path"] == "/public/ping")
    assert ping["has_security_requirement"] is False


def test_path_param_names_extracted():
    summary = extract_openapi_summary(SAMPLE_OPENAPI_SPEC)
    add_item = next(op for op in summary["operations"] if op["path"] == "/orders/{orderId}/items")
    assert "orderId" in add_item["path_param_names"]
    assert add_item["request_body_present"] is True


def test_load_openapi_yaml_file_minimal_reader_path():
    # Force the stdlib-only minimal reader directly (independent of
    # whether PyYAML happens to be installed in this environment), since
    # that fallback path is exactly what README.md promises works with
    # zero extra install.
    parsed = _MinimalYamlReader(SAMPLE_OPENAPI_YAML).load()
    assert parsed["openapi"] == "3.0.0"
    assert "apiKeyAuth" in parsed["components"]["securitySchemes"]
    summary = extract_openapi_summary(parsed)
    ops_by_key = {(op["method"], op["path"]): op for op in summary["operations"]}
    assert ("GET", "/items") in ops_by_key
    assert ("DELETE", "/items/{itemId}") in ops_by_key
    assert ops_by_key[("GET", "/items")]["has_security_requirement"] is True
    assert ops_by_key[("DELETE", "/items/{itemId}")]["has_security_requirement"] is False


def test_load_openapi_yaml_file_via_load_openapi_file():
    path = _write_tmp(SAMPLE_OPENAPI_YAML, ".yaml")
    spec = load_openapi_file(path)
    assert spec["openapi"] == "3.0.0"
    summary = extract_openapi_summary(spec)
    assert len(summary["operations"]) == 2


def test_load_openapi_file_missing_raises_parse_error():
    missing_path = str(Path(tempfile.mkdtemp()) / "definitely-does-not-exist.json")
    try:
        load_openapi_file(missing_path)
        assert False, "expected OpenApiParseError"
    except OpenApiParseError:
        pass


def test_load_openapi_file_invalid_json_raises_parse_error():
    path = _write_tmp("{not valid json", ".json")
    try:
        load_openapi_file(path)
        assert False, "expected OpenApiParseError"
    except OpenApiParseError:
        pass


def test_postman_collection_extracts_requests_from_nested_folders():
    collection_path = _write_tmp(json.dumps(SAMPLE_POSTMAN_COLLECTION), ".json")
    collection = load_postman_collection(collection_path)
    summary = extract_postman_requests(collection)
    assert summary["collection_name"] == "Demo Collection"
    names = {r["name"] for r in summary["requests"]}
    assert {"Login", "Get Widget", "Public Health Check"} == names
    login = next(r for r in summary["requests"] if r["name"] == "Login")
    assert login["folder"] == "Auth"
    assert login["method"] == "POST"


def test_postman_collection_auth_type_resolution():
    collection = SAMPLE_POSTMAN_COLLECTION
    summary = extract_postman_requests(collection)
    by_name = {r["name"]: r for r in summary["requests"]}
    assert by_name["Get Widget"]["auth_type"] == "header"  # inferred from Authorization header
    assert by_name["Public Health Check"]["auth_type"] == "noauth"


def test_postman_collection_invalid_json_raises_parse_error():
    path = _write_tmp("{not valid json", ".json")
    try:
        load_postman_collection(path)
        assert False, "expected OpenApiParseError"
    except OpenApiParseError:
        pass
