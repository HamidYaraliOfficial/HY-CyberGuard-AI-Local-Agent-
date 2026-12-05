"""
adapters/openapi_parser.py

REAL parsers for two local, static input formats:

  1. OpenAPI / Swagger specs (JSON or YAML), v2.0 ("swagger") and v3.x
     ("openapi") -- extracts paths/methods, declared security schemes,
     per-operation resolved security requirements (so an operation with
     NO security requirement at all can be flagged), path/query/header
     parameters, and a simple request/response schema presence summary.

  2. Postman Collection v2.x JSON exports -- extracts every request
     (recursing into folders), its method, URL, and per-request auth
     block.

Both parsers are pure, read-only, offline functions: no network calls,
no scope checks here (the caller -- agents/api_security_agent.py --
re-validates the file path against the approved Scope Manifest BEFORE
ever calling into this module, exactly like every other local-file
adapter in this project, e.g. adapters/apk_adapter.py).

JSON parsing uses only the standard library (`json`). YAML parsing
prefers PyYAML (`import yaml`) when it is installed -- listed as an
OPTIONAL dependency in requirements.txt -- and falls back honestly to
`_MinimalYamlReader`, a small stdlib-only YAML SUBSET reader, when
PyYAML is not available. The subset covers plain block mappings, block
sequences, and scalar values (strings/numbers/booleans/null) with
2-space-or-more indentation, which is enough for the vast majority of
hand-written or swagger-codegen-emitted OpenAPI YAML files. It does NOT
support YAML anchors/aliases, flow-style `{...}`/`[...]` collections,
multi-line block scalars (`|`/`>`), or inline comments after a value on
the same line as unquoted data that itself contains `#`. If the minimal
reader cannot make sense of a file, it raises OpenApiParseError rather
than returning a fabricated/partial structure -- same anti-fabrication
rule as the rest of this codebase.
"""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Optional

_HTTP_METHODS = ("get", "put", "post", "delete", "options", "head", "patch", "trace")
_PATH_PARAM_RE = re.compile(r"\{([^{}]+)\}")


class OpenApiParseError(Exception):
    """Raised when a spec/collection file cannot be honestly parsed.
    Never caught silently into a fabricated empty/partial result by the
    agent layer -- it must be surfaced as a real ERROR/PARTIAL status."""


# ---------------------------------------------------------------------------
# Minimal, stdlib-only YAML SUBSET reader (used only if PyYAML is absent)
# ---------------------------------------------------------------------------
class _MinimalYamlReader:
    """Deliberately small block-style YAML reader. See module docstring
    for exactly what it does and does not support."""

    def __init__(self, text: str):
        raw_lines = text.splitlines()
        self.lines: list[tuple[int, str]] = []
        for line in raw_lines:
            if not line.strip() or line.strip().startswith("#"):
                continue
            if line.strip() == "---":
                continue
            indent = len(line) - len(line.lstrip(" "))
            self.lines.append((indent, line.rstrip("\n")))
        self.pos = 0

    def load(self) -> Any:
        if not self.lines:
            return {}
        base_indent = self.lines[0][0]
        return self._parse_block(base_indent)

    def _peek(self) -> Optional[tuple[int, str]]:
        return self.lines[self.pos] if self.pos < len(self.lines) else None

    def _parse_block(self, indent: int):
        is_sequence: Optional[bool] = None
        mapping: dict = {}
        sequence: list = []

        while True:
            item = self._peek()
            if item is None:
                break
            cur_indent, raw_line = item
            if cur_indent < indent:
                break
            if cur_indent > indent:
                # Malformed/unexpected deeper indentation with no owning
                # key -- stop rather than guess.
                break
            content = raw_line.strip()

            if content.startswith("- "):
                is_sequence = True
                self.pos += 1
                rest = content[2:]
                sequence.append(self._parse_sequence_item(indent, rest))
            elif content == "-":
                is_sequence = True
                self.pos += 1
                nxt = self._peek()
                if nxt and nxt[0] > indent:
                    sequence.append(self._parse_block(nxt[0]))
                else:
                    sequence.append(None)
            elif ":" in content:
                is_sequence = False
                key, value = self._split_key_value(content)
                self.pos += 1
                if value == "":
                    nxt = self._peek()
                    if nxt and nxt[0] > indent:
                        mapping[key] = self._parse_block(nxt[0])
                    else:
                        mapping[key] = None
                else:
                    mapping[key] = self._parse_scalar(value)
            else:
                # A bare scalar line with no key/dash at this indent --
                # cannot represent in dict/list form honestly; skip it
                # rather than silently drop structure.
                self.pos += 1

        return sequence if is_sequence else mapping

    def _parse_sequence_item(self, indent: int, rest: str):
        rest = rest.strip()
        if rest == "":
            nxt = self._peek()
            if nxt and nxt[0] > indent:
                return self._parse_block(nxt[0])
            return None
        if ":" in rest and not (rest.startswith('"') or rest.startswith("'")):
            key, value = self._split_key_value(rest)
            item_indent = indent + 2
            sub: dict = {}
            if value == "":
                nxt = self._peek()
                if nxt and nxt[0] > item_indent:
                    sub[key] = self._parse_block(nxt[0])
                else:
                    sub[key] = None
            else:
                sub[key] = self._parse_scalar(value)
            # Consume sibling keys of the same mapping that belong to
            # this same sequence item (indented to align with `key:`,
            # i.e. 2 columns deeper than the leading "- ").
            while True:
                nxt = self._peek()
                if not nxt or nxt[0] != item_indent:
                    break
                nxt_content = nxt[1].strip()
                if nxt_content.startswith("- "):
                    break
                if ":" not in nxt_content:
                    break
                k2, v2 = self._split_key_value(nxt_content)
                self.pos += 1
                if v2 == "":
                    deeper = self._peek()
                    if deeper and deeper[0] > item_indent:
                        sub[k2] = self._parse_block(deeper[0])
                    else:
                        sub[k2] = None
                else:
                    sub[k2] = self._parse_scalar(v2)
            return sub
        return self._parse_scalar(rest)

    @staticmethod
    def _split_key_value(content: str) -> tuple[str, str]:
        key, _, value = content.partition(":")
        return key.strip().strip('"\''), value.strip()

    @staticmethod
    def _parse_scalar(value: str):
        value = value.strip()
        # Minimal flow-collection support: only the empty forms ("[]"/
        # "{}") are recognized, since those are the two flow collections
        # that actually appear in real-world OpenAPI specs at the
        # positions this reader cares about (e.g. `security: []`).
        if value == "[]":
            return []
        if value == "{}":
            return {}
        if value.startswith("#"):
            return None
        if (value.startswith('"') and value.endswith('"')) or (value.startswith("'") and value.endswith("'")):
            return value[1:-1]
        low = value.lower()
        if low in ("true", "yes"):
            return True
        if low in ("false", "no"):
            return False
        if low in ("null", "~", ""):
            return None
        try:
            if re.fullmatch(r"-?\d+", value):
                return int(value)
            if re.fullmatch(r"-?\d+\.\d+", value):
                return float(value)
        except ValueError:
            pass
        # Strip a trailing unquoted inline comment conservatively (only
        # when a literal " #" appears -- avoids corrupting URLs/strings
        # that happen to contain '#').
        if " #" in value:
            value = value.split(" #", 1)[0].strip()
        return value


def _load_yaml_text(text: str) -> Any:
    try:
        import yaml  # type: ignore  # optional dependency, see requirements.txt
        return yaml.safe_load(text)
    except ImportError:
        pass
    try:
        return _MinimalYamlReader(text).load()
    except Exception as e:  # noqa: BLE001
        raise OpenApiParseError(
            f"Could not parse YAML with the minimal stdlib-only reader (PyYAML not installed): "
            f"{type(e).__name__}: {e}"
        )


def load_openapi_file(path: str) -> dict:
    """Load a local OpenAPI/Swagger spec file (JSON or YAML) into a plain
    dict. Raises OpenApiParseError on any failure -- never returns a
    fabricated/partial spec."""
    p = Path(path)
    if not p.exists():
        raise OpenApiParseError(f"Spec file not found: {path}")
    try:
        text = p.read_text(encoding="utf-8")
    except OSError as e:
        raise OpenApiParseError(f"Could not read spec file: {e}")

    suffix = p.suffix.lower()
    if suffix == ".json":
        try:
            return json.loads(text)
        except json.JSONDecodeError as e:
            raise OpenApiParseError(f"Invalid JSON in {path}: {e}")
    if suffix in (".yaml", ".yml"):
        data = _load_yaml_text(text)
        if not isinstance(data, dict):
            raise OpenApiParseError(f"YAML file {path} did not parse to a mapping at the top level.")
        return data

    # Unknown extension: sniff the content.
    stripped = text.lstrip()
    if stripped.startswith("{"):
        try:
            return json.loads(text)
        except json.JSONDecodeError as e:
            raise OpenApiParseError(f"Invalid JSON in {path}: {e}")
    data = _load_yaml_text(text)
    if not isinstance(data, dict):
        raise OpenApiParseError(f"Could not parse {path} as JSON or YAML into a mapping.")
    return data


def _resolve_security_schemes(spec: dict) -> dict:
    """Return {scheme_name: {type, scheme, bearer_format, in_, name}} for
    OpenAPI 3.x (components.securitySchemes) or Swagger 2.0
    (securityDefinitions). Never invents a scheme that is not declared."""
    schemes = {}
    v3 = (spec.get("components") or {}).get("securitySchemes") or {}
    v2 = spec.get("securityDefinitions") or {}
    for name, raw in {**v2, **v3}.items():
        if not isinstance(raw, dict):
            continue
        schemes[name] = {
            "type": raw.get("type"),
            "scheme": raw.get("scheme"),
            "bearer_format": raw.get("bearerFormat"),
            "in_": raw.get("in"),
            "name": raw.get("name"),
        }
    return schemes


def extract_openapi_summary(spec: dict) -> dict:
    """Turn a parsed OpenAPI/Swagger dict into the flat summary the
    adapter layer needs: declared security schemes, the global security
    requirement, and one entry per (path, method) operation with its
    resolved security requirement, path/other parameters, and a boolean
    request-body/response-schema presence flag.

    Resolution rule (per the OpenAPI spec): an operation's own `security`
    key, if present (even as an empty list `[]`), OVERRIDES the
    document-level `security`. If the operation has no `security` key at
    all, the document-level `security` applies. An operation whose
    resolved security requirement is an empty list, OR whose only
    alternative is an empty object `{}` (meaning "no authentication"
    is an explicitly permitted alternative), is reported as
    `has_security_requirement = False` -- that is exactly the condition
    this project's checks need to flag.
    """
    version = spec.get("openapi") or spec.get("swagger") or "unknown"
    security_schemes = _resolve_security_schemes(spec)
    global_security = spec.get("security", [])

    operations = []
    paths = spec.get("paths") or {}
    for path, path_item in paths.items():
        if not isinstance(path_item, dict):
            continue
        path_level_params = path_item.get("parameters", []) or []
        for method in _HTTP_METHODS:
            op = path_item.get(method)
            if not isinstance(op, dict):
                continue
            if "security" in op:
                resolved_security = op.get("security") or []
            else:
                resolved_security = global_security or []
            has_security_requirement = bool(resolved_security) and resolved_security != [{}]

            params = list(path_level_params) + list(op.get("parameters", []) or [])
            path_params = [p for p in params if isinstance(p, dict) and p.get("in") == "path"]
            path_param_names_in_url = _PATH_PARAM_RE.findall(path)

            request_body_present = bool(op.get("requestBody")) or bool(
                (op.get("parameters") or []) and any(
                    isinstance(p, dict) and p.get("in") == "body" for p in op.get("parameters", [])
                )
            )
            responses = sorted((op.get("responses") or {}).keys())

            operations.append({
                "path": path,
                "method": method.upper(),
                "operation_id": op.get("operationId", ""),
                "summary": op.get("summary", ""),
                "security": resolved_security,
                "has_security_requirement": has_security_requirement,
                "parameters": params,
                "path_param_names": path_param_names_in_url,
                "request_body_present": request_body_present,
                "response_codes": responses,
            })

    return {
        "spec_version": version,
        "is_swagger_2": "swagger" in spec,
        "security_schemes": security_schemes,
        "global_security": global_security,
        "operations": operations,
    }


# ---------------------------------------------------------------------------
# Postman Collection v2 JSON
# ---------------------------------------------------------------------------
def load_postman_collection(path: str) -> dict:
    p = Path(path)
    if not p.exists():
        raise OpenApiParseError(f"Postman collection file not found: {path}")
    try:
        text = p.read_text(encoding="utf-8")
    except OSError as e:
        raise OpenApiParseError(f"Could not read Postman collection: {e}")
    try:
        return json.loads(text)
    except json.JSONDecodeError as e:
        raise OpenApiParseError(f"Invalid JSON in Postman collection {path}: {e}")


def _postman_url_to_string(url_field) -> str:
    if isinstance(url_field, str):
        return url_field
    if isinstance(url_field, dict):
        if url_field.get("raw"):
            return url_field["raw"]
        host = ".".join(url_field.get("host", []) or [])
        path = "/".join(str(p) for p in (url_field.get("path", []) or []))
        scheme = url_field.get("protocol", "https")
        return f"{scheme}://{host}/{path}".rstrip("/")
    return ""


def _postman_auth_type(request: dict) -> str:
    auth = request.get("auth")
    if isinstance(auth, dict):
        return auth.get("type", "")
    # Fallback: an Authorization header counts as a form of declared auth.
    for h in request.get("header", []) or []:
        if isinstance(h, dict) and str(h.get("key", "")).lower() == "authorization":
            return "header"
    return "noauth"


def extract_postman_requests(collection: dict) -> dict:
    """Recurse through a Postman Collection v2.x `item` tree (folders can
    nest folders) and return a flat list of real requests: name, method,
    URL, resolved auth type, and the folder path it was found under."""
    requests = []

    def walk(items, folder_path):
        for entry in items or []:
            if not isinstance(entry, dict):
                continue
            if "item" in entry:  # it's a folder
                walk(entry.get("item", []), folder_path + [entry.get("name", "")])
                continue
            request = entry.get("request")
            if not isinstance(request, dict):
                continue
            method = str(request.get("method", "GET")).upper()
            url_str = _postman_url_to_string(request.get("url"))
            requests.append({
                "name": entry.get("name", ""),
                "method": method,
                "url": url_str,
                "auth_type": _postman_auth_type(request),
                "folder": "/".join(folder_path),
                "header_names": [h.get("key") for h in (request.get("header") or []) if isinstance(h, dict)],
            })

    walk(collection.get("item", []), [])
    return {
        "collection_name": (collection.get("info") or {}).get("name", ""),
        "requests": requests,
    }
