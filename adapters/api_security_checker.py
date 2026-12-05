"""
adapters/api_security_checker.py

REAL, safe, non-destructive HTTP-based checks for an API base URL that is
IN SCOPE. Same zero-extra-dependency approach as
adapters/http_header_tls_checker.py: only `urllib.request` from the
standard library is used to issue requests, so this works with no
installs; `requests` would be a nicer-ergonomics optional dependency but
is not required and is not used here, for consistency with the existing
web checker.

HARD BOUNDARY (same PROHIBITED_OPERATIONS-protected spirit as the rest of
this project, enforced structurally here, not just documented):
  - Every request this module builds uses GET or OPTIONS. There is no
    code path anywhere in this file that can construct a POST/PUT/PATCH/
    DELETE/TRACE request. `_SAFE_METHODS` is asserted against before any
    request is sent.
  - No authentication bypass is attempted: requests are sent WITHOUT any
    credentials, specifically to observe whether the API *itself* already
    permits that (an "excessive trust" signal), never to try to defeat a
    real auth check with guessed/stolen/brute-forced credentials.
  - No injection payloads: the "malformed request" probe used for the
    verbose-error check substitutes a harmless, non-numeric placeholder
    value (e.g. "not-a-valid-id") into a path parameter to trigger a type
    mismatch -- never a SQLi/XXE/SSRF string, never anything resembling a
    script or command injection payload.
  - No real/guessed object IDs are ever substituted to attempt a BOLA
    exploit -- the BOLA-style check in this module is purely structural
    (it looks at the *shape* of the path template) and never sends an ID
    at all for that specific check.

Deeper ACTIVE testing (real injection probes, authenticated fuzzing,
mass-assignment attempts, etc.) is explicitly NOT implemented here by
design -- see README.md. The documented, correct place for that, within
Gate-3-approved bounds and with real authorization, is a dedicated DAST
tool; this project already integrates OWASP ZAP's baseline scanner
(adapters/zap_adapter.py) for the web/API surface. See
`build_zap_target_list()` below for the hand-off extension point.
"""
from __future__ import annotations

import json as _json
import re
import urllib.error
import urllib.request
from typing import Optional
from urllib.parse import urlparse

_SAFE_METHODS = ("GET", "OPTIONS")

# Harmless, non-injection placeholder values used only to exercise a path
# parameter's type-validation logic (never SQL/XSS/command/XXE payloads).
_BOLA_LIKE_PARAM_RE = re.compile(r"(id|Id|ID)$")
_MALFORMED_PLACEHOLDER = "not-a-valid-id"
_GENERIC_PLACEHOLDER = "1"

_STACK_TRACE_SIGNATURES = (
    "traceback (most recent call last)", "at java.", "at org.springframework",
    "at com.sun.", "system.exception", "stack trace:", "unhandled exception",
    "org.hibernate", "node_modules", "warning: ", "fatal error:", "in file ",
    "on line ", "django.db", "psycopg2.", "sqlstate", "pdoexception",
)


class UnsafeMethodError(Exception):
    """Raised if something ever tries to build a non-GET/OPTIONS request
    through this module -- a hard, structural guard, not just a comment."""


def build_probe_url(base_url: str, path_template: str, placeholder: str = _GENERIC_PLACEHOLDER) -> str:
    """Substitute every `{param}` in an OpenAPI-style path template with a
    harmless placeholder value and join it onto base_url. Never inserts a
    real/guessed object ID -- always the same fixed, inert placeholder."""
    filled = re.sub(r"\{[^{}]+\}", placeholder, path_template)
    return base_url.rstrip("/") + "/" + filled.lstrip("/")


def send_safe_request(url: str, method: str = "GET", timeout: int = 10, headers: Optional[dict] = None):
    """The ONLY sanctioned way this module issues an HTTP request.
    `method` MUST be GET or OPTIONS -- raises UnsafeMethodError otherwise,
    structurally preventing any state-changing call. No credentials are
    ever attached by this function; callers never pass any.

    Returns (status_code, headers_dict, body_text) or raises on a
    connection-level failure (caller decides how to report that)."""
    method = method.upper()
    if method not in _SAFE_METHODS:
        raise UnsafeMethodError(
            f"api_security_checker refuses to send a '{method}' request -- only {_SAFE_METHODS} are permitted."
        )
    req = urllib.request.Request(
        url,
        method=method,
        headers={"User-Agent": "HY-CyberGuard-Local-Agent/1.0 (safe-api-probe)", **(headers or {})},
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 (GET/OPTIONS only, in-scope)
            body = resp.read(200_000).decode("utf-8", errors="replace")
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}, body
    except urllib.error.HTTPError as e:
        body = ""
        try:
            body = e.read(200_000).decode("utf-8", errors="replace")
        except Exception:  # noqa: BLE001
            pass
        return e.code, {k.lower(): v for k, v in (e.headers or {}).items()}, body


# ---------------------------------------------------------------------------
# Individual check logic -- each is a pure function over already-fetched
# data, so it is trivially unit-testable without any real network access.
# ---------------------------------------------------------------------------
def check_cors_misconfiguration(headers: dict) -> Optional[dict]:
    """Flag `Access-Control-Allow-Origin: *` combined with
    `Access-Control-Allow-Credentials: true` -- a well-known CORS
    misconfiguration that lets any origin make credentialed requests."""
    acao = headers.get("access-control-allow-origin", "")
    acac = headers.get("access-control-allow-credentials", "").strip().lower()
    if acao.strip() == "*" and acac == "true":
        return {
            "check": "cors_wildcard_with_credentials",
            "detail": f"Access-Control-Allow-Origin: {acao} together with Access-Control-Allow-Credentials: {acac}",
        }
    return None


def check_rate_limit_headers_present(headers: dict) -> bool:
    """True if ANY common rate-limit-related response header is present.
    Absence does not PROVE there is no rate limiting server-side (many
    gateways rate-limit without exposing headers) -- callers must treat a
    'missing' result as a weak, informational signal only."""
    for key in headers:
        if key.startswith("x-ratelimit") or key in ("retry-after", "x-rate-limit-limit", "x-rate-limit-remaining"):
            return True
    return False


def check_verbose_error_leak(body: str) -> Optional[str]:
    """Look for common stack-trace/verbose-error signatures in a response
    body obtained from a harmless malformed-but-non-injection request.
    Returns the matched signature string, or None."""
    lowered = body.lower()
    for sig in _STACK_TRACE_SIGNATURES:
        if sig in lowered:
            return sig
    return None


def parse_allow_header(headers: dict) -> list:
    allow = headers.get("allow", "")
    return [m.strip().upper() for m in allow.split(",") if m.strip()]


def unexpected_methods_enabled(allow_methods: list, documented_methods: list) -> list:
    """Methods present in a real OPTIONS response's Allow header that are
    either inherently risky to have enabled (TRACE, CONNECT) or were not
    documented for this path in the spec/collection at all."""
    documented_upper = {m.upper() for m in documented_methods}
    risky_always = {"TRACE", "CONNECT"}
    out = []
    for m in allow_methods:
        if m in risky_always or (m not in documented_upper and m not in ("OPTIONS", "HEAD")):
            out.append(m)
    return out


def is_object_id_like_path_param(param_name: str) -> bool:
    """Structural-only BOLA/BFLA signal: does this path parameter's NAME
    look like it identifies a specific object (e.g. 'id', 'userId',
    'orderId')? This NEVER inspects or guesses a real ID value -- it only
    looks at the parameter name string from the spec."""
    name = param_name.strip("{} ")
    return bool(_BOLA_LIKE_PARAM_RE.search(name)) or name.lower() in ("id", "uuid", "guid")


def build_zap_target_list(base_url: str, endpoints: list) -> list:
    """Extension point: turn the parsed endpoint list into a flat list of
    full target URLs that could be handed to adapters.zap_adapter's
    ZapBaselineAdapter (or a future OpenAPI-aware ZAP variant that passes
    `-f openapi -t <spec_url_or_path>` to zap-baseline.py) for deeper,
    AUTHORIZED, Gate-3-bounded active DAST testing. This project does not
    currently auto-wire this list into ZapBaselineAdapter.build_argv()
    (which today takes a single base URL, not a per-endpoint list) --
    that remains a clean, documented extension point rather than a
    half-built feature. See README.md 'Hand-off to OWASP ZAP' section.
    """
    urls = []
    seen = set()
    for ep in endpoints:
        url = build_probe_url(base_url, ep.get("path", ""))
        if url not in seen:
            seen.add(url)
            urls.append(url)
    return urls
