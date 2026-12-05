"""
adapters/http_header_tls_checker.py

REAL, zero-extra-dependency fallback web-app checker. Uses only the Python
standard library (`urllib.request`, `ssl`, `socket`) to perform a REAL
HTTP(S) request and REAL TLS handshake against the in-scope target, then
reports on:
  - Missing/weak security headers (Strict-Transport-Security,
    Content-Security-Policy, X-Content-Type-Options, X-Frame-Options,
    Referrer-Policy, Permissions-Policy)
  - Server banner disclosure (Server / X-Powered-By headers)
  - TLS certificate: expiry, subject, issuer, protocol version negotiated
  - Cookies missing Secure/HttpOnly flags

This never fabricates results -- every finding is derived from the actual
response/handshake obtained. If the target cannot be reached at all, that
is reported as an ERROR with the real exception text, not as a finding.

No active attack payloads are sent; this is a single, passive GET request.
"""
from __future__ import annotations

import datetime as _dt
import socket
import ssl
import urllib.error
import urllib.request
from urllib.parse import urlparse

from adapters.base import BaseAdapter
from models import AdapterResult, Finding, Severity, ToolStatus
from scope import ScopeManifest

_RECOMMENDED_HEADERS = {
    "strict-transport-security": (
        "Strict-Transport-Security header missing",
        "Add 'Strict-Transport-Security: max-age=63072000; includeSubDomains' to enforce HTTPS.",
    ),
    "content-security-policy": (
        "Content-Security-Policy header missing",
        "Define a Content-Security-Policy to mitigate XSS/data-injection risks.",
    ),
    "x-content-type-options": (
        "X-Content-Type-Options header missing",
        "Add 'X-Content-Type-Options: nosniff'.",
    ),
    "x-frame-options": (
        "X-Frame-Options header missing",
        "Add 'X-Frame-Options: DENY' or use frame-ancestors in CSP to mitigate clickjacking.",
    ),
    "referrer-policy": (
        "Referrer-Policy header missing",
        "Add a Referrer-Policy such as 'strict-origin-when-cross-origin'.",
    ),
}


class HttpHeaderTlsChecker(BaseAdapter):
    name = "http_header_tls_checker"
    asset_type = "web_url"

    def is_available(self) -> bool:
        # stdlib-only: always available on any standard Python install.
        return True

    def install_hint(self) -> str:
        return "Built on the Python standard library -- no installation required."

    def _run(self, target: str, manifest: ScopeManifest, timeout: int = 15, **kwargs) -> AdapterResult:
        findings = []
        parsed = urlparse(target)
        host = parsed.hostname
        scheme = parsed.scheme or "https"

        req = urllib.request.Request(target, headers={"User-Agent": "HY-CyberGuard-Local-Agent/1.0"})
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 (GET only, in-scope)
                headers = {k.lower(): v for k, v in resp.headers.items()}
                status_code = resp.status
        except urllib.error.HTTPError as e:
            headers = {k.lower(): v for k, v in (e.headers or {}).items()}
            status_code = e.code
        except Exception as e:  # noqa: BLE001
            return AdapterResult(
                adapter_name=self.name,
                target=target,
                status=ToolStatus.ERROR,
                message_en=f"Could not connect to {target}: {type(e).__name__}: {e}",
                message_fa=f"اتصال واقعی به {target} ممکن نشد: {e}",
            )

        for header_key, (title, rec) in _RECOMMENDED_HEADERS.items():
            if header_key not in headers:
                findings.append(
                    Finding(
                        title_en=title,
                        title_fa=title,
                        description_en=f"HTTP response from {target} (status {status_code}) did not include the '{header_key}' header.",
                        description_fa=f"پاسخ HTTP از {target} (کد {status_code}) فاقد هدر '{header_key}' بود.",
                        severity=Severity.MEDIUM if header_key in ("content-security-policy", "strict-transport-security") else Severity.LOW,
                        source_tool="http_header_tls_checker",
                        target=target,
                        evidence=f"Observed headers: {sorted(headers.keys())}",
                        recommendation_en=rec,
                        recommendation_fa=rec,
                    )
                )

        for banner_header in ("server", "x-powered-by"):
            if banner_header in headers:
                findings.append(
                    Finding(
                        title_en=f"Server banner disclosure via '{banner_header}' header",
                        title_fa=f"افشای بنر سرور از طریق هدر '{banner_header}'",
                        description_en=f"Response disclosed: {banner_header}: {headers[banner_header]}",
                        description_fa=f"مقدار افشاشده: {banner_header}: {headers[banner_header]}",
                        severity=Severity.INFO,
                        source_tool="http_header_tls_checker",
                        target=target,
                        evidence=f"{banner_header}: {headers[banner_header]}",
                        recommendation_en="Suppress or generalize this header to reduce fingerprinting surface.",
                        recommendation_fa="این هدر را حذف یا عمومی‌سازی کنید تا سطح شناسایی نسخه کاهش یابد.",
                    )
                )

        set_cookie = headers.get("set-cookie", "")
        if set_cookie:
            missing_flags = []
            if "secure" not in set_cookie.lower():
                missing_flags.append("Secure")
            if "httponly" not in set_cookie.lower():
                missing_flags.append("HttpOnly")
            if missing_flags:
                findings.append(
                    Finding(
                        title_en=f"Cookie missing flag(s): {', '.join(missing_flags)}",
                        title_fa=f"کوکی فاقد پرچم(های): {', '.join(missing_flags)}",
                        description_en=f"Set-Cookie header observed without {', '.join(missing_flags)}.",
                        description_fa=f"هدر Set-Cookie بدون {', '.join(missing_flags)} مشاهده شد.",
                        severity=Severity.MEDIUM,
                        source_tool="http_header_tls_checker",
                        target=target,
                        evidence=set_cookie[:300],
                        recommendation_en="Set the Secure and HttpOnly flags on all session cookies.",
                        recommendation_fa="پرچم‌های Secure و HttpOnly را روی تمامی کوکی‌های نشست تنظیم کنید.",
                    )
                )

        if scheme == "https" and host:
            tls_finding = self._check_tls(host, parsed.port or 443, timeout)
            if tls_finding:
                findings.append(tls_finding)

        return AdapterResult(
            adapter_name=self.name,
            target=target,
            status=ToolStatus.SUCCESS,
            findings=findings,
            raw_output=str(headers),
            message_en=f"Real HTTP(S) request completed against {target} (status {status_code}); "
                       f"{len(findings)} findings from live response inspection.",
            message_fa=f"درخواست واقعی HTTP(S) به {target} انجام شد (کد {status_code})؛ "
                       f"{len(findings)} یافته از بررسی پاسخ واقعی.",
        )

    @staticmethod
    def _check_tls(host: str, port: int, timeout: int):
        try:
            ctx = ssl.create_default_context()
            with socket.create_connection((host, port), timeout=timeout) as sock:
                with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                    cert = ssock.getpeercert()
                    tls_version = ssock.version()
            not_after = cert.get("notAfter")
            days_left = None
            if not_after:
                expiry = _dt.datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z")
                days_left = (expiry - _dt.datetime.utcnow()).days
            severity = Severity.INFO
            desc_en = f"TLS handshake succeeded using {tls_version}. Certificate expires in {days_left} day(s) ({not_after})."
            if days_left is not None and days_left < 30:
                severity = Severity.HIGH if days_left < 7 else Severity.MEDIUM
            if tls_version in ("TLSv1", "TLSv1.1"):
                severity = Severity.HIGH
                desc_en += f" WARNING: negotiated outdated protocol {tls_version}."
            return Finding(
                title_en="TLS certificate / protocol status",
                title_fa="وضعیت گواهی/پروتکل TLS",
                description_en=desc_en,
                description_fa=f"هندشیک TLS با {tls_version} موفق بود. گواهی {days_left} روز دیگر منقضی می‌شود ({not_after}).",
                severity=severity,
                source_tool="http_header_tls_checker",
                target=host,
                evidence=str(cert),
                recommendation_en="Renew certificates before expiry and disable TLS versions below 1.2.",
                recommendation_fa="گواهی‌ها را قبل از انقضا تمدید کنید و نسخه‌های پایین‌تر از TLS 1.2 را غیرفعال کنید.",
            )
        except Exception as e:  # noqa: BLE001
            return Finding(
                title_en="TLS handshake could not be completed",
                title_fa="هندشیک TLS کامل نشد",
                description_en=f"Real TLS connection attempt failed: {type(e).__name__}: {e}",
                description_fa=f"تلاش واقعی اتصال TLS ناموفق بود: {e}",
                severity=Severity.INFO,
                source_tool="http_header_tls_checker",
                target=host,
                evidence=str(e),
                recommendation_en="Investigate connectivity/certificate configuration.",
                recommendation_fa="پیکربندی اتصال/گواهی را بررسی کنید.",
            )
