"""
adapters/tls_deep_adapter.py

REAL, zero-extra-dependency deep TLS/SSL adapter for the `network_host`
asset type (as opposed to http_header_tls_checker, which only runs
against an already-identified `web_url`). This lets the platform TLS
-inspect any in-scope host:port pair directly -- e.g. 443, 8443, 465,
993, 995, 636 -- without requiring a full HTTP request to succeed first.

Checks performed, all passive/read-only (a single TLS ClientHello per
protocol probe -- never any exploit payload, never any write/attack
request):
  1. Certificate chain validation using the platform's default trust
     store (ssl.create_default_context()) -- reports whether the chain
     validates, and the real exception text if not.
  2. Certificate expiry (days remaining).
  3. Negotiated protocol version + cipher on a normal connection.
  4. Weak/deprecated protocol support: separately attempts a handshake
     forcing SSLv3/TLSv1.0/TLSv1.1 (minimum_version==maximum_version==that
     version) and reports whether the SERVER accepts it. This is a real,
     passive TLS handshake probe -- not a scan for an exploit, not a
     downgrade attack, just "does the server still speak this protocol".

Target format: "host" (defaults to port 443) or "host:port".
"""
from __future__ import annotations

import datetime as _dt
import socket
import ssl

from adapters.base import BaseAdapter
from models import AdapterResult, Finding, Severity, ToolStatus
from scope import ScopeManifest

_WEAK_PROTOCOLS = []
for _name in ("SSLv3", "TLSv1", "TLSv1_1"):
    _ver = getattr(ssl.TLSVersion, _name, None)
    if _ver is not None:
        _WEAK_PROTOCOLS.append((_name.replace("_", "."), _ver))


def _split_host_port(target: str, default_port: int = 443):
    if ":" in target and not target.count(":") > 1:
        host, _, port_str = target.rpartition(":")
        try:
            return host, int(port_str)
        except ValueError:
            return target, default_port
    return target, default_port


class TlsDeepAdapter(BaseAdapter):
    name = "tls_deep_check"
    asset_type = "network_host"

    def is_available(self) -> bool:
        # Pure stdlib (ssl/socket) -- always available.
        return True

    def install_hint(self) -> str:
        return "Built on the Python standard library `ssl`/`socket` modules -- no installation required."

    def _run(self, target: str, manifest: ScopeManifest, port: int = 443, timeout: int = 10, **kwargs) -> AdapterResult:
        host, parsed_port = _split_host_port(target, default_port=port)
        findings = []

        # 1+2+3: normal handshake, cert chain + expiry + negotiated protocol/cipher.
        try:
            ctx = ssl.create_default_context()
            with socket.create_connection((host, parsed_port), timeout=timeout) as sock:
                with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                    cert = ssock.getpeercert()
                    protocol = ssock.version()
                    cipher = ssock.cipher()
        except ssl.SSLCertVerificationError as e:
            findings.append(Finding(
                title_en="TLS certificate chain FAILED validation",
                title_fa="زنجیره گواهی TLS در تأیید اعتبار شکست خورد",
                description_en=f"Certificate chain validation against the system trust store failed: {e}",
                description_fa=f"تأیید اعتبار زنجیره گواهی در برابر فروشگاه اعتماد سیستم ناموفق بود: {e}",
                severity=Severity.HIGH, source_tool=self.name, target=f"{host}:{parsed_port}",
                evidence=str(e),
                recommendation_en="Install a valid certificate signed by a trusted CA, or add the correct "
                                   "intermediate chain.",
                recommendation_fa="یک گواهی معتبر امضاشده توسط CA مورد اعتماد نصب کنید یا زنجیره میانی صحیح را اضافه کنید.",
            ))
            cert, protocol, cipher = None, None, None
        except Exception as e:  # noqa: BLE001
            return AdapterResult(
                adapter_name=self.name, target=target, status=ToolStatus.ERROR,
                message_en=f"Could not establish a TLS connection to {host}:{parsed_port}: {type(e).__name__}: {e}",
                message_fa=f"برقراری اتصال TLS با {host}:{parsed_port} ممکن نشد: {e}",
            )

        if cert is not None:
            not_after = cert.get("notAfter")
            days_left = None
            if not_after:
                try:
                    expiry = _dt.datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z")
                    days_left = (expiry - _dt.datetime.utcnow()).days
                except ValueError:
                    pass
            sev = Severity.INFO
            if days_left is not None and days_left < 30:
                sev = Severity.HIGH if days_left < 7 else Severity.MEDIUM
            findings.append(Finding(
                title_en=f"TLS handshake succeeded ({protocol}, {cipher[0] if cipher else 'unknown cipher'})",
                title_fa=f"هندشیک TLS موفق بود ({protocol}, {cipher[0] if cipher else 'رمز نامشخص'})",
                description_en=f"Certificate for {host} expires in {days_left} day(s) ({not_after}). "
                               f"Negotiated protocol: {protocol}. Cipher: {cipher}.",
                description_fa=f"گواهی {host} در {days_left} روز دیگر منقضی می‌شود ({not_after}). "
                               f"پروتکل مذاکره‌شده: {protocol}. رمز: {cipher}.",
                severity=sev, source_tool=self.name, target=f"{host}:{parsed_port}",
                evidence=str(cert),
                recommendation_en="Renew the certificate well before expiry; confirm negotiated protocol is >= TLS 1.2.",
                recommendation_fa="گواهی را مدت‌ها پیش از انقضا تمدید کنید؛ از مذاکره پروتکل >= TLS 1.2 مطمئن شوید.",
            ))

        # 4: weak/deprecated protocol support probes.
        for proto_label, tls_version in _WEAK_PROTOCOLS:
            accepted, detail = self._probe_protocol(host, parsed_port, tls_version, timeout)
            if accepted:
                findings.append(Finding(
                    title_en=f"Deprecated protocol {proto_label} is still accepted by the server",
                    title_fa=f"پروتکل قدیمی {proto_label} همچنان توسط سرور پذیرفته می‌شود",
                    description_en=f"A handshake forcing {proto_label} succeeded against {host}:{parsed_port}. "
                                   f"{proto_label} is deprecated and should be disabled.",
                    description_fa=f"هندشیک با اجبار پروتکل {proto_label} در برابر {host}:{parsed_port} موفق بود. "
                                   f"پروتکل {proto_label} منسوخ شده و باید غیرفعال شود.",
                    severity=Severity.HIGH, source_tool=self.name, target=f"{host}:{parsed_port}",
                    evidence=detail,
                    recommendation_en=f"Disable {proto_label} support in the server's TLS configuration.",
                    recommendation_fa=f"پشتیبانی از {proto_label} را در پیکربندی TLS سرور غیرفعال کنید.",
                ))

        return AdapterResult(
            adapter_name=self.name, target=target, status=ToolStatus.SUCCESS,
            findings=findings,
            message_en=f"Deep TLS check completed against {host}:{parsed_port}; {len(findings)} findings from real handshakes.",
            message_fa=f"بررسی عمیق TLS در برابر {host}:{parsed_port} کامل شد؛ {len(findings)} یافته از هندشیک‌های واقعی.",
        )

    @staticmethod
    def _probe_protocol(host: str, port: int, tls_version, timeout: int):
        """Attempt a single, passive handshake forcing exactly `tls_version`.
        Returns (accepted: bool, detail: str). Never sends an exploit
        payload -- a bare TLS ClientHello/handshake only."""
        try:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            ctx.minimum_version = tls_version
            ctx.maximum_version = tls_version
            with socket.create_connection((host, port), timeout=timeout) as sock:
                with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                    return True, f"Handshake succeeded at forced version {ssock.version()}"
        except ssl.SSLError as e:
            return False, str(e)
        except Exception as e:  # noqa: BLE001
            return False, str(e)
