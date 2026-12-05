"""
adapters/banner_grab_adapter.py

REAL, read-only, socket-based banner-grab helper for common service
ports. Opens a plain TCP connection to each well-known port on the
in-scope host, waits briefly for any data the service sends
unprompted (many services -- SSH, FTP, SMTP, POP3, IMAP -- announce a
banner immediately on connect), and records it verbatim as evidence.

This is NOT an authentication attempt of any kind: no credentials are
ever sent, no protocol-specific handshake/login is performed, and no
SMB session/negotiation payload is sent (a bare connect to port 445 is
attempted purely to confirm the port is open; nothing further is
transmitted). If nothing is received within the short read timeout,
the port is simply reported as open-with-no-banner -- never fabricated.

Explicitly out of scope for this adapter (by design, matching the
platform's non-destructive boundary): no SMB auth negotiation, no
protocol fuzzing, no payload of any kind.
"""
from __future__ import annotations

import socket

from adapters.base import BaseAdapter
from models import AdapterResult, Finding, Severity, ToolStatus
from scope import ScopeManifest

COMMON_PORTS = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 80: "http",
    110: "pop3", 143: "imap", 443: "https", 445: "smb",
    3306: "mysql", 3389: "rdp", 5432: "postgresql", 6379: "redis",
    8080: "http-alt",
}


class BannerGrabAdapter(BaseAdapter):
    name = "banner_grab"
    asset_type = "network_host"

    def is_available(self) -> bool:
        # Pure stdlib (socket) -- always available.
        return True

    def install_hint(self) -> str:
        return "Built on the Python standard library `socket` module -- no installation required."

    def _run(self, target: str, manifest: ScopeManifest, ports=None, connect_timeout: float = 1.5,
              read_timeout: float = 1.5, **kwargs) -> AdapterResult:
        host = target.split(":")[0]
        ports_to_try = ports or list(COMMON_PORTS.keys())
        findings = []

        for port in ports_to_try:
            label = COMMON_PORTS.get(port, "unknown")
            open_result = self._probe_port(host, port, connect_timeout, read_timeout)
            if open_result is None:
                continue  # port closed/filtered -- not a finding, just not open
            banner = open_result
            if banner:
                findings.append(Finding(
                    title_en=f"Port {port}/tcp ({label}) open; banner received",
                    title_fa=f"پورت {port}/tcp ({label}) باز است؛ بنر دریافت شد",
                    description_en=f"Connected to {host}:{port} and received (no authentication attempted): "
                                   f"{banner!r}",
                    description_fa=f"اتصال به {host}:{port} برقرار شد و این مقدار دریافت شد (بدون تلاش برای احراز هویت): "
                                   f"{banner!r}",
                    severity=Severity.INFO, source_tool=self.name, target=f"{host}:{port}",
                    evidence=banner,
                    recommendation_en="Confirm this service/version is intentionally exposed and up to date.",
                    recommendation_fa="بررسی کنید این سرویس/نسخه عمداً در دسترس و به‌روز است.",
                ))
            else:
                findings.append(Finding(
                    title_en=f"Port {port}/tcp ({label}) open; no banner on connect",
                    title_fa=f"پورت {port}/tcp ({label}) باز است؛ هیچ بنری هنگام اتصال دریافت نشد",
                    description_en=f"Connected to {host}:{port} successfully; service sent no data within "
                                   f"{read_timeout}s (no data was sent to it either -- read-only probe).",
                    description_fa=f"اتصال به {host}:{port} موفق بود؛ سرویس ظرف {read_timeout} ثانیه داده‌ای ارسال نکرد "
                                   f"(هیچ داده‌ای نیز به آن ارسال نشد -- پروب فقط‌خوانی).",
                    severity=Severity.INFO, source_tool=self.name, target=f"{host}:{port}",
                    evidence="connect() succeeded, recv() returned no data within timeout",
                    recommendation_en="Confirm this port is intentionally exposed.",
                    recommendation_fa="بررسی کنید این پورت عمداً در دسترس قرار گرفته است.",
                ))

        return AdapterResult(
            adapter_name=self.name, target=target, status=ToolStatus.SUCCESS,
            findings=findings,
            message_en=f"Read-only banner-grab probe completed against {host}; {len(findings)} open port(s) found "
                       f"out of {len(ports_to_try)} checked.",
            message_fa=f"پروب بنرگیری فقط‌خوانی روی {host} کامل شد؛ از {len(ports_to_try)} پورت بررسی‌شده، "
                       f"{len(findings)} پورت باز یافت شد.",
        )

    @staticmethod
    def _probe_port(host: str, port: int, connect_timeout: float, read_timeout: float):
        """Return None if the port could not be connected to (closed/
        filtered/unreachable); return "" if connected but no banner
        arrived; return the decoded banner string otherwise. Never sends
        any data -- read-only recv() only."""
        try:
            with socket.create_connection((host, port), timeout=connect_timeout) as sock:
                sock.settimeout(read_timeout)
                try:
                    data = sock.recv(256)
                except (socket.timeout, OSError):
                    return ""
                return data.decode("utf-8", errors="replace").strip() if data else ""
        except (socket.timeout, OSError, ConnectionRefusedError):
            return None
