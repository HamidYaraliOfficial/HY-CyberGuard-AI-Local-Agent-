"""
adapters/nmap_adapter.py

REAL network adapter. Shells out to the real `nmap` binary (never
shell=True, argv list only) against a target that must already be
present in the approved Scope Manifest.

Supported safe scan profiles (selectable at plan time via the
`profile` kwarg / registry instance):

  "quick"         -- nmap -T4 -F <target>
                     Fast top-100-ports scan. No version detection.
  "standard"      -- nmap -sV -T3 --max-rate <=200 -oX - <target>
                     Service/version detection at a bounded, non-aggressive rate.
  "safe_scripts"  -- standard + "--script=default,safe"
                     Adds ONLY nmap's "default" and "safe" NSE script
                     categories. The PROHIBITED_OPERATIONS guard
                     independently blocks "vuln", "exploit", "intrusive",
                     "dos" and "brute" categories even if a caller tried
                     to request them -- this adapter never builds argv
                     containing those categories in the first place.
  "os_fingerprint" -- standard + "-O" (best-effort OS fingerprinting).
                      This profile is marked `sensitive = True` and MUST
                      pass through Gate 3 (sensitive-action approval)
                      before it runs, even under
                      --approve-all-nonsensitive -- OS fingerprinting
                      sends extra non-standard probe packets and is kept
                      behind the stricter gate by default. This is
                      configurable: an operator can still choose profile
                      "os_fingerprint" explicitly, they will just always
                      be asked to confirm it specifically.

No NSE scripts beyond the "default"/"safe" categories are ever added,
and the PROHIBITED_OPERATIONS guard (scope.py) is checked against the
exact argv immediately before every subprocess call -- defense in
depth, not just this adapter's own discipline.

After parsing real nmap XML output, each service with an identified
product/version is passed through adapters.cve_correlation to produce
SUSPECTED (never CONFIRMED) correlation findings against an offline
seed CVE list, with an optional opt-in real NVD API lookup.
"""
from __future__ import annotations

import xml.etree.ElementTree as ET

import platform_utils
from adapters.base import BaseAdapter
from adapters.cve_correlation import correlate_service_to_cves
from models import AdapterResult, Finding, Severity, ToolStatus
from scope import ScopeManifest

# Only nmap NSE script categories that are documented as safe/informational.
# "default" pulls in a curated, maintainer-vetted safe-by-default set;
# "safe" is nmap's own "will not crash/DoS the target" category.
# This allowlist is enforced here AND independently blocked-if-violated
# by scope.PROHIBITED_OPERATIONS (categories: vuln/exploit/dos/brute/intrusive).
ALLOWED_NSE_CATEGORIES = ("default", "safe")

_PROFILE_BASE_FLAGS = {
    "quick": ["-T4", "-F"],
    "standard": ["-sV", "-T3"],
    "safe_scripts": ["-sV", "-T3", f"--script={','.join(ALLOWED_NSE_CATEGORIES)}"],
    "os_fingerprint": ["-sV", "-O", "-T3"],
}


class NmapAdapter(BaseAdapter):
    """Registry-selectable nmap adapter. Instantiate with a `profile`
    to register a distinct plan-time entry, e.g.:
        NmapAdapter(profile="standard")
        NmapAdapter(profile="safe_scripts")
        NmapAdapter(profile="os_fingerprint", sensitive=True)
    """
    asset_type = "network_host"

    def __init__(self, profile: str = "standard", sensitive: bool = False):
        if profile not in _PROFILE_BASE_FLAGS:
            raise ValueError(f"Unknown nmap profile: {profile!r}")
        self.profile = profile
        self.sensitive = sensitive
        self.name = "nmap" if profile == "standard" else f"nmap_{profile}"

    def is_available(self) -> bool:
        return platform_utils.resolve_tool("nmap") is not None

    def install_hint(self) -> str:
        return platform_utils.install_hint("nmap")

    def build_argv(self, target: str, max_rate: int = 100, profile: str = None) -> list:
        """Build the exact, bounded argv list for the given (or this
        adapter's own) profile. Exposed separately so tests can verify
        command construction without running nmap."""
        profile = profile or self.profile
        binary = platform_utils.resolve_tool("nmap") or "nmap"
        max_rate = min(int(max_rate), 200)  # hard ceiling regardless of caller input
        flags = list(_PROFILE_BASE_FLAGS[profile])
        if profile != "quick":
            flags += ["--max-rate", str(max_rate)]
        return [binary] + flags + ["-oX", "-", target]

    def _run(self, target: str, manifest: ScopeManifest, max_rate: int = 100,
              timeout: int = 300, nvd_lookup: bool = False, **kwargs) -> AdapterResult:
        argv = self.build_argv(target, max_rate=max_rate)
        proc = self.run_subprocess(argv, timeout=timeout)

        if proc.returncode not in (0,) and not proc.stdout.strip():
            return AdapterResult(
                adapter_name=self.name,
                target=target,
                status=ToolStatus.ERROR,
                raw_output=proc.stderr,
                message_en=f"nmap exited with code {proc.returncode} and produced no XML output.",
                message_fa="nmap با خطا به پایان رسید و خروجی XML تولید نشد.",
            )

        findings = self._parse_xml(proc.stdout, target, profile=self.profile, nvd_lookup=nvd_lookup)
        return AdapterResult(
            adapter_name=self.name,
            target=target,
            status=ToolStatus.SUCCESS,
            findings=findings,
            raw_output=proc.stdout,
            message_en=f"nmap ({self.profile} profile) completed; {len(findings)} findings parsed from real XML output.",
            message_fa=f"nmap (پروفایل {self.profile}) با موفقیت اجرا شد؛ {len(findings)} یافته از خروجی XML واقعی استخراج شد.",
        )

    @staticmethod
    def _parse_xml(xml_text: str, target: str, profile: str = "standard", nvd_lookup: bool = False) -> list:
        findings = []
        try:
            root = ET.fromstring(xml_text)
        except ET.ParseError:
            return findings

        for host in root.findall("host"):
            addr_el = host.find("address")
            host_ip = addr_el.get("addr") if addr_el is not None else target

            if profile == "os_fingerprint":
                os_el = host.find("os")
                if os_el is not None:
                    for match in os_el.findall("osmatch"):
                        name = match.get("name", "unknown")
                        accuracy = match.get("accuracy", "0")
                        findings.append(
                            Finding(
                                title_en=f"Best-effort OS guess: {name} ({accuracy}% accuracy)",
                                title_fa=f"برآورد سیستم‌عامل (بهترین تلاش): {name} (دقت {accuracy}٪)",
                                description_en=f"nmap -O OS fingerprinting for {host_ip} suggests '{name}' at "
                                               f"{accuracy}% confidence. This is a best-effort, non-destructive "
                                               f"fingerprinting guess -- never treat it as certain.",
                                description_fa=f"شناسایی سیستم‌عامل nmap -O برای {host_ip} سیستم‌عامل '{name}' را با "
                                               f"{accuracy}٪ اطمینان پیشنهاد می‌دهد. این یک برآورد غیرمخرب و بهترین‌تلاش "
                                               f"است -- هرگز آن را قطعی تلقی نکنید.",
                                severity=Severity.INFO,
                                source_tool="nmap_os_fingerprint",
                                target=host_ip,
                                evidence=f"osmatch name={name} accuracy={accuracy}",
                                recommendation_en="Confirm the actual OS/patch level out-of-band if this matters "
                                                   "for your risk assessment.",
                                recommendation_fa="در صورت اهمیت برای ارزیابی ریسک، سیستم‌عامل/سطح پچ واقعی را از "
                                                   "کانالی دیگر تأیید کنید.",
                            )
                        )

            ports_el = host.find("ports")
            if ports_el is None:
                continue
            for port in ports_el.findall("port"):
                state_el = port.find("state")
                if state_el is None or state_el.get("state") != "open":
                    continue
                portid = port.get("portid")
                proto = port.get("protocol")
                service_el = port.find("service")
                service_name = service_el.get("name") if service_el is not None else "unknown"
                product = service_el.get("product", "") if service_el is not None else ""
                version = service_el.get("version", "") if service_el is not None else ""
                svc_desc = f"{service_name} {product} {version}".strip()
                findings.append(
                    Finding(
                        title_en=f"Open port {portid}/{proto} ({service_name})",
                        title_fa=f"پورت باز {portid}/{proto} ({service_name})",
                        description_en=f"Host {host_ip} has open port {portid}/{proto} running {svc_desc or 'an unidentified service'}.",
                        description_fa=f"میزبان {host_ip} دارای پورت باز {portid}/{proto} با سرویس {svc_desc or 'نامشخص'} است.",
                        severity=Severity.INFO,
                        source_tool="nmap",
                        target=host_ip,
                        evidence=svc_desc,
                        recommendation_en="Confirm this service is intended to be exposed; disable or firewall it if not required.",
                        recommendation_fa="بررسی کنید این سرویس عمداً در دسترس قرار گرفته است؛ در غیر این صورت آن را غیرفعال یا فایروال کنید.",
                    )
                )

                # Safe NSE script output (default/safe categories only)
                for script_el in port.findall("script"):
                    script_id = script_el.get("id", "")
                    script_out = (script_el.get("output", "") or "")[:1500]
                    findings.append(
                        Finding(
                            title_en=f"NSE script result: {script_id}",
                            title_fa=f"نتیجه اسکریپت NSE: {script_id}",
                            description_en=f"Safe NSE script '{script_id}' on {host_ip}:{portid} reported: {script_out}",
                            description_fa=f"اسکریپت ایمن NSE «{script_id}» روی {host_ip}:{portid} نتیجه داد: {script_out}",
                            severity=Severity.LOW,
                            source_tool="nmap_nse_safe",
                            target=host_ip,
                            evidence=script_out,
                            recommendation_en="Review this NSE script's documentation for the specific implication.",
                            recommendation_fa="برای مفهوم دقیق، مستندات این اسکریپت NSE را بررسی کنید.",
                        )
                    )

                if product:
                    findings.extend(
                        correlate_service_to_cves(
                            target=host_ip, service_name=service_name, product=product,
                            version=version, nvd_lookup=nvd_lookup,
                        )
                    )
        return findings
