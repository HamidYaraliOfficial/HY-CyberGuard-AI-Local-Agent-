"""
adapters/external_stub_adapters.py

Consistent "real-when-installed, honest-stub-otherwise" adapters for:
semgrep, gitleaks, trivy, testssl.sh, MobSF.

Pattern:
  - shutil.which-based availability check (platform_utils.resolve_tool)
  - If present: run the REAL documented safe invocation (argv list,
    never shell=True) and attach the real raw output as evidence. These
    adapters do a best-effort generic parse (JSON where the tool supports
    it) but, importantly, never claim SUCCESS with fabricated findings --
    if parsing fails they report PARTIAL with the raw output attached so a
    human can read it.
  - If absent: TOOL_UNAVAILABLE with a precise install hint. This is
    always honest -- it is structurally impossible for these adapters to
    report a finding when the binary is missing, since is_available()
    gates _run() in BaseAdapter.run().

This keeps the architecture uniform across every "remaining" tool named in
the spec, and makes each one trivial to upgrade to a fully custom parser
later (that is `semgrep --json`, `gitleaks detect --report-format json`,
`trivy fs --format json`, `testssl.sh --jsonfile -`).
"""
from __future__ import annotations

import json

import platform_utils
from adapters.base import BaseAdapter
from models import AdapterResult, Finding, Severity, ToolStatus
from scope import ScopeManifest


class SemgrepAdapter(BaseAdapter):
    name = "semgrep"
    asset_type = "source_path"

    def is_available(self) -> bool:
        return platform_utils.resolve_tool("semgrep") is not None

    def install_hint(self) -> str:
        return platform_utils.install_hint("semgrep")

    def _run(self, target: str, manifest: ScopeManifest, timeout: int = 600, **kwargs) -> AdapterResult:
        binary = platform_utils.resolve_tool("semgrep")
        argv = [binary, "--config", "auto", "--json", "--quiet", target]
        proc = self.run_subprocess(argv, timeout=timeout)
        try:
            data = json.loads(proc.stdout)
        except json.JSONDecodeError:
            return AdapterResult(
                adapter_name=self.name, target=target, status=ToolStatus.PARTIAL,
                raw_output=(proc.stdout + proc.stderr)[-8000:],
                message_en="semgrep ran; output was not JSON-parsable, raw output attached.",
                message_fa="semgrep اجرا شد؛ خروجی JSON قابل‌تجزیه نبود، خروجی خام پیوست شد.",
            )
        findings = []
        for r in data.get("results", []):
            sev_raw = r.get("extra", {}).get("severity", "INFO").upper()
            sev = {"ERROR": Severity.HIGH, "WARNING": Severity.MEDIUM, "INFO": Severity.LOW}.get(sev_raw, Severity.INFO)
            findings.append(
                Finding(
                    title_en=r.get("check_id", "semgrep finding"),
                    title_fa=r.get("check_id", "یافته semgrep"),
                    description_en=r.get("extra", {}).get("message", "")[:1000],
                    description_fa=r.get("extra", {}).get("message", "")[:1000],
                    severity=sev, source_tool="semgrep", target=r.get("path", target),
                    evidence=f"{r.get('path')}:{r.get('start', {}).get('line')}",
                    recommendation_en="Review the semgrep rule documentation for remediation guidance.",
                    recommendation_fa="برای راهنمای رفع، مستندات قانون semgrep را بررسی کنید.",
                )
            )
        return AdapterResult(
            adapter_name=self.name, target=target, status=ToolStatus.SUCCESS,
            findings=findings, raw_output=json.dumps(data)[:20000],
            message_en=f"semgrep completed; {len(findings)} real findings parsed.",
            message_fa=f"semgrep کامل شد؛ {len(findings)} یافته واقعی استخراج شد.",
        )


class GitleaksAdapter(BaseAdapter):
    name = "gitleaks"
    asset_type = "source_path"

    def is_available(self) -> bool:
        return platform_utils.resolve_tool("gitleaks") is not None

    def install_hint(self) -> str:
        return platform_utils.install_hint("gitleaks")

    def _run(self, target: str, manifest: ScopeManifest, timeout: int = 300, **kwargs) -> AdapterResult:
        binary = platform_utils.resolve_tool("gitleaks")
        argv = [binary, "detect", "--source", target, "--report-format", "json", "--report-path", "-", "--no-git"]
        proc = self.run_subprocess(argv, timeout=timeout)
        try:
            data = json.loads(proc.stdout) if proc.stdout.strip() else []
        except json.JSONDecodeError:
            return AdapterResult(
                adapter_name=self.name, target=target, status=ToolStatus.PARTIAL,
                raw_output=(proc.stdout + proc.stderr)[-8000:],
                message_en="gitleaks ran; output was not JSON-parsable, raw output attached.",
                message_fa="gitleaks اجرا شد؛ خروجی JSON قابل‌تجزیه نبود، خروجی خام پیوست شد.",
            )
        findings = [
            Finding(
                title_en=f"Potential secret: {item.get('RuleID', 'unknown-rule')}",
                title_fa=f"احتمال وجود رمز محرمانه: {item.get('RuleID', 'نامشخص')}",
                description_en=f"{item.get('File')}:{item.get('StartLine')} matched rule {item.get('RuleID')}",
                description_fa=f"{item.get('File')}:{item.get('StartLine')} با قانون {item.get('RuleID')} مطابقت داشت",
                severity=Severity.HIGH, source_tool="gitleaks", target=item.get("File", target),
                evidence=item.get("Match", "")[:300],
                recommendation_en="Rotate the exposed credential immediately and remove it from history.",
                recommendation_fa="بلادرنگ اعتبارنامه افشا‌شده را تغییر دهید و از تاریخچه حذف کنید.",
            )
            for item in data
        ]
        return AdapterResult(
            adapter_name=self.name, target=target, status=ToolStatus.SUCCESS,
            findings=findings, raw_output=json.dumps(data)[:20000],
            message_en=f"gitleaks completed; {len(findings)} real findings parsed.",
            message_fa=f"gitleaks کامل شد؛ {len(findings)} یافته واقعی استخراج شد.",
        )


class TrivyAdapter(BaseAdapter):
    name = "trivy"
    asset_type = "source_path"

    def is_available(self) -> bool:
        return platform_utils.resolve_tool("trivy") is not None

    def install_hint(self) -> str:
        return platform_utils.install_hint("trivy")

    def _run(self, target: str, manifest: ScopeManifest, timeout: int = 600, **kwargs) -> AdapterResult:
        binary = platform_utils.resolve_tool("trivy")
        argv = [binary, "fs", "--format", "json", "--quiet", target]
        proc = self.run_subprocess(argv, timeout=timeout)
        try:
            data = json.loads(proc.stdout)
        except json.JSONDecodeError:
            return AdapterResult(
                adapter_name=self.name, target=target, status=ToolStatus.PARTIAL,
                raw_output=(proc.stdout + proc.stderr)[-8000:],
                message_en="trivy ran; output was not JSON-parsable, raw output attached.",
                message_fa="trivy اجرا شد؛ خروجی JSON قابل‌تجزیه نبود، خروجی خام پیوست شد.",
            )
        findings = []
        for result in data.get("Results", []):
            for vuln in result.get("Vulnerabilities", []) or []:
                sev_raw = vuln.get("Severity", "UNKNOWN").upper()
                sev = {"CRITICAL": Severity.CRITICAL, "HIGH": Severity.HIGH, "MEDIUM": Severity.MEDIUM, "LOW": Severity.LOW}.get(sev_raw, Severity.INFO)
                findings.append(
                    Finding(
                        title_en=f"{vuln.get('PkgName')} {vuln.get('InstalledVersion')}: {vuln.get('VulnerabilityID')}",
                        title_fa=f"{vuln.get('PkgName')} {vuln.get('InstalledVersion')}: {vuln.get('VulnerabilityID')}",
                        description_en=(vuln.get("Title") or "")[:1000],
                        description_fa=(vuln.get("Title") or "")[:1000],
                        severity=sev, source_tool="trivy", target=target,
                        evidence=json.dumps(vuln)[:1500],
                        recommendation_en=f"Upgrade to {vuln.get('FixedVersion')}" if vuln.get("FixedVersion") else "No fix published yet.",
                        recommendation_fa=f"ارتقا به نسخه {vuln.get('FixedVersion')}" if vuln.get("FixedVersion") else "هنوز نسخه رفع‌شده منتشر نشده است.",
                    )
                )
        return AdapterResult(
            adapter_name=self.name, target=target, status=ToolStatus.SUCCESS,
            findings=findings, raw_output=json.dumps(data)[:20000],
            message_en=f"trivy completed; {len(findings)} real findings parsed.",
            message_fa=f"trivy کامل شد؛ {len(findings)} یافته واقعی استخراج شد.",
        )


class TestsslAdapter(BaseAdapter):
    name = "testssl"
    asset_type = "network_host"

    def is_available(self) -> bool:
        return platform_utils.resolve_tool("testssl") is not None

    def install_hint(self) -> str:
        return platform_utils.install_hint("testssl")

    def _run(self, target: str, manifest: ScopeManifest, timeout: int = 600, **kwargs) -> AdapterResult:
        binary = platform_utils.resolve_tool("testssl")
        argv = [binary, "--jsonfile-pretty", "-", "--quiet", target]
        proc = self.run_subprocess(argv, timeout=timeout)
        raw = proc.stdout
        try:
            data = json.loads(raw)
        except json.JSONDecodeError:
            return AdapterResult(
                adapter_name=self.name, target=target, status=ToolStatus.PARTIAL,
                raw_output=raw[-8000:],
                message_en="testssl.sh ran; JSON output not found/parsable in stdout, raw output attached.",
                message_fa="testssl.sh اجرا شد؛ خروجی JSON در stdout قابل‌تجزیه نبود، خروجی خام پیوست شد.",
            )
        findings = [
            Finding(
                title_en=f"{item.get('id')}: {item.get('finding')}",
                title_fa=f"{item.get('id')}: {item.get('finding')}",
                description_en=item.get("finding", "")[:1000],
                description_fa=item.get("finding", "")[:1000],
                severity={"CRITICAL": Severity.CRITICAL, "HIGH": Severity.HIGH, "MEDIUM": Severity.MEDIUM,
                          "LOW": Severity.LOW}.get(str(item.get("severity", "")).upper(), Severity.INFO),
                source_tool="testssl", target=target,
                evidence=json.dumps(item)[:1000],
                recommendation_en="Review testssl.sh documentation for the specific finding ID.",
                recommendation_fa="برای شناسه یافته، مستندات testssl.sh را بررسی کنید.",
            )
            for item in data if isinstance(data, list)
        ]
        return AdapterResult(
            adapter_name=self.name, target=target, status=ToolStatus.SUCCESS,
            findings=findings, raw_output=raw[:20000],
            message_en=f"testssl.sh completed; {len(findings)} real findings parsed.",
            message_fa=f"testssl.sh کامل شد؛ {len(findings)} یافته واقعی استخراج شد.",
        )


class MobSFAdapter(BaseAdapter):
    """MobSF normally runs as a local server with a REST API, not a plain
    CLI binary, so we honestly keep this as a stub: detect a locally
    reachable MobSF instance is out of scope for a simple `which` check.
    We document the exact real invocation but always report
    TOOL_UNAVAILABLE unless the user wires in their own API key/URL via
    kwargs (left for the user to extend -- never fabricated)."""
    name = "mobsf"
    asset_type = "android_apk"

    def is_available(self) -> bool:
        return False  # MobSF requires a running server + API key; never auto-detected

    def install_hint(self) -> str:
        return (
            platform_utils.install_hint("mobsf")
            + "  Then POST the APK to http://localhost:8000/api/v1/upload "
              "and http://localhost:8000/api/v1/scan with your X-Mobsf-Api-Key header."
        )

    def _run(self, target: str, manifest: ScopeManifest, **kwargs) -> AdapterResult:
        # Never reached because is_available() is always False; kept for
        # architectural consistency and future real wiring.
        return AdapterResult(
            adapter_name=self.name, target=target, status=ToolStatus.NOT_ASSESSED,
            message_en="MobSF integration not wired in this build.",
            message_fa="یکپارچه‌سازی MobSF در این نسخه فعال نشده است.",
        )
