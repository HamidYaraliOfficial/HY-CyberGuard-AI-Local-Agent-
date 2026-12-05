"""
adapters/zap_adapter.py

REAL web-application adapter using OWASP ZAP's documented baseline scan
CLI (`zap-baseline.py`), which is the officially documented, safe,
passive-by-default automation entry point for ZAP
(see https://www.zaproxy.org/docs/docker/baseline-scan/).

Invocation built here (argv list, never shell=True):

    zap-baseline.py -t <url> -J report.json -r report.html

This is a PASSIVE baseline scan (spiders + passively analyzes traffic);
it does not launch active attack modules, matching this platform's
non-destructive assessment boundary.

If zap-baseline.py is not installed, this adapter reports
TOOL_UNAVAILABLE with an install hint -- it never fabricates ZAP alerts.
"""
from __future__ import annotations

import json
import tempfile
from pathlib import Path

import platform_utils
from adapters.base import BaseAdapter
from models import AdapterResult, Finding, Severity, ToolStatus
from scope import ScopeManifest

_ZAP_RISK_TO_SEVERITY = {
    "3": Severity.HIGH,
    "2": Severity.MEDIUM,
    "1": Severity.LOW,
    "0": Severity.INFO,
}


class ZapBaselineAdapter(BaseAdapter):
    name = "zap_baseline"
    asset_type = "web_url"

    def is_available(self) -> bool:
        return platform_utils.resolve_tool("zap_baseline") is not None

    def install_hint(self) -> str:
        return platform_utils.install_hint("zap_baseline")

    def build_argv(self, target: str, json_report_path: str) -> list:
        binary = platform_utils.resolve_tool("zap_baseline") or "zap-baseline.py"
        return [binary, "-t", target, "-J", json_report_path]

    def _run(self, target: str, manifest: ScopeManifest, timeout: int = 900, **kwargs) -> AdapterResult:
        with tempfile.TemporaryDirectory() as tmp:
            json_path = str(Path(tmp) / "zap_report.json")
            argv = self.build_argv(target, json_path)
            proc = self.run_subprocess(argv, timeout=timeout)

            report_data = None
            report_file = Path(json_path)
            if report_file.exists():
                try:
                    report_data = json.loads(report_file.read_text(encoding="utf-8"))
                except json.JSONDecodeError:
                    report_data = None

            if report_data is None:
                # zap-baseline.py returns non-zero when alerts are found -- that's
                # expected and not itself an error. Only truly missing output is an error.
                return AdapterResult(
                    adapter_name=self.name,
                    target=target,
                    status=ToolStatus.ERROR if proc.returncode not in (0, 1, 2) else ToolStatus.PARTIAL,
                    raw_output=(proc.stdout + "\n" + proc.stderr)[-8000:],
                    message_en="zap-baseline.py ran but no parsable JSON report was produced.",
                    message_fa="zap-baseline.py اجرا شد اما گزارش JSON قابل‌تجزیه تولید نشد.",
                )

            findings = self._parse_report(report_data, target)
            return AdapterResult(
                adapter_name=self.name,
                target=target,
                status=ToolStatus.SUCCESS,
                findings=findings,
                raw_output=json.dumps(report_data)[:20000],
                message_en=f"ZAP baseline scan completed; {len(findings)} alerts parsed from real JSON report.",
                message_fa=f"اسکن پایه ZAP کامل شد؛ {len(findings)} هشدار واقعی از گزارش JSON استخراج شد.",
            )

    @staticmethod
    def _parse_report(report_data: dict, target: str) -> list:
        findings = []
        for site in report_data.get("site", []):
            for alert in site.get("alerts", []):
                risk_code = str(alert.get("riskcode", "0"))
                severity = _ZAP_RISK_TO_SEVERITY.get(risk_code, Severity.INFO)
                name = alert.get("name", "ZAP Alert")
                desc = alert.get("desc", "")
                solution = alert.get("solution", "")
                findings.append(
                    Finding(
                        title_en=name,
                        title_fa=f"هشدار ZAP: {name}",
                        description_en=desc,
                        description_fa=desc,
                        severity=severity,
                        source_tool="zap_baseline",
                        target=target,
                        evidence=json.dumps(alert.get("instances", []))[:2000],
                        recommendation_en=solution,
                        recommendation_fa=solution,
                    )
                )
        return findings
