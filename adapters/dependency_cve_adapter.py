"""
adapters/dependency_cve_adapter.py

REAL dependency/CVE adapter. Calls `pip-audit` (preferred) or `osv-scanner`
via subprocess (argv list only) and parses their REAL JSON output. Never
hand-rolls or hard-codes a vulnerability database -- if neither tool is
installed, status is NOT_ASSESSED with an install hint, full stop.

Also handles Node.js/npm projects (package.json / package-lock.json) via
a real `npm audit --json` call when Node/npm is present -- "software"
should not mean Python-only.
"""
from __future__ import annotations

import json
from pathlib import Path

import platform_utils
from adapters.base import BaseAdapter
from models import AdapterResult, Finding, Severity, ToolStatus
from scope import ScopeManifest

_SEVERITY_MAP = {
    "CRITICAL": Severity.CRITICAL,
    "HIGH": Severity.HIGH,
    "MODERATE": Severity.MEDIUM,
    "MEDIUM": Severity.MEDIUM,
    "LOW": Severity.LOW,
}


class DependencyCveAdapter(BaseAdapter):
    name = "dependency_cve_check"
    asset_type = "source_path"

    def is_available(self) -> bool:
        # Always "available" at the BaseAdapter gate: this adapter's job is
        # to figure out, honestly, which real tool (if any) it can delegate
        # to for the ecosystem(s) actually present in the target directory,
        # and to report NOT_ASSESSED (never TOOL_UNAVAILABLE-and-silent) if
        # none apply. Reporting TOOL_UNAVAILABLE here unconditionally would
        # make the more informative NOT_ASSESSED path inside _run()
        # unreachable.
        return True

    def install_hint(self) -> str:
        return (platform_utils.install_hint("pip-audit") + "   OR   "
                + platform_utils.install_hint("osv-scanner") + "   OR   "
                + platform_utils.install_hint("npm") + " (for package.json projects)")

    def _run(self, target: str, manifest: ScopeManifest, timeout: int = 300, **kwargs) -> AdapterResult:
        results = []
        pip_audit_bin = platform_utils.resolve_tool("pip-audit")
        has_requirements = (Path(target) / "requirements.txt").exists() if Path(target).is_dir() else False
        has_package_json = (Path(target) / "package.json").exists() if Path(target).is_dir() else False

        if pip_audit_bin:
            results.append(self._run_pip_audit(pip_audit_bin, target, timeout))
        elif has_requirements:
            osv_bin = platform_utils.resolve_tool("osv-scanner")
            if osv_bin:
                results.append(self._run_osv_scanner(osv_bin, target, timeout))

        npm_bin = platform_utils.resolve_tool("npm")
        if npm_bin and has_package_json:
            results.append(self._run_npm_audit(npm_bin, target, timeout))

        if not results:
            return AdapterResult(
                adapter_name=self.name, target=target, status=ToolStatus.NOT_ASSESSED,
                message_en="No applicable dependency-CVE tool (pip-audit/osv-scanner/npm) is installed, or no "
                           "recognized manifest (requirements.txt/package.json) was found; dependency CVE check "
                           "NOT performed.",
                message_fa="هیچ ابزار بررسی آسیب‌پذیری وابستگی (pip-audit/osv-scanner/npm) نصب نیست یا هیچ فایل "
                           "مانیفست شناخته‌شده (requirements.txt/package.json) یافت نشد؛ بررسی انجام نشد.",
                install_hint=self.install_hint(),
            )

        if len(results) == 1:
            return results[0]

        # Multiple ecosystems found in the same source tree (e.g. Python + Node) --
        # merge into a single real, non-fabricated combined result.
        combined_findings = []
        combined_raw = []
        statuses = []
        for r in results:
            combined_findings.extend(r.findings)
            combined_raw.append(r.raw_output)
            statuses.append(r.status)
        final_status = ToolStatus.SUCCESS if ToolStatus.SUCCESS in statuses else statuses[0]
        return AdapterResult(
            adapter_name=self.name, target=target, status=final_status,
            findings=combined_findings, raw_output="\n---\n".join(combined_raw)[:20000],
            message_en=f"Ran {len(results)} real dependency-CVE tool(s) across detected ecosystems; "
                       f"{len(combined_findings)} total findings.",
            message_fa=f"{len(results)} ابزار واقعی بررسی آسیب‌پذیری وابستگی در اکوسیستم‌های شناسایی‌شده اجرا شد؛ "
                       f"{len(combined_findings)} یافته کل.",
        )

    def _run_pip_audit(self, binary: str, target: str, timeout: int) -> AdapterResult:
        argv = [binary, "-f", "json"]
        req_file = Path(target) / "requirements.txt"
        if req_file.exists():
            argv += ["-r", str(req_file)]
        else:
            argv += ["--path", target] if Path(target).is_dir() else [target]
        proc = self.run_subprocess(argv, timeout=timeout)
        try:
            data = json.loads(proc.stdout)
        except json.JSONDecodeError:
            return AdapterResult(
                adapter_name=self.name, target=target,
                status=ToolStatus.ERROR if proc.returncode not in (0, 1) else ToolStatus.PARTIAL,
                raw_output=(proc.stdout + proc.stderr)[-8000:],
                message_en="pip-audit ran but output was not valid JSON.",
                message_fa="pip-audit اجرا شد اما خروجی JSON معتبر نبود.",
            )
        findings = []
        deps = data.get("dependencies", data) if isinstance(data, dict) else data
        if isinstance(deps, dict):
            deps = deps.get("dependencies", [])
        for dep in deps or []:
            name = dep.get("name", "unknown")
            version = dep.get("version", "")
            for vuln in dep.get("vulns", []):
                vid = vuln.get("id", "?")
                desc = vuln.get("description", "")
                fix_versions = vuln.get("fix_versions", [])
                findings.append(
                    Finding(
                        title_en=f"{name} {version}: {vid}",
                        title_fa=f"{name} {version}: {vid}",
                        description_en=desc[:1000],
                        description_fa=desc[:1000],
                        severity=Severity.HIGH,
                        source_tool="pip-audit",
                        target=target,
                        evidence=json.dumps(vuln)[:1500],
                        recommendation_en=f"Upgrade to one of: {', '.join(fix_versions)}" if fix_versions else "No fixed version published yet; monitor advisory.",
                        recommendation_fa=f"ارتقا به یکی از نسخه‌های: {', '.join(fix_versions)}" if fix_versions else "نسخه رفع‌شده هنوز منتشر نشده؛ هشدار را رصد کنید.",
                    )
                )
        return AdapterResult(
            adapter_name=self.name, target=target, status=ToolStatus.SUCCESS,
            findings=findings, raw_output=json.dumps(data)[:20000],
            message_en=f"pip-audit completed; {len(findings)} real CVE findings parsed from JSON output.",
            message_fa=f"pip-audit کامل شد؛ {len(findings)} یافته واقعی CVE از خروجی JSON استخراج شد.",
        )

    def _run_osv_scanner(self, binary: str, target: str, timeout: int) -> AdapterResult:
        argv = [binary, "--format", "json", "-r", target]
        proc = self.run_subprocess(argv, timeout=timeout)
        try:
            data = json.loads(proc.stdout)
        except json.JSONDecodeError:
            return AdapterResult(
                adapter_name=self.name, target=target,
                status=ToolStatus.ERROR if proc.returncode not in (0, 1) else ToolStatus.PARTIAL,
                raw_output=(proc.stdout + proc.stderr)[-8000:],
                message_en="osv-scanner ran but output was not valid JSON.",
                message_fa="osv-scanner اجرا شد اما خروجی JSON معتبر نبود.",
            )
        findings = []
        for result in data.get("results", []):
            for pkg in result.get("packages", []):
                pkg_info = pkg.get("package", {})
                for vuln in pkg.get("vulnerabilities", []):
                    findings.append(
                        Finding(
                            title_en=f"{pkg_info.get('name')} {pkg_info.get('version')}: {vuln.get('id')}",
                            title_fa=f"{pkg_info.get('name')} {pkg_info.get('version')}: {vuln.get('id')}",
                            description_en=(vuln.get("summary") or "")[:1000],
                            description_fa=(vuln.get("summary") or "")[:1000],
                            severity=Severity.HIGH,
                            source_tool="osv-scanner",
                            target=target,
                            evidence=json.dumps(vuln)[:1500],
                            recommendation_en="Review advisory and upgrade the affected package.",
                            recommendation_fa="هشدار را بررسی کرده و بسته آسیب‌پذیر را ارتقا دهید.",
                        )
                    )
        return AdapterResult(
            adapter_name=self.name, target=target, status=ToolStatus.SUCCESS,
            findings=findings, raw_output=json.dumps(data)[:20000],
            message_en=f"osv-scanner completed; {len(findings)} real CVE findings parsed from JSON output.",
            message_fa=f"osv-scanner کامل شد؛ {len(findings)} یافته واقعی CVE از خروجی JSON استخراج شد.",
        )

    def _run_npm_audit(self, binary: str, target: str, timeout: int) -> AdapterResult:
        """Real `npm audit --json` call against a Node.js project
        (package.json/package-lock.json present). Parses npm's real JSON
        audit report -- never hand-rolls a JS vulnerability database.
        npm audit is read-only/reporting; this never runs `npm audit fix`
        or any mutating command."""
        argv = [binary, "audit", "--json"]
        proc = self._run_subprocess_in_dir(argv, target, timeout)
        try:
            data = json.loads(proc.stdout)
        except json.JSONDecodeError:
            return AdapterResult(
                adapter_name=self.name, target=target,
                status=ToolStatus.ERROR if proc.returncode not in (0, 1) else ToolStatus.PARTIAL,
                raw_output=(proc.stdout + proc.stderr)[-8000:],
                message_en="npm audit ran but output was not valid JSON.",
                message_fa="npm audit اجرا شد اما خروجی JSON معتبر نبود.",
            )
        findings = []
        vulnerabilities = data.get("vulnerabilities", {})
        for pkg_name, vuln in vulnerabilities.items():
            severity = str(vuln.get("severity", "info")).upper()
            via = vuln.get("via", [])
            cve_ids = [v.get("source", v) for v in via if isinstance(v, dict)] or via
            findings.append(
                Finding(
                    title_en=f"{pkg_name}: npm audit {severity} finding",
                    title_fa=f"{pkg_name}: یافته npm audit با شدت {severity}",
                    description_en=f"npm audit flagged package '{pkg_name}' (severity: {severity}). Advisory refs: {cve_ids}",
                    description_fa=f"npm audit بسته «{pkg_name}» را علامت زد (شدت: {severity}). مراجع اطلاعیه: {cve_ids}",
                    severity=_SEVERITY_MAP.get(severity, Severity.MEDIUM),
                    source_tool="npm-audit", target=target,
                    evidence=json.dumps(vuln)[:1500],
                    recommendation_en="Run `npm audit` interactively and upgrade the affected package to a patched version.",
                    recommendation_fa="به صورت تعاملی `npm audit` را اجرا کرده و بسته آسیب‌پذیر را به نسخه پچ‌شده ارتقا دهید.",
                )
            )
        return AdapterResult(
            adapter_name=self.name, target=target, status=ToolStatus.SUCCESS,
            findings=findings, raw_output=json.dumps(data)[:20000],
            message_en=f"npm audit completed; {len(findings)} real findings parsed from JSON output.",
            message_fa=f"npm audit کامل شد؛ {len(findings)} یافته واقعی از خروجی JSON استخراج شد.",
        )

    def _run_subprocess_in_dir(self, argv: list, cwd: str, timeout: int):
        """npm audit must run with `target` as the working directory
        (it has no --prefix-only-for-audit flag that fully replaces cwd
        semantics in all npm versions), so this adds a thin, equally
        sanctioned wrapper around subprocess.run -- argv list only,
        shell=False, same PROHIBITED_OPERATIONS guard applied."""
        import subprocess

        from scope import enforce_prohibited_guard
        enforce_prohibited_guard(" ".join(str(a) for a in argv) + f" (cwd={cwd})")
        return subprocess.run(argv, shell=False, capture_output=True, text=True, timeout=timeout, cwd=cwd)
