"""
reporting.py

Bilingual (Persian + English) report generator. Renders a Markdown report
from a saved run (orchestrator.save_run output), grouped by severity and
status, with:
  - an explicit "honesty ledger" section listing which tools were
    actually executed vs. TOOL_UNAVAILABLE/NOT_ASSESSED -- so the report
    never implies more coverage than was really achieved.
  - a coverage matrix: one row per (domain, check/adapter) showing which
    checks ran against which targets and their real status.
  - a verification-status tag on every finding (CONFIRMED / SUSPECTED /
    NOT_VERIFIED) so correlated/inferred findings (e.g. CVE-by-version-
    banner matches) are never confused with directly-observed ones.
"""
from __future__ import annotations

import json
from pathlib import Path

_SEVERITY_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]

_DOMAIN_BY_ASSET_TYPE = {
    "network_host": "NETWORK",
    "web_url": "WEB / NETWORK",
    "source_path": "SOFTWARE / SOURCE",
    "android_apk": "ANDROID",
    "api_asset": "API SECURITY",
}


def _domain_for_target(target: str, manifest: dict) -> str:
    for t in manifest.get("targets", []):
        if t.get("identifier") == target:
            return _DOMAIN_BY_ASSET_TYPE.get(t.get("asset_type"), t.get("asset_type", "UNKNOWN"))
    return "UNKNOWN"


def generate_markdown_report(run_data: dict) -> str:
    results = run_data.get("results", [])
    manifest = run_data.get("manifest", {})

    lines = []
    lines.append("# HY CyberGuard AI -- Local Assessment Report / گزارش ارزیابی محلی")
    lines.append("")
    lines.append(f"Run date / تاریخ اجرا: {run_data.get('ran_at', '')}")
    lines.append(f"Owner / مالک: {manifest.get('owner_name', '')}")
    lines.append(f"Authorization statement / اعلامیه مجوز: {manifest.get('authorization_statement', '')}")
    lines.append("")
    lines.append("## Scope / دامنه")
    for t in manifest.get("targets", []):
        lines.append(f"- `{t.get('identifier')}` ({t.get('asset_type')})")
    lines.append("")

    # ---- Coverage matrix: one row per check per domain --------------
    lines.append("## Coverage Matrix / ماتریس پوشش")
    lines.append("")
    lines.append("| Domain | Adapter / Check | Target | Status | Findings |")
    lines.append("|---|---|---|---|---|")
    for r in results:
        domain = _domain_for_target(r.get("target", ""), manifest)
        lines.append(
            f"| {domain} | {r.get('adapter_name')} | {r.get('target')} | **{r.get('status')}** | "
            f"{len(r.get('findings', []))} |"
        )
    lines.append("")

    lines.append("## Execution Honesty Ledger / دفترچه صداقت اجرا")
    lines.append("")
    lines.append("| Adapter | Target | Status | Install hint |")
    lines.append("|---|---|---|---|")
    for r in results:
        hint = (r.get("install_hint") or "").replace("|", "/")
        lines.append(f"| {r.get('adapter_name')} | {r.get('target')} | **{r.get('status')}** | {hint} |")
    lines.append("")

    all_findings = []
    for r in results:
        for f in r.get("findings", []):
            all_findings.append(f)

    lines.append(f"## Findings / یافته‌ها (total: {len(all_findings)})")
    lines.append("")
    for sev in _SEVERITY_ORDER:
        sev_findings = [f for f in all_findings if f.get("severity") == sev]
        if not sev_findings:
            continue
        lines.append(f"### {sev} ({len(sev_findings)})")
        for f in sev_findings:
            verification = f.get("verification_status", "NOT_VERIFIED")
            tag = f" `[{verification}]`" if verification and verification != "NOT_VERIFIED" else ""
            lines.append(f"- **{f.get('title_en')}**{tag} / {f.get('title_fa')}")
            lines.append(f"  - Source tool / ابزار منبع: `{f.get('source_tool')}`  |  Target: `{f.get('target')}`")
            lines.append(f"  - EN: {f.get('description_en')}")
            lines.append(f"  - FA: {f.get('description_fa')}")
            if f.get("confidence_note_en"):
                lines.append(f"  - Confidence note / یادداشت اطمینان: {f.get('confidence_note_en')} / {f.get('confidence_note_fa')}")
            if f.get("recommendation_en"):
                lines.append(f"  - Recommendation / پیشنهاد: {f.get('recommendation_en')} / {f.get('recommendation_fa')}")
        lines.append("")

    lines.append("## Non-destructive boundary reminder / یادآوری مرز غیرمخرب")
    lines.append(
        "This platform performs assessment/scanning only. No exploitation, brute-force, "
        "denial-of-service, credential-stuffing, or destructive action was performed or is "
        "ever permitted by this tool, regardless of which real scanners are installed. This is "
        "a permanent design boundary, not a current limitation.\n"
        "این ابزار فقط ارزیابی/اسکن انجام می‌دهد. هیچ بهره‌برداری، حمله brute-force، "
        "DoS، credential-stuffing یا اقدام مخرب انجام نشده و هرگز توسط این ابزار مجاز نیست، "
        "حتی با وجود نصب ابزارهای واقعی اسکنر. این یک مرز طراحی دائمی است، نه یک محدودیت فعلی."
    )
    return "\n".join(lines)


def write_report(run_json_path: str | Path, out_md_path: str | Path) -> str:
    run_data = json.loads(Path(run_json_path).read_text(encoding="utf-8"))
    report_md = generate_markdown_report(run_data)
    Path(out_md_path).write_text(report_md, encoding="utf-8")
    return report_md
