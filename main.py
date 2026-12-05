#!/usr/bin/env python3
"""
main.py -- HY CyberGuard AI Local Agent CLI

Subcommands:
  init-scope   Interactively build a Scope Manifest file.
  plan         Show the test plan for a scope file and require approval.
  run          Execute the approved plan (Gate 1 + Gate 2, then autonomy run).
  report       Regenerate a Markdown report from the last run.
  doctor       Print which real tools are detected on THIS machine right now.

Run this on YOUR OWN machine, against targets YOU OWN or are explicitly
authorized to test. See README.md before doing anything else.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

import platform_utils
from models import ToolStatus
from orchestrator import Orchestrator, build_plan, render_plan_text
from reporting import write_report
from scope import ScopeManifest, ScopeTarget
from tool_broker import all_adapters

DEFAULT_SCOPE_FILE = "scope_manifest.json"
DEFAULT_RUN_FILE = "last_run.json"
DEFAULT_REPORT_FILE = "report.md"


def cmd_doctor(args):
    print(f"HY CyberGuard AI Local Agent -- doctor")
    print(f"Detected OS: {platform_utils.detect_os()}")
    print(f"Python executable: {platform_utils.python_executable()}")
    print()

    checks = [
        ("nmap", "nmap"),
        ("OWASP ZAP baseline (zap-baseline.py)", "zap_baseline"),
        ("testssl.sh", "testssl"),
        ("semgrep", "semgrep"),
        ("gitleaks", "gitleaks"),
        ("trivy", "trivy"),
        ("pip-audit", "pip-audit"),
        ("osv-scanner", "osv-scanner"),
        ("apktool", "apktool"),
        ("aapt", "aapt"),
        ("npm", "npm"),
    ]
    print(f"{'Tool':35} {'Status':12} Path / Hint")
    print("-" * 100)
    for label, key in checks:
        path = platform_utils.resolve_tool(key)
        if path:
            print(f"{label:35} {'FOUND':12} {path}")
        else:
            print(f"{label:35} {'MISSING':12} {platform_utils.install_hint(key)}")

    try:
        import androguard  # noqa: F401
        print(f"{'androguard (python lib)':35} {'FOUND':12} importable")
    except ImportError:
        print(f"{'androguard (python lib)':35} {'MISSING':12} {platform_utils.install_hint('androguard')}")

    try:
        import requests  # noqa: F401
        print(f"{'requests (python lib, optional)':35} {'FOUND':12} importable")
    except ImportError:
        print(f"{'requests (python lib, optional)':35} {'MISSING':12} {platform_utils.install_hint('requests')} "
              f"(not required -- stdlib http_header_tls_checker works without it)")

    try:
        import yaml  # noqa: F401
        print(f"{'pyyaml (python lib, optional)':35} {'FOUND':12} importable")
    except ImportError:
        print(f"{'pyyaml (python lib, optional)':35} {'MISSING':12} pip install pyyaml "
              f"(not required -- adapters/openapi_parser.py falls back to a stdlib-only YAML subset reader)")

    print()
    print("NVD live API lookup (services.nvd.nist.gov): always attempted only if you pass --nvd-lookup to "
          "`main.py run`; falls back honestly to offline seed data / NOT_ASSESSED if there is no network.")

    print()
    print("Always-real, zero-install adapters: python_ast_linter, http_header_tls_checker, apk_static_analysis "
          "(fallback tier), tls_deep_check, banner_grab, sbom_inventory.")
    print("Also always-real, zero-install (new): openapi_parser (OpenAPI/Swagger + Postman collection parsing), "
          "api_security_agent (safe GET/OPTIONS-only HTTP probes -- no credentials, no write/delete calls ever).")


def cmd_init_scope(args):
    path = Path(args.scope_file)
    print("=== HY CyberGuard AI -- Scope Manifest builder / سازنده دامنه مجاز ===")
    print("You must only list targets you own or are explicitly authorized to test.")
    print("فقط اهدافی را وارد کنید که مالک آن هستید یا مجوز صریح برای آزمون آن دارید.\n")

    owner_name = input("Owner / operator name (مالک/اجراکننده): ").strip()
    authorization_statement = input(
        "Type an explicit authorization statement, e.g. "
        "'I own/am authorized to test all listed targets' "
        "(اعلامیه صریح مجوز را تایپ کنید): "
    ).strip()

    targets = []
    print("\nAdd targets one at a time. Leave identifier blank to finish.")
    print("asset_type options: network_host | web_url | source_path | android_apk | api_asset")
    while True:
        asset_type = input("  asset_type: ").strip()
        if not asset_type:
            break
        if asset_type not in ("network_host", "web_url", "source_path", "android_apk", "api_asset"):
            print("  Invalid asset_type, skipping this target.")
            continue
        if asset_type == "api_asset":
            spec_path = input("  openapi_spec_path (local .json/.yaml spec, optional): ").strip()
            postman_path = input("  postman_collection_path (local Postman v2 JSON export, optional): ").strip()
            base_url = input("  api_base_url (optional, for safe live HTTP checks): ").strip()
            identifier = base_url or spec_path or postman_path
            if not identifier:
                print("  At least one of openapi_spec_path / postman_collection_path / api_base_url is required.")
                continue
            notes = input("  notes (optional): ").strip()
            targets.append(ScopeTarget(
                identifier=identifier, asset_type=asset_type, notes=notes,
                openapi_spec_path=spec_path, postman_collection_path=postman_path, api_base_url=base_url,
            ))
        else:
            identifier = input("  Target identifier (host/IP/CIDR, URL, path, or .apk path): ").strip()
            if not identifier:
                print("  Identifier required, skipping this target.")
                continue
            notes = input("  notes (optional): ").strip()
            targets.append(ScopeTarget(identifier=identifier, asset_type=asset_type, notes=notes))

    manifest = ScopeManifest(
        owner_name=owner_name,
        authorization_statement=authorization_statement,
        targets=targets,
        approved=False,
    )
    manifest.save(path)
    print(f"\nScope Manifest written to: {path}")
    print("It is NOT yet approved. Run `main.py plan` to review and approve it (Gate 1 + Gate 2).")


def _load_manifest(scope_file: str) -> ScopeManifest:
    path = Path(scope_file)
    if not path.exists():
        print(f"Scope file not found: {scope_file}. Run `main.py init-scope` first.")
        sys.exit(1)
    return ScopeManifest.load(path)


def cmd_plan(args):
    manifest = _load_manifest(args.scope_file)
    print(render_plan_text(build_plan(manifest) if manifest.approved else []))
    if not manifest.approved:
        print("\n[Gate 1] Scope is not yet approved.")
        if manifest.targets:
            print("Targets pending approval:")
            for t in manifest.targets:
                print(f"  - {t.identifier} ({t.asset_type})")
        print(f"\nOwner: {manifest.owner_name}")
        print(f"Authorization statement: {manifest.authorization_statement}")
        answer = input("\nApprove this Scope Manifest (Gate 1)? [yes/no]: ").strip().lower()
        if answer in ("y", "yes"):
            import datetime as _dt
            manifest.approved = True
            manifest.approved_at = _dt.datetime.utcnow().isoformat() + "Z"
            manifest.save(args.scope_file)
            print("Scope approved and saved. Re-run `main.py plan` to see the test plan (Gate 2).")
        else:
            print("Scope not approved. Nothing will run.")
        return

    plan = build_plan(manifest)
    print(render_plan_text(plan))


def cmd_run(args):
    manifest = _load_manifest(args.scope_file)
    if not manifest.approved:
        print("[Gate 1] Scope Manifest is not approved yet. Run `main.py plan` first.")
        sys.exit(1)

    orch = Orchestrator(manifest, approve_all_nonsensitive=args.approve_all_nonsensitive)
    if not orch.gate2_confirm_plan():
        print("Plan not approved. Aborting.")
        sys.exit(1)

    print("\n[Autonomy] Running all applicable adapters against all in-scope targets...\n")
    run_kwargs = {}
    if args.nvd_lookup:
        run_kwargs["nvd_lookup"] = True
        print("[nmap CVE correlation] --nvd-lookup set: will attempt REAL NVD API calls, with honest fallback "
              "to offline seed data if there is no network access right now.\n")
    results = orch.run_all(**run_kwargs)
    for r in results:
        print(f"  [{r.status.value if hasattr(r.status, 'value') else r.status}] {r.adapter_name} -> {r.target}  "
              f"({len(r.findings)} findings)")

    orch.save_run(args.run_file)
    print(f"\nRun saved to: {args.run_file}")
    report_text = write_report(args.run_file, args.report_file)
    print(f"Report written to: {args.report_file}")


def cmd_report(args):
    if not Path(args.run_file).exists():
        print(f"No run file found at {args.run_file}. Run `main.py run` first.")
        sys.exit(1)
    write_report(args.run_file, args.report_file)
    print(f"Report regenerated at: {args.report_file}")


def build_arg_parser():
    p = argparse.ArgumentParser(prog="hy-cyberguard-local", description=__doc__)
    sub = p.add_subparsers(dest="command", required=True)

    p_doctor = sub.add_parser("doctor", help="Detect which real tools are installed on this machine")
    p_doctor.set_defaults(func=cmd_doctor)

    p_init = sub.add_parser("init-scope", help="Interactively build a Scope Manifest")
    p_init.add_argument("--scope-file", default=DEFAULT_SCOPE_FILE)
    p_init.set_defaults(func=cmd_init_scope)

    p_plan = sub.add_parser("plan", help="Show/approve the test plan for a scope file (Gate 1 + 2 preview)")
    p_plan.add_argument("--scope-file", default=DEFAULT_SCOPE_FILE)
    p_plan.set_defaults(func=cmd_plan)

    p_run = sub.add_parser("run", help="Execute the approved plan")
    p_run.add_argument("--scope-file", default=DEFAULT_SCOPE_FILE)
    p_run.add_argument("--run-file", default=DEFAULT_RUN_FILE)
    p_run.add_argument("--report-file", default=DEFAULT_REPORT_FILE)
    p_run.add_argument("--approve-all-nonsensitive", action="store_true",
                        help="Skip the Gate 2 interactive prompt for non-destructive actions "
                             "(you are explicitly consenting on your own machine). "
                             "Gate 3 sensitive-action prompts are never skipped by this flag.")
    p_run.add_argument("--nvd-lookup", action="store_true",
                        help="Opt into a REAL, optional live lookup against the public NVD CVE API for "
                             "nmap-identified service versions (requires internet access; falls back honestly "
                             "to offline seed data if unreachable). Off by default.")
    p_run.set_defaults(func=cmd_run)

    p_report = sub.add_parser("report", help="Regenerate the Markdown report from the last run")
    p_report.add_argument("--run-file", default=DEFAULT_RUN_FILE)
    p_report.add_argument("--report-file", default=DEFAULT_REPORT_FILE)
    p_report.set_defaults(func=cmd_report)

    return p


def main(argv=None):
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    args.func(args)


if __name__ == "__main__":
    main()
