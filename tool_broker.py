"""
tool_broker.py

Tool Broker: the single choke point every adapter invocation passes
through. Responsibilities:
  1. Registry of all available adapters, grouped by asset_type.
  2. Re-validates target against the approved Scope Manifest IMMEDIATELY
     before dispatching to an adapter (defense in depth -- adapters also
     check this themselves in BaseAdapter.run(), but the broker checks
     again so no call path can bypass it).
  3. Applies the PROHIBITED_OPERATIONS guard to the adapter name + kwargs
     before dispatch.
  4. Never caches scope approval across calls -- reloads/re-checks each time.
"""
from __future__ import annotations

from typing import Optional

from adapters.apk_adapter import ApkStaticAdapter
from agents.api_security_agent import ApiSecurityAgent
from adapters.banner_grab_adapter import BannerGrabAdapter
from adapters.dependency_cve_adapter import DependencyCveAdapter
from adapters.external_stub_adapters import (
    GitleaksAdapter, MobSFAdapter, SemgrepAdapter, TestsslAdapter, TrivyAdapter,
)
from adapters.http_header_tls_checker import HttpHeaderTlsChecker
from adapters.nmap_adapter import NmapAdapter
from adapters.python_ast_linter import PythonAstLinter
from adapters.sbom_inventory_adapter import SbomInventoryAdapter
from adapters.tls_deep_adapter import TlsDeepAdapter
from adapters.zap_adapter import ZapBaselineAdapter
from models import AdapterResult, ToolStatus
from scope import ScopeManifest, enforce_prohibited_guard, is_in_scope, ScopeViolation, ProhibitedOperation

# Network: NmapAdapter() default profile is "standard" (-sV -T3) plus a
# separate "safe_scripts" instance (adds NSE default/safe categories only)
# run automatically -- both are non-sensitive/read-only. The os_fingerprint
# profile is registered as its own, explicitly `sensitive=True` instance so
# Gate 3 always asks for a specific human approval before it runs (-O sends
# extra non-standard probe packets), independent of --approve-all-nonsensitive.
REGISTRY = {
    "network_host": [
        NmapAdapter(profile="standard"),
        NmapAdapter(profile="safe_scripts"),
        NmapAdapter(profile="os_fingerprint", sensitive=True),
        TestsslAdapter(),
        TlsDeepAdapter(),
        BannerGrabAdapter(),
    ],
    "web_url": [HttpHeaderTlsChecker(), ZapBaselineAdapter()],
    # api_asset: new API-SECURITY domain -- OpenAPI/Postman parsing +
    # safe, non-destructive HTTP checks (GET/OPTIONS only, no
    # credentials, no state-changing calls). See agents/api_security_agent.py.
    "api_asset": [ApiSecurityAgent()],
    "source_path": [
        PythonAstLinter(), DependencyCveAdapter(), SemgrepAdapter(),
        GitleaksAdapter(), TrivyAdapter(), SbomInventoryAdapter(),
    ],
    "android_apk": [ApkStaticAdapter(), MobSFAdapter()],
}


def adapters_for_asset_type(asset_type: str) -> list:
    return REGISTRY.get(asset_type, [])


def all_adapters() -> list:
    out = []
    for lst in REGISTRY.values():
        out.extend(lst)
    return out


class ToolBroker:
    """Central dispatcher. Call `dispatch()` for every tool invocation --
    never call an adapter directly from the orchestrator."""

    def __init__(self, manifest: ScopeManifest):
        self.manifest = manifest

    def dispatch(self, adapter, target: str, **kwargs) -> AdapterResult:
        # Defense-in-depth re-validation #1: broker-level scope check,
        # independent of whatever the adapter itself will also check.
        try:
            enforce_prohibited_guard(f"{adapter.name} {target} {kwargs}")
        except ProhibitedOperation as e:
            return AdapterResult(
                adapter_name=adapter.name, target=target, status=ToolStatus.BLOCKED_PROHIBITED,
                message_en=str(e), message_fa="درخواست توسط محافظ عملیات ممنوعه مسدود شد.",
            )

        if not is_in_scope(target, adapter.asset_type, self.manifest):
            return AdapterResult(
                adapter_name=adapter.name, target=target, status=ToolStatus.SKIPPED_OUT_OF_SCOPE,
                message_en=f"Tool Broker rejected '{target}': not present in approved Scope Manifest.",
                message_fa=f"بروکر ابزار '{target}' را رد کرد: در Scope Manifest تایید‌شده نیست.",
            )

        # Defense-in-depth re-validation #2 happens again inside
        # adapter.run() -> require_in_scope(). Two independent gates.
        return adapter.run(target, self.manifest, **kwargs)

    def dispatch_all_for_target(self, target: str, asset_type: str, **kwargs) -> list:
        results = []
        for adapter in adapters_for_asset_type(asset_type):
            results.append(self.dispatch(adapter, target, **kwargs))
        return results
