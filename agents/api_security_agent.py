"""
agents/api_security_agent.py

ApiSecurityAgent -- orchestrates this build's new API SECURITY assessment
domain: OpenAPI/Postman parsing (adapters/openapi_parser.py) + the safe,
non-destructive HTTP checks (adapters/api_security_checker.py), then
emits Finding records using this project's existing models and the same
execution-honesty discipline as every other adapter.

Why this lives under agents/ instead of adapters/, architecturally:
every OTHER check in this project is a single, flat BaseAdapter in
adapters/*.py registered directly in tool_broker.REGISTRY -- there was no
pre-existing "agents" layer to extend. Per the task that commissioned
this file, ApiSecurityAgent is still implemented AS a BaseAdapter
subclass (so it gets the exact same scope re-validation, Tool Broker
re-validation, PROHIBITED_OPERATIONS guard, and honest status handling as
every other check, with zero special-casing in orchestrator.py or
tool_broker.py) -- it simply ALSO plays the "agent" role of composing two
lower-level, independently-testable modules (the parser and the safe
checker) into one coherent domain, which is why it is named/placed as
requested rather than folded into adapters/api_security_checker.py.

Scope re-validation discipline (defense in depth, same pattern used
throughout this project):
  1. BaseAdapter.run() already calls require_in_scope(target, ...)
     before _run() is ever entered (target == the ScopeTarget's primary
     identifier -- see scope.py's ScopeTarget.identifier convention for
     api_asset).
  2. Inside _run(), BEFORE touching the OpenAPI spec file or the Postman
     collection file, each path is independently re-validated with
     require_in_scope(path, "api_asset", manifest) -- in case the
     identifier was set to a different field (e.g. the base URL) than
     the field actually being read.
  3. Inside the safe-HTTP-checks loop, require_in_scope(base_url,
     "api_asset", manifest) is re-checked on EVERY iteration, immediately
     before the real HTTP call -- not just once outside the loop -- so a
     scope mutation mid-run (e.g. a concurrent edit to the manifest file
     by the user) can never let a later request slip through.

NOT_APPLICABLE vs TOOL_UNAVAILABLE (both real, distinct, honest statuses
-- see models.ToolStatus):
  - NOT_APPLICABLE: the Scope Manifest declares NO api_asset target at
    all. There is nothing for this agent to do, and it never runs inside
    the normal per-target orchestrator loop in that case (there is no
    api_asset ScopeTarget to iterate) -- `assess_not_applicable()` below
    is the explicit, honest result `main.py`/tests can surface for that
    case instead of silently saying nothing.
  - TOOL_UNAVAILABLE: an api_asset target WAS declared, but it supplied
    neither a parsable OpenAPI spec / Postman collection path NOR a
    reachable base URL -- i.e. there is nothing this agent can actually
    exercise, even though the user did ask for API security coverage.
"""
from __future__ import annotations

from typing import Optional
from urllib.parse import urlparse

from adapters.api_security_checker import (
    build_probe_url,
    build_zap_target_list,
    check_cors_misconfiguration,
    check_rate_limit_headers_present,
    check_verbose_error_leak,
    is_object_id_like_path_param,
    parse_allow_header,
    send_safe_request,
    unexpected_methods_enabled,
    _MALFORMED_PLACEHOLDER,
)
from adapters.base import BaseAdapter
from adapters.openapi_parser import (
    OpenApiParseError,
    extract_openapi_summary,
    extract_postman_requests,
    load_openapi_file,
    load_postman_collection,
)
from adapters.owasp_api_top10 import owasp_api_reference_note, owasp_api_reference_note_fa
from models import AdapterResult, Finding, Severity, ToolStatus, VerificationStatus
from scope import ScopeManifest, require_in_scope

_MAX_ENDPOINTS_HTTP_CHECKED = 40  # bound the number of real requests per run


class ApiSecurityAgent(BaseAdapter):
    name = "api_security_agent"
    asset_type = "api_asset"

    def is_available(self) -> bool:
        # OpenAPI/Postman parsing and the safe HTTP probes are stdlib-only
        # (urllib.request, json). PyYAML is an OPTIONAL dependency used
        # only for full-fidelity YAML spec parsing; its absence degrades
        # gracefully to the built-in YAML-subset reader, it never makes
        # this adapter unavailable.
        return True

    def install_hint(self) -> str:
        return (
            "Built on the Python standard library -- no installation required for OpenAPI/Postman "
            "parsing or the safe HTTP probes. Optional: `pip install pyyaml` for full-fidelity YAML "
            "OpenAPI spec parsing (a stdlib-only YAML subset reader is used automatically otherwise)."
        )

    # ------------------------------------------------------------------
    def _run(self, target: str, manifest: ScopeManifest, timeout: int = 10, **kwargs) -> AdapterResult:
        scope_target = self._find_scope_target(target, manifest)
        if scope_target is None:
            return AdapterResult(
                adapter_name=self.name, target=target, status=ToolStatus.ERROR,
                message_en=f"Internal error: no api_asset Scope Manifest entry matches '{target}'.",
                message_fa=f"خطای داخلی: هیچ مدخل api_asset در Scope Manifest با '{target}' مطابقت ندارد.",
            )

        if not scope_target.openapi_spec_path and not scope_target.postman_collection_path \
                and not scope_target.api_base_url:
            return AdapterResult(
                adapter_name=self.name, target=target, status=ToolStatus.TOOL_UNAVAILABLE,
                message_en="api_asset target declares no openapi_spec_path, no postman_collection_path, "
                           "and no api_base_url -- nothing to parse or probe.",
                message_fa="هدف api_asset هیچ openapi_spec_path، postman_collection_path یا api_base_url "
                           "اعلام نکرده -- چیزی برای تحلیل یا بررسی وجود ندارد.",
                install_hint="Add openapi_spec_path (a local .json/.yaml file) and/or api_base_url to this "
                             "ScopeTarget in the Scope Manifest.",
            )

        findings: list[Finding] = []
        notes_en: list[str] = []
        notes_fa: list[str] = []
        endpoints: list[dict] = []
        parsed_anything = False

        # ---- 1. OpenAPI / Swagger spec parsing -----------------------
        if scope_target.openapi_spec_path:
            require_in_scope(scope_target.openapi_spec_path, "api_asset", manifest)
            try:
                spec = load_openapi_file(scope_target.openapi_spec_path)
                summary = extract_openapi_summary(spec)
                endpoints = summary["operations"]
                findings.extend(self._findings_from_openapi_summary(target, summary))
                parsed_anything = True
                notes_en.append(f"Parsed OpenAPI/Swagger spec '{scope_target.openapi_spec_path}' "
                                 f"({summary['spec_version']}): {len(endpoints)} operation(s), "
                                 f"{len(summary['security_schemes'])} security scheme(s) declared.")
                notes_fa.append(f"فایل OpenAPI/Swagger '{scope_target.openapi_spec_path}' تحلیل شد "
                                 f"({summary['spec_version']}): {len(endpoints)} عملیات، "
                                 f"{len(summary['security_schemes'])} طرح امنیتی اعلام‌شده.")
            except OpenApiParseError as e:
                notes_en.append(f"Could not parse OpenAPI spec '{scope_target.openapi_spec_path}': {e}")
                notes_fa.append(f"فایل OpenAPI '{scope_target.openapi_spec_path}' قابل تحلیل نبود: {e}")

        # ---- 2. Postman Collection v2 parsing --------------------------
        if scope_target.postman_collection_path:
            require_in_scope(scope_target.postman_collection_path, "api_asset", manifest)
            try:
                collection = load_postman_collection(scope_target.postman_collection_path)
                pm_summary = extract_postman_requests(collection)
                findings.extend(self._findings_from_postman_summary(target, pm_summary))
                parsed_anything = True
                notes_en.append(f"Parsed Postman Collection '{scope_target.postman_collection_path}' "
                                 f"('{pm_summary['collection_name']}'): {len(pm_summary['requests'])} request(s).")
                notes_fa.append(f"کالکشن Postman '{scope_target.postman_collection_path}' تحلیل شد "
                                 f"('{pm_summary['collection_name']}'): {len(pm_summary['requests'])} درخواست.")
                if not endpoints:
                    endpoints = self._endpoints_from_postman(pm_summary)
            except OpenApiParseError as e:
                notes_en.append(f"Could not parse Postman collection '{scope_target.postman_collection_path}': {e}")
                notes_fa.append(f"کالکشن Postman '{scope_target.postman_collection_path}' قابل تحلیل نبود: {e}")

        # ---- 3. Safe, read-only HTTP checks against the base URL ------
        http_checks_ran = False
        if scope_target.api_base_url and endpoints:
            try:
                http_findings, ran, http_notes_en, http_notes_fa = self._run_safe_http_checks(
                    target, scope_target.api_base_url, endpoints, manifest, timeout
                )
                findings.extend(http_findings)
                http_checks_ran = ran
                notes_en.extend(http_notes_en)
                notes_fa.extend(http_notes_fa)
            except Exception as e:  # noqa: BLE001 -- a connectivity failure is honestly reported, not fatal
                notes_en.append(f"Safe HTTP checks against '{scope_target.api_base_url}' could not complete: "
                                 f"{type(e).__name__}: {e}")
                notes_fa.append(f"بررسی‌های امن HTTP روی '{scope_target.api_base_url}' کامل نشد: {e}")
        elif scope_target.api_base_url and not endpoints:
            notes_en.append(f"api_base_url '{scope_target.api_base_url}' is declared but no endpoints were "
                             f"recovered from a spec/collection, so no per-endpoint HTTP probes were sent.")
            notes_fa.append(f"api_base_url '{scope_target.api_base_url}' اعلام شده اما هیچ نقطه‌پایانی از "
                             f"spec/collection استخراج نشد، بنابراین هیچ بررسی HTTP ارسال نشد.")

        if not parsed_anything and not http_checks_ran:
            return AdapterResult(
                adapter_name=self.name, target=target, status=ToolStatus.TOOL_UNAVAILABLE,
                message_en="No spec file could be parsed and no reachable api_base_url with known endpoints "
                           "was available. " + " ".join(notes_en),
                message_fa="هیچ فایل spec قابل تحلیل نبود و هیچ api_base_url در دسترس با نقاط پایانی شناخته‌شده "
                           "وجود نداشت. " + " ".join(notes_fa),
                install_hint="Supply a real OpenAPI/Postman file path and/or a reachable, in-scope api_base_url.",
            )

        status = ToolStatus.SUCCESS if (parsed_anything or http_checks_ran) else ToolStatus.PARTIAL
        if parsed_anything and scope_target.api_base_url and not http_checks_ran:
            status = ToolStatus.PARTIAL

        zap_targets = build_zap_target_list(scope_target.api_base_url, endpoints) if (
            scope_target.api_base_url and endpoints
        ) else []

        return AdapterResult(
            adapter_name=self.name, target=target, status=status,
            findings=findings,
            raw_output=f"endpoints_discovered={len(endpoints)}; zap_handoff_targets={len(zap_targets)}",
            message_en=" | ".join(notes_en) + (
                f" | {len(findings)} finding(s). {len(zap_targets)} endpoint URL(s) available as an extension "
                f"point for OWASP ZAP (adapters/zap_adapter.py) if deeper, authorized active DAST is wanted."
                if zap_targets else f" | {len(findings)} finding(s)."
            ),
            message_fa=" | ".join(notes_fa) + f" | {len(findings)} یافته.",
        )

    # ------------------------------------------------------------------
    @staticmethod
    def _find_scope_target(target: str, manifest: ScopeManifest):
        for t in manifest.targets:
            if t.asset_type == "api_asset" and t.identifier == target:
                return t
        return None

    @staticmethod
    def _endpoints_from_postman(pm_summary: dict) -> list:
        endpoints = []
        for r in pm_summary["requests"]:
            path = urlparse(r["url"]).path or "/"
            endpoints.append({
                "path": path,
                "method": r["method"],
                "has_security_requirement": r["auth_type"] not in ("noauth", "", None),
                "path_param_names": [],
            })
        return endpoints

    # ------------------------------------------------------------------
    # Finding builders -- static analysis (no network), from the spec
    # ------------------------------------------------------------------
    def _findings_from_openapi_summary(self, target: str, summary: dict) -> list:
        findings = []
        no_auth_ops = [op for op in summary["operations"] if not op["has_security_requirement"]]
        for op in no_auth_ops:
            ref_en = owasp_api_reference_note("openapi_operation_without_security")
            ref_fa = owasp_api_reference_note_fa("openapi_operation_without_security")
            findings.append(Finding(
                title_en=f"Operation {op['method']} {op['path']} declares NO security requirement",
                title_fa=f"عملیات {op['method']} {op['path']} هیچ الزام امنیتی اعلام نکرده است",
                description_en=f"The OpenAPI spec defines {op['method']} {op['path']} with an empty/absent "
                                f"`security` requirement, meaning the spec itself documents this endpoint as "
                                f"callable without authentication. {ref_en}",
                description_fa=f"مشخصات OpenAPI عملیات {op['method']} {op['path']} را بدون الزام امنیتی "
                                f"(security) تعریف کرده است، یعنی طبق خود مشخصات این نقطه‌پایانی بدون "
                                f"احراز هویت قابل فراخوانی است. {ref_fa}",
                severity=Severity.MEDIUM,
                source_tool="openapi_parser",
                target=target,
                evidence=f"operationId={op.get('operation_id') or '(none)'}; resolved security={op['security']}",
                verification_status=VerificationStatus.CONFIRMED,  # directly read from the real spec document
                confidence_note_en="Directly observed in the supplied spec document -- confirm this is the "
                                   "intended public/unauthenticated design, not an oversight.",
                confidence_note_fa="مستقیماً از سند spec ارائه‌شده مشاهده شده -- بررسی کنید که این طراحی "
                                   "عمومی/بدون احراز هویت عمدی باشد، نه یک سهو.",
                recommendation_en="If this endpoint should require authentication, add the appropriate "
                                   "`security` requirement to the spec AND enforce it server-side.",
                recommendation_fa="اگر این نقطه‌پایانی باید نیازمند احراز هویت باشد، الزام `security` مناسب "
                                   "را به spec اضافه کرده و آن را در سمت سرور نیز اعمال کنید.",
            ))

        bola_candidates = []
        for op in summary["operations"]:
            for name in op.get("path_param_names", []):
                if is_object_id_like_path_param(name):
                    bola_candidates.append(f"{op['method']} {op['path']} (param: {{{name}}})")
        if bola_candidates:
            ref_en = owasp_api_reference_note("bola_structural_review")
            ref_fa = owasp_api_reference_note_fa("bola_structural_review")
            findings.append(Finding(
                title_en=f"{len(bola_candidates)} endpoint(s) with object-ID-like path parameter(s) -- "
                         f"requires manual authorization-logic review",
                title_fa=f"{len(bola_candidates)} نقطه‌پایانی با پارامتر مسیر شبه‌شناسه‌ی‌شیء -- نیازمند "
                         f"بازبینی دستی منطق تفویض اختیار",
                description_en="These endpoints take a path parameter whose NAME suggests it identifies a "
                                "specific object (e.g. an id/orderId/userId). This is a purely STRUCTURAL "
                                "observation from the spec's parameter names -- no real or guessed object ID "
                                "was ever requested or tested, and no authorization-bypass attempt was made. "
                                f"A human must manually verify that object-level authorization is correctly "
                                f"enforced server-side for each one. {ref_en}",
                description_fa="این نقاط‌پایانی یک پارامتر مسیر دارند که نامش نشان می‌دهد شناسه‌ی یک شیء "
                                "خاص است (مثل id/orderId/userId). این صرفاً یک مشاهده‌ی ساختاری از نام "
                                "پارامترهای spec است -- هیچ شناسه‌ی واقعی یا حدسی درخواست یا آزموده نشده و "
                                f"هیچ تلاشی برای دورزدن تفویض اختیار صورت نگرفته. بازبینی دستی لازم است. {ref_fa}",
                severity=Severity.INFO,
                source_tool="openapi_parser",
                target=target,
                evidence="; ".join(bola_candidates[:20]),
                verification_status=VerificationStatus.NOT_VERIFIED,
                confidence_note_en="Structural/informational only -- never attempted actual BOLA exploitation "
                                   "with real or guessed IDs.",
                confidence_note_fa="فقط ساختاری/اطلاعاتی -- هرگز اکسپلویت واقعی BOLA با شناسه‌ی واقعی یا "
                                   "حدسی انجام نشده است.",
                recommendation_en="Manually verify that the authenticated caller's authorization is checked "
                                   "against the specific object identified by this path parameter, not just "
                                   "that the caller is authenticated at all.",
                recommendation_fa="به‌صورت دستی بررسی کنید که مجوز فراخوان احرازهویت‌شده نسبت به شیء خاص "
                                   "شناسایی‌شده با این پارامتر مسیر کنترل می‌شود، نه صرفاً اینکه فراخوان "
                                   "احراز هویت شده است.",
            ))
        return findings

    def _findings_from_postman_summary(self, target: str, pm_summary: dict) -> list:
        findings = []
        noauth = [r for r in pm_summary["requests"] if r["auth_type"] in ("noauth", "", None)]
        if noauth:
            findings.append(Finding(
                title_en=f"{len(noauth)} Postman request(s) have no auth block configured",
                title_fa=f"{len(noauth)} درخواست Postman بدون پیکربندی بلوک احراز هویت",
                description_en="These requests in the supplied Postman collection have no `auth` object and "
                                "no Authorization header -- the collection itself documents them as "
                                "unauthenticated calls. This is read directly from the collection export, not "
                                "inferred.",
                description_fa="این درخواست‌ها در کالکشن Postman ارائه‌شده نه شیء `auth` و نه هدر Authorization "
                                "دارند -- خود کالکشن آن‌ها را به‌صورت تماس بدون احراز هویت ثبت کرده است.",
                severity=Severity.LOW,
                source_tool="openapi_parser(postman)",
                target=target,
                evidence="; ".join(f"{r['method']} {r['url']}" for r in noauth[:20]),
                verification_status=VerificationStatus.CONFIRMED,
                confidence_note_en="Directly observed in the supplied collection export.",
                confidence_note_fa="مستقیماً از کالکشن ارائه‌شده مشاهده شده است.",
                recommendation_en="Confirm whether each of these requests is intentionally public; add an "
                                   "auth block to the collection and the real API if not.",
                recommendation_fa="بررسی کنید که آیا هر یک از این درخواست‌ها عمداً عمومی هستند؛ در غیر این "
                                   "صورت بلوک احراز هویت را به کالکشن و API واقعی اضافه کنید.",
            ))
        return findings

    # ------------------------------------------------------------------
    # Safe HTTP checks -- real network calls, GET/OPTIONS only
    # ------------------------------------------------------------------
    def _run_safe_http_checks(self, target: str, base_url: str, endpoints: list,
                               manifest: ScopeManifest, timeout: int):
        findings = []
        notes_en, notes_fa = [], []
        any_rate_limit_header_seen = False
        checked = 0

        for ep in endpoints[:_MAX_ENDPOINTS_HTTP_CHECKED]:
            # Re-validate scope on every single iteration, immediately
            # before the real HTTP call -- defense in depth, never cached.
            require_in_scope(base_url, "api_asset", manifest)

            probe_url = build_probe_url(base_url, ep["path"])
            try:
                status_code, headers, body = send_safe_request(probe_url, method="GET", timeout=timeout)
            except Exception as e:  # noqa: BLE001
                notes_en.append(f"GET probe to {probe_url} failed: {type(e).__name__}: {e}")
                continue
            checked += 1

            if check_rate_limit_headers_present(headers):
                any_rate_limit_header_seen = True

            cors_issue = check_cors_misconfiguration(headers)
            if cors_issue:
                ref_en = owasp_api_reference_note("cors_wildcard_with_credentials")
                ref_fa = owasp_api_reference_note_fa("cors_wildcard_with_credentials")
                findings.append(Finding(
                    title_en=f"CORS misconfiguration on {ep['method']} {ep['path']}: wildcard origin with credentials",
                    title_fa=f"پیکربندی نادرست CORS روی {ep['method']} {ep['path']}: origin عمومی همراه با credentials",
                    description_en=f"Real response from {probe_url} sent {cors_issue['detail']}. This combination "
                                    f"lets ANY origin make credentialed cross-origin requests. {ref_en}",
                    description_fa=f"پاسخ واقعی از {probe_url} شامل {cors_issue['detail']} بود. این ترکیب به هر "
                                    f"origin اجازه می‌دهد درخواست‌های cross-origin همراه با credentials ارسال کند. {ref_fa}",
                    severity=Severity.HIGH,
                    source_tool="api_security_checker",
                    target=target,
                    evidence=f"{probe_url} -> {cors_issue['detail']}",
                    verification_status=VerificationStatus.CONFIRMED,
                    confidence_note_en="Directly observed in a real HTTP response.",
                    confidence_note_fa="مستقیماً در یک پاسخ واقعی HTTP مشاهده شده است.",
                    recommendation_en="Do not combine Access-Control-Allow-Origin: * with "
                                       "Access-Control-Allow-Credentials: true; reflect a specific allow-listed "
                                       "origin instead.",
                    recommendation_fa="ترکیب Access-Control-Allow-Origin: * با Access-Control-Allow-Credentials: "
                                       "true را حذف کنید؛ به‌جای آن یک origin مشخص در فهرست مجاز را بازتاب دهید.",
                ))

            if ep.get("has_security_requirement") and 200 <= status_code < 300:
                ref_en = owasp_api_reference_note("unauthenticated_success_on_secured_endpoint")
                ref_fa = owasp_api_reference_note_fa("unauthenticated_success_on_secured_endpoint")
                findings.append(Finding(
                    title_en=f"[SUSPECTED] Unauthenticated request succeeded on documented-secured endpoint "
                             f"{ep['method']} {ep['path']}",
                    title_fa=f"[مشکوک] درخواست بدون احراز هویت روی نقطه‌پایانی امن‌سندشده "
                             f"{ep['method']} {ep['path']} موفق بود",
                    description_en=f"The spec/collection says this endpoint requires authentication, but a real, "
                                    f"fully unauthenticated GET to {probe_url} returned HTTP {status_code}. A 2xx "
                                    f"without full response-body/data inspection does NOT by itself prove a real "
                                    f"data leak or a confirmed broken-auth vulnerability -- it is reported as "
                                    f"SUSPECTED, requiring manual confirmation of what data (if any) was actually "
                                    f"returned. {ref_en}",
                    description_fa=f"طبق spec/collection این نقطه‌پایانی نیازمند احراز هویت است، اما یک درخواست "
                                    f"GET واقعاً بدون احراز هویت به {probe_url} کد HTTP {status_code} برگرداند. "
                                    f"یک پاسخ 2xx بدون بازرسی کامل بدنه/داده به‌تنهایی اثبات‌کننده‌ی نشت واقعی "
                                    f"داده یا آسیب‌پذیری قطعی احراز هویت نیست -- به‌صورت مشکوک (SUSPECTED) "
                                    f"گزارش می‌شود و نیازمند تأیید دستی است. {ref_fa}",
                    severity=Severity.HIGH,
                    source_tool="api_security_checker",
                    target=target,
                    evidence=f"GET {probe_url} -> HTTP {status_code} (no credentials sent)",
                    verification_status=VerificationStatus.SUSPECTED,
                    confidence_note_en="A 2xx response alone is a signal, not proof -- manually inspect the "
                                       "actual response body/data to confirm real exposure before treating this "
                                       "as a confirmed vulnerability.",
                    confidence_note_fa="فقط پاسخ 2xx سیگنال است، نه اثبات -- پیش از تلقی آن به‌عنوان یک "
                                       "آسیب‌پذیری قطعی، بدنه/داده‌ی پاسخ را به‌صورت دستی بررسی کنید.",
                    recommendation_en="Manually confirm whether sensitive data is actually returned; if so, "
                                       "enforce authentication server-side immediately -- do not rely on the "
                                       "spec alone to protect this endpoint.",
                    recommendation_fa="بررسی دستی کنید آیا داده‌ی حساسی واقعاً بازگردانده می‌شود؛ در این صورت، "
                                       "احراز هویت را فوراً در سمت سرور اعمال کنید -- به تنهایی به spec اعتماد نکنید.",
                ))

            # Verbose-error / stack-trace probe: harmless non-numeric
            # placeholder on a path param, never an injection payload.
            if ep.get("path_param_names"):
                malformed_url = build_probe_url(base_url, ep["path"], placeholder=_MALFORMED_PLACEHOLDER)
                require_in_scope(base_url, "api_asset", manifest)
                try:
                    _mstatus, _mheaders, mbody = send_safe_request(malformed_url, method="GET", timeout=timeout)
                    sig = check_verbose_error_leak(mbody)
                    if sig:
                        ref_en = owasp_api_reference_note("verbose_error_stack_trace")
                        ref_fa = owasp_api_reference_note_fa("verbose_error_stack_trace")
                        findings.append(Finding(
                            title_en=f"Verbose error / stack trace leak on {ep['method']} {ep['path']}",
                            title_fa=f"نشت خطای مفصل/stack trace روی {ep['method']} {ep['path']}",
                            description_en=f"A harmless, non-injection malformed path parameter "
                                            f"('{_MALFORMED_PLACEHOLDER}') sent to {malformed_url} produced a "
                                            f"response body containing the signature '{sig}', suggesting "
                                            f"verbose/debug error output is exposed to clients. {ref_en}",
                            description_fa=f"یک پارامتر مسیر نامعتبر اما بی‌خطر و غیرتزریقی "
                                            f"('{_MALFORMED_PLACEHOLDER}') به {malformed_url} ارسال شد و بدنه‌ی "
                                            f"پاسخ حاوی امضای '{sig}' بود که نشان‌دهنده‌ی افشای خطای "
                                            f"مفصل/دیباگ به کلاینت است. {ref_fa}",
                            severity=Severity.MEDIUM,
                            source_tool="api_security_checker",
                            target=target,
                            evidence=f"GET {malformed_url} -> body contains '{sig}'",
                            verification_status=VerificationStatus.CONFIRMED,
                            confidence_note_en="Directly observed in a real HTTP response body.",
                            confidence_note_fa="مستقیماً در بدنه‌ی یک پاسخ واقعی HTTP مشاهده شده است.",
                            recommendation_en="Disable verbose/debug error output in production; return a "
                                               "generic error message and log details server-side only.",
                            recommendation_fa="خروجی خطای مفصل/دیباگ را در محیط عملیاتی غیرفعال کنید؛ پیام خطای "
                                               "عمومی برگردانید و جزئیات را فقط در سمت سرور ثبت کنید.",
                        ))
                except Exception:  # noqa: BLE001 -- a failed malformed probe is not itself a finding
                    pass

            # OPTIONS-based HTTP method enumeration -- read-only, never
            # invokes the enumerated methods themselves.
            require_in_scope(base_url, "api_asset", manifest)
            try:
                _ostatus, oheaders, _obody = send_safe_request(probe_url, method="OPTIONS", timeout=timeout)
                allow_methods = parse_allow_header(oheaders)
                unexpected = unexpected_methods_enabled(allow_methods, [ep["method"]])
                if unexpected:
                    ref_en = owasp_api_reference_note("unexpected_http_method_enabled")
                    ref_fa = owasp_api_reference_note_fa("unexpected_http_method_enabled")
                    findings.append(Finding(
                        title_en=f"Unexpected HTTP method(s) enabled on {ep['path']}: {', '.join(unexpected)}",
                        title_fa=f"متد(های) HTTP غیرمنتظره روی {ep['path']} فعال است: {', '.join(unexpected)}",
                        description_en=f"A real OPTIONS request to {probe_url} returned Allow: "
                                        f"{', '.join(allow_methods) or '(none)'}. {', '.join(unexpected)} "
                                        f"{'is' if len(unexpected) == 1 else 'are'} either inherently risky "
                                        f"(TRACE/CONNECT) or not documented for this path. No state-changing "
                                        f"method was actually invoked -- only the Allow header was read. {ref_en}",
                        description_fa=f"یک درخواست واقعی OPTIONS به {probe_url} هدر Allow: "
                                        f"{', '.join(allow_methods) or '(هیچ)'} را برگرداند. "
                                        f"{', '.join(unexpected)} یا ذاتاً پرخطر است (TRACE/CONNECT) یا برای این "
                                        f"مسیر مستندسازی نشده است. هیچ متد تغییردهنده‌ی وضعیت واقعاً فراخوانی "
                                        f"نشد -- فقط هدر Allow خوانده شد. {ref_fa}",
                        severity=Severity.MEDIUM,
                        source_tool="api_security_checker",
                        target=target,
                        evidence=f"OPTIONS {probe_url} -> Allow: {', '.join(allow_methods)}",
                        verification_status=VerificationStatus.CONFIRMED,
                        confidence_note_en="Directly observed in a real OPTIONS response's Allow header.",
                        confidence_note_fa="مستقیماً در هدر Allow یک پاسخ واقعی OPTIONS مشاهده شده است.",
                        recommendation_en="Disable TRACE/CONNECT and any undocumented method at the web "
                                           "server/framework level for this route.",
                        recommendation_fa="TRACE/CONNECT و هر متد سندنشده را در سطح وب‌سرور/فریم‌ورک برای این "
                                           "مسیر غیرفعال کنید.",
                    ))
            except Exception:  # noqa: BLE001
                pass

        if checked and not any_rate_limit_header_seen:
            ref_en = owasp_api_reference_note("missing_rate_limit_headers")
            ref_fa = owasp_api_reference_note_fa("missing_rate_limit_headers")
            findings.append(Finding(
                title_en="No rate-limit-related response headers observed on any probed endpoint",
                title_fa="هیچ هدر پاسخ مرتبط با محدودسازی نرخ در هیچ نقطه‌پایانی بررسی‌شده مشاهده نشد",
                description_en=f"None of the {checked} real, read-only probe(s) against {base_url} returned a "
                                f"X-RateLimit-*/Retry-After style header. This is a WEAK, informational signal "
                                f"only -- many gateways rate-limit without exposing headers -- but it is worth "
                                f"confirming resource-consumption protections exist. {ref_en}",
                description_fa=f"هیچ‌یک از {checked} بررسی واقعی و فقط‌خواندنی روی {base_url} هدری شبه "
                                f"X-RateLimit-*/Retry-After برنگرداند. این فقط یک سیگنال ضعیف و اطلاعاتی است "
                                f"-- بسیاری از gateway ها بدون نمایش هدر محدودسازی می‌کنند -- اما ارزش تأیید "
                                f"وجود حفاظت در برابر مصرف منابع را دارد. {ref_fa}",
                severity=Severity.LOW,
                source_tool="api_security_checker",
                target=target,
                evidence=f"{checked} endpoint(s) probed; 0 rate-limit headers observed",
                verification_status=VerificationStatus.SUSPECTED,
                confidence_note_en="Absence of a header does not prove absence of rate limiting -- verify "
                                   "directly with the API owner/gateway configuration.",
                confidence_note_fa="فقدان هدر، فقدان محدودسازی نرخ را اثبات نمی‌کند -- مستقیماً با صاحب "
                                   "API/پیکربندی gateway تأیید کنید.",
                recommendation_en="Confirm rate limiting exists at the gateway/application layer and consider "
                                   "exposing standard rate-limit headers to clients.",
                recommendation_fa="وجود محدودسازی نرخ در لایه gateway/اپلیکیشن را تأیید کنید و افشای هدرهای "
                                   "استاندارد محدودسازی نرخ به کلاینت‌ها را در نظر بگیرید.",
            ))

        notes_en.append(f"{checked} endpoint(s) safely probed (GET+OPTIONS only, no credentials, no "
                         f"state-changing calls).")
        notes_fa.append(f"{checked} نقطه‌پایانی به‌صورت امن بررسی شد (فقط GET+OPTIONS، بدون credential، "
                         f"بدون فراخوانی تغییردهنده‌ی وضعیت).")
        return findings, checked > 0, notes_en, notes_fa


def assess_not_applicable(manifest: ScopeManifest) -> AdapterResult:
    """Explicit, honest NOT_APPLICABLE result for when the Scope Manifest
    declares no api_asset target at all. The normal orchestrator loop
    never calls this (there is nothing to iterate), so main.py or a test
    harness calls it directly when it wants to surface that fact rather
    than silently omitting API security from the report."""
    return AdapterResult(
        adapter_name="api_security_agent", target="(no api_asset declared)",
        status=ToolStatus.NOT_APPLICABLE,
        message_en="Scope Manifest declares no api_asset target -- API security assessment is not applicable "
                   "to this run. Add an api_asset target (openapi_spec_path / postman_collection_path / "
                   "api_base_url) to include it.",
        message_fa="Scope Manifest هیچ هدف api_asset اعلام نکرده -- ارزیابی امنیت API برای این اجرا قابل اعمال "
                   "نیست. برای افزودن آن، یک هدف api_asset (openapi_spec_path / postman_collection_path / "
                   "api_base_url) اضافه کنید.",
    )


def has_api_asset_target(manifest: ScopeManifest) -> bool:
    return any(t.asset_type == "api_asset" for t in manifest.targets)
