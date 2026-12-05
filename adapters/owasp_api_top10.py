"""
adapters/owasp_api_top10.py

A small, offline, hand-curated REFERENCE table mapping this platform's API
Finding categories to the real OWASP API Security Top 10 (2023) category
names/numbers (https://owasp.org/API-Security/editions/2023/en/0x11-t10/).

This is a REFERENCE MAPPING, not a compliance claim and not a substitute
for an authorized, scoped OWASP API Security Top 10 audit. Same spirit as
adapters/cve_seed_data.py: a frozen snapshot that a human must still
cross-check, cited explicitly as such everywhere it is used.

Category text is reproduced from the public, official OWASP API Security
Top 10 2023 edition. Only the categories this project's adapters actually
produce evidence for are wired to a `source_tool`/check name below; the
others are kept in the table for completeness/reference but are not
currently mapped to any finding this codebase generates.
"""
from __future__ import annotations

OWASP_API_TOP10_2023_EDITION = "2023"

OWASP_API_TOP10_2023 = {
    "API1:2023": "Broken Object Level Authorization",
    "API2:2023": "Broken Authentication",
    "API3:2023": "Broken Object Property Level Authorization",
    "API4:2023": "Unrestricted Resource Consumption",
    "API5:2023": "Broken Function Level Authorization",
    "API6:2023": "Unrestricted Access to Sensitive Business Flows",
    "API7:2023": "Server Side Request Forgery",
    "API8:2023": "Security Misconfiguration",
    "API9:2023": "Improper Inventory Management",
    "API10:2023": "Unsafe Consumption of APIs",
}

# Which of OUR checks maps to which OWASP API category. This is an
# informational cross-reference only -- it does NOT mean this project
# fully covers that category (most categories require active/authorized
# DAST or business-logic review well beyond this safe, non-destructive
# tool's scope; see README.md "permanent boundary" section).
FINDING_TO_OWASP_API = {
    "bola_structural_review": "API1:2023",          # path params that look like object IDs -- structural flag only
    "missing_auth_on_documented_secured_endpoint": "API2:2023",
    "unauthenticated_success_on_secured_endpoint": "API2:2023",
    "missing_rate_limit_headers": "API4:2023",
    "cors_wildcard_with_credentials": "API8:2023",
    "verbose_error_stack_trace": "API8:2023",
    "unexpected_http_method_enabled": "API8:2023",
    "openapi_operation_without_security": "API2:2023",
    "api_asset_inventory": "API9:2023",             # simply cataloguing endpoints found in the spec/collection
}


def owasp_api_reference_note(check_key: str) -> str:
    """Return a short, explicit 'reference mapping, not a compliance
    claim' citation string for a given internal check key, or an empty
    string if this check has no mapping defined (never invents one)."""
    category_id = FINDING_TO_OWASP_API.get(check_key)
    if not category_id:
        return ""
    category_name = OWASP_API_TOP10_2023.get(category_id, "")
    return (
        f"OWASP API Security Top 10 ({OWASP_API_TOP10_2023_EDITION}) reference mapping only, "
        f"not a compliance claim: {category_id} {category_name}"
    )


def owasp_api_reference_note_fa(check_key: str) -> str:
    category_id = FINDING_TO_OWASP_API.get(check_key)
    if not category_id:
        return ""
    category_name = OWASP_API_TOP10_2023.get(category_id, "")
    return (
        f"فقط تطابق مرجع با OWASP API Security Top 10 ({OWASP_API_TOP10_2023_EDITION})، "
        f"نه یک ادعای تطابق کامل: {category_id} {category_name}"
    )
