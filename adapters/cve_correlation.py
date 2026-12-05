"""
adapters/cve_correlation.py

Turns an nmap-identified service name/product/version into Finding
records that correlate it against:
  1. OFFLINE_SEED_CVE_DB (adapters/cve_seed_data.py) -- always available,
     always labeled "offline seed data -- verify against NVD/vendor
     advisories".
  2. Optionally, a REAL live lookup against the NVD API
     (adapters/nvd_client.py) if the caller opts in (nvd_lookup=True)
     AND the machine has internet access at the moment. On any failure
     (no network, timeout, bad response) this falls back silently and
     honestly to the offline-seed-only result -- it never fabricates a
     live-API finding.

Anti-fabrication rule (hard requirement): a version-banner match is
NEVER reported as CONFIRMED. Every finding produced here carries
verification_status=SUSPECTED at most, with an explicit note telling the
human operator to verify independently.
"""
from __future__ import annotations

from typing import Optional

from models import Finding, Severity, VerificationStatus

from adapters.cve_seed_data import OFFLINE_SEED_LAST_UPDATED, seed_lookup
from adapters.nvd_client import NvdLookupUnavailable, query_nvd

_SEED_NOTE_EN = (
    f"offline seed data (snapshot: {OFFLINE_SEED_LAST_UPDATED}) -- "
    f"verify against NVD/vendor advisories before treating this as confirmed"
)
_SEED_NOTE_FA = (
    f"داده‌های آفلاین بذری (نسخه: {OFFLINE_SEED_LAST_UPDATED}) -- "
    f"پیش از در نظر گرفتن به عنوان قطعی، در برابر NVD/اطلاعیه‌های سازنده تأیید کنید"
)
_NVD_NOTE_EN = "live NVD API keyword match -- a version-banner correlation, not a confirmed exploit test"
_NVD_NOTE_FA = "تطابق زنده با API پایگاه NVD -- یک همبستگی بر اساس بنر نسخه، نه یک آزمون تأییدشده اکسپلویت"

_SEVERITY_MAP = {
    "CRITICAL": Severity.CRITICAL, "HIGH": Severity.HIGH,
    "MEDIUM": Severity.MEDIUM, "MODERATE": Severity.MEDIUM, "LOW": Severity.LOW,
}


def correlate_service_to_cves(
    target: str,
    service_name: str,
    product: str,
    version: str,
    nvd_lookup: bool = False,
    nvd_timeout: int = 6,
) -> list:
    """Return a list[Finding] correlating this service/product/version
    against offline seed data, and optionally a real NVD API call.
    Always returns [] if there is nothing to correlate against (no
    product string) -- never invents a product name."""
    findings = []
    if not product:
        return findings

    seed_matches = seed_lookup(product, version)
    for rec in seed_matches:
        findings.append(
            Finding(
                title_en=f"[SUSPECTED] {product} {version} may match {rec['cve_id']} (offline seed match)",
                title_fa=f"[مشکوک] {product} {version} ممکن است با {rec['cve_id']} مطابقت داشته باشد (تطابق بذری آفلاین)",
                description_en=rec["summary"],
                description_fa=rec["summary"],
                severity=_SEVERITY_MAP.get(rec.get("severity", "").upper(), Severity.MEDIUM),
                source_tool="cve_correlation(offline_seed)",
                target=target,
                evidence=f"service={service_name} product={product} version={version} cve={rec['cve_id']}",
                verification_status=VerificationStatus.SUSPECTED,
                confidence_note_en=_SEED_NOTE_EN,
                confidence_note_fa=_SEED_NOTE_FA,
                recommendation_en=f"Manually verify {rec['cve_id']} against NVD/vendor advisory for the exact "
                                   f"patch level installed; upgrade if affected.",
                recommendation_fa=f"به صورت دستی {rec['cve_id']} را در برابر اطلاعیه NVD/سازنده برای سطح پچ دقیق "
                                   f"نصب‌شده تأیید کنید؛ در صورت تأثیرپذیری ارتقا دهید.",
            )
        )

    if nvd_lookup:
        keyword = f"{product} {version}".strip()
        try:
            nvd_results = query_nvd(keyword, timeout=nvd_timeout)
        except NvdLookupUnavailable as e:
            findings.append(
                Finding(
                    title_en="Live NVD lookup NOT performed (offline / unavailable)",
                    title_fa="جست‌وجوی زنده NVD انجام نشد (آفلاین / غیرقابل‌دسترس)",
                    description_en=f"Attempted a real NVD API lookup for '{keyword}' but it failed: {e}. "
                                    f"Falling back to offline seed data only -- no live result was fabricated.",
                    description_fa=f"تلاش برای جست‌وجوی واقعی NVD برای '{keyword}' ناموفق بود: {e}. "
                                    f"فقط به داده‌های بذری آفلاین بازگشت داده شد -- هیچ نتیجه زنده‌ای ساخته نشد.",
                    severity=Severity.INFO,
                    source_tool="cve_correlation(nvd_api)",
                    target=target,
                    evidence=str(e),
                    verification_status=VerificationStatus.NOT_VERIFIED,
                    confidence_note_en="NOT_ASSESSED -- network/API call failed; see description.",
                    confidence_note_fa="ارزیابی‌نشده -- تماس شبکه/API ناموفق بود؛ توضیحات را ببینید.",
                )
            )
        else:
            for item in nvd_results:
                findings.append(
                    Finding(
                        title_en=f"[SUSPECTED] {product} {version} keyword-matches {item['cve_id']} (live NVD API)",
                        title_fa=f"[مشکوک] {product} {version} با {item['cve_id']} مطابقت کلیدواژه‌ای دارد (API زنده NVD)",
                        description_en=item["summary"],
                        description_fa=item["summary"],
                        severity=_SEVERITY_MAP.get(item.get("severity", "").upper(), Severity.MEDIUM),
                        source_tool="cve_correlation(nvd_api)",
                        target=target,
                        evidence=f"NVD keyword search '{keyword}' -> {item['cve_id']} (published {item.get('published')})",
                        verification_status=VerificationStatus.SUSPECTED,
                        confidence_note_en=_NVD_NOTE_EN,
                        confidence_note_fa=_NVD_NOTE_FA,
                        recommendation_en=f"Manually verify {item['cve_id']} applicability to the exact installed "
                                           f"patch level; a keyword match is not proof of vulnerability.",
                        recommendation_fa=f"کاربردپذیری {item['cve_id']} را برای سطح پچ دقیق نصب‌شده به صورت دستی "
                                           f"تأیید کنید؛ تطابق کلیدواژه‌ای اثبات آسیب‌پذیری نیست.",
                    )
                )
    return findings
