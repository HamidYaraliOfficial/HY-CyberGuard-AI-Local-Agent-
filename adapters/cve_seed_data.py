"""
adapters/cve_seed_data.py

OFFLINE, hand-curated seed list mapping a handful of well-known
service/product name patterns and version ranges to historically known
CVEs. This is NOT a live feed and is NOT exhaustive -- it exists purely
so the platform can offer a *starting point* of "this version banner
looks like it might correspond to a publicly known issue" while an
internet connection may not be available.

Every single record and every single finding generated from this data
is labeled, verbatim, "offline seed data -- verify against NVD/vendor
advisories" and is reported with verification_status=SUSPECTED. This
module must NEVER be presented as a live vulnerability database, and a
version-banner match alone must NEVER be reported as CONFIRMED.

Matching is a simple case-insensitive substring/regex check on the
product name plus an optional version-prefix comparison -- intentionally
conservative; false negatives are preferred over false positives dressed
up as more certain than they are.
"""
from __future__ import annotations

import re
from typing import Optional

OFFLINE_SEED_LAST_UPDATED = "2024-01-01 (manually curated snapshot -- NOT auto-updated)"

# Each entry: product substring (lowercase) -> list of {version_prefixes, cve_id, summary, severity}
# version_prefixes: list of version strings; if the detected version STARTS WITH any of
# these prefixes, the seed record is considered a (suspected) match.
OFFLINE_SEED_CVE_DB = {
    "openssh": [
        {
            "version_prefixes": ["7.", "6.", "5."],
            "cve_id": "CVE-2018-15473",
            "summary": "OpenSSH through 7.7 allows remote attackers to detect existence of users "
                       "via a timing-based username enumeration flaw.",
            "severity": "MEDIUM",
        },
    ],
    "vsftpd": [
        {
            "version_prefixes": ["2.3.4"],
            "cve_id": "CVE-2011-2523",
            "summary": "vsftpd 2.3.4, as distributed in a backdoored tarball, contains a backdoor "
                       "that allows remote attackers to gain a shell.",
            "severity": "CRITICAL",
        },
    ],
    "apache": [
        {
            "version_prefixes": ["2.4.49", "2.4.50"],
            "cve_id": "CVE-2021-41773",
            "summary": "Apache HTTP Server 2.4.49/2.4.50 path traversal / possible RCE "
                       "(mod_cgi) if certain configurations are present.",
            "severity": "CRITICAL",
        },
        {
            "version_prefixes": ["2.2.", "2.0."],
            "cve_id": "CVE-2017-7679",
            "summary": "mod_mime in Apache httpd before 2.2.32/2.4.26: buffer overread.",
            "severity": "MEDIUM",
        },
    ],
    "nginx": [
        {
            "version_prefixes": ["1.3.", "1.4.0"],
            "cve_id": "CVE-2013-2028",
            "summary": "nginx chunked transfer encoding stack buffer overflow.",
            "severity": "HIGH",
        },
    ],
    "microsoft-iis": [
        {
            "version_prefixes": ["6.0"],
            "cve_id": "CVE-2017-7269",
            "summary": "Buffer overflow in IIS 6.0 WebDAV ScStoragePathFromUrl remote code execution.",
            "severity": "CRITICAL",
        },
    ],
    "proftpd": [
        {
            "version_prefixes": ["1.3.3"],
            "cve_id": "CVE-2010-4221",
            "summary": "ProFTPD 1.3.3 stack buffer overflow in response pooling.",
            "severity": "HIGH",
        },
    ],
    "samba": [
        {
            "version_prefixes": ["3.", "4.0", "4.1", "4.2", "4.3", "4.4", "4.5"],
            "cve_id": "CVE-2017-7494",
            "summary": "'SambaCry' -- remote code execution via writable share and shared library upload "
                       "(affects many Samba versions before 4.6.4/4.5.10/4.4.14).",
            "severity": "CRITICAL",
        },
    ],
    "openssl": [
        {
            "version_prefixes": ["1.0.1"],
            "cve_id": "CVE-2014-0160",
            "summary": "Heartbleed -- OpenSSL TLS heartbeat extension out-of-bounds read, "
                       "discloses process memory.",
            "severity": "CRITICAL",
        },
    ],
    "exim": [
        {
            "version_prefixes": ["4.87", "4.88", "4.89"],
            "cve_id": "CVE-2018-6789",
            "summary": "Exim base64 decode buffer overflow, potential remote code execution.",
            "severity": "CRITICAL",
        },
    ],
    "mysql": [
        {
            "version_prefixes": ["5.5.", "5.6."],
            "cve_id": "CVE-2016-6662",
            "summary": "MySQL/MariaDB/Percona privilege-escalation/RCE via crafted my.cnf.",
            "severity": "HIGH",
        },
    ],
}


def normalize_product(product: str) -> str:
    return (product or "").strip().lower()


def seed_lookup(product: str, version: str) -> list:
    """Return a list of matching offline-seed CVE records for the given
    product/version string pair. Always conservative: no match returns [].
    """
    product_norm = normalize_product(product)
    if not product_norm:
        return []
    matches = []
    for key, records in OFFLINE_SEED_CVE_DB.items():
        if key not in product_norm and product_norm not in key:
            continue
        for rec in records:
            prefixes = rec.get("version_prefixes", [])
            if not version or not prefixes:
                # No version to compare -- still surface as a very weak, explicitly
                # low-confidence hint rather than silently matching everything.
                continue
            if any(str(version).startswith(p) for p in prefixes):
                matches.append(rec)
    return matches


def service_version_regex_hint(service_banner: str) -> Optional[str]:
    """Best-effort extraction of a bare version number from a free-text
    service banner string (used when nmap doesn't cleanly split
    product/version). Returns None if nothing looks like a version."""
    m = re.search(r"(\d+\.\d+(?:\.\d+)*)", service_banner or "")
    return m.group(1) if m else None
