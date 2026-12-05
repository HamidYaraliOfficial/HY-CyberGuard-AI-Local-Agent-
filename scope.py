"""
scope.py

Scope Manifest: the single source of truth for what this platform is
AUTHORIZED to touch. Nothing in the orchestrator or any adapter may
contact a target that is not explicitly present and approved in this
manifest.

The manifest is a plain JSON file the user builds via `main.py init-scope`
(interactively) or hand-edits. It must contain an explicit ownership /
authorization attestation before it can be approved.

PROHIBITED_OPERATIONS guard also lives here: a last line of defense that
rejects any adapter call whose requested parameters look like an
exploitation / brute-force / DoS / credential-stuffing action, regardless
of scope.
"""
from __future__ import annotations

import dataclasses
import datetime as _dt
import ipaddress
import json
import re
from pathlib import Path
from typing import Any, Optional
from urllib.parse import urlparse


class ScopeViolation(Exception):
    """Raised when a target is not covered by an approved Scope Manifest."""


class ProhibitedOperation(Exception):
    """Raised when a requested action matches the prohibited-operations guard."""


# Keywords/patterns that are NEVER permitted, no matter what scope says.
# This guard protects against the orchestrator (or a future adapter) being
# misused for anything beyond safe, non-destructive assessment.
PROHIBITED_OPERATIONS = [
    r"\bexploit\b",
    r"\bmetasploit\b",
    r"\bmsfconsole\b",
    r"\bbrute[-_ ]?force\b",
    r"\bcredential[-_ ]?stuff(ing)?\b",
    r"\bdos\b",
    r"\bddos\b",
    r"\bflood\b",
    r"\bransomware\b",
    r"\bwipe\b",
    r"\bdestroy\b",
    r"\bdelete[-_ ]?all\b",
    r"\bpassword[-_ ]?spray\b",
    r"-\-script[= ]+\S*(vuln|exploit|dos|brute|intrusive)",   # nmap NSE categories that cross the line
    r"--max-parallelism\s*0",  # unbounded parallel = DoS risk
    r"\bsqlmap\b",
    r"\bhydra\b",
    r"\bhashcat\b",
]
_PROHIBITED_RE = re.compile("|".join(PROHIBITED_OPERATIONS), re.IGNORECASE)


def enforce_prohibited_guard(action_description: str) -> None:
    """Raise ProhibitedOperation if `action_description` (e.g. a full argv
    joined to a string, or a free-text action name) matches a forbidden
    pattern. Call this immediately before any subprocess invocation."""
    if _PROHIBITED_RE.search(action_description or ""):
        raise ProhibitedOperation(
            f"Action rejected by PROHIBITED_OPERATIONS guard: matched a forbidden "
            f"pattern in: {action_description!r}"
        )


@dataclasses.dataclass
class ScopeTarget:
    identifier: str                  # host/IP/CIDR, URL, filesystem path, or .apk path
    asset_type: str                  # network_host | web_url | source_path | android_apk | api_asset
    notes: str = ""
    # api_asset-only fields (ignored/blank for every other asset_type).
    # An api_asset target declares up to three ways to describe the same
    # API: a local OpenAPI/Swagger spec file, a local Postman Collection
    # v2 JSON export, and/or a live base URL. `identifier` is always set
    # to whichever of these was provided first (api_base_url, then
    # openapi_spec_path, then postman_collection_path) so the existing
    # single-identifier scope-matching machinery keeps working unchanged.
    openapi_spec_path: str = ""
    postman_collection_path: str = ""
    api_base_url: str = ""

    def to_dict(self):
        return dataclasses.asdict(self)


@dataclasses.dataclass
class ScopeManifest:
    owner_name: str
    authorization_statement: str
    targets: list  # list[ScopeTarget]
    created_at: str = dataclasses.field(
        default_factory=lambda: _dt.datetime.utcnow().isoformat() + "Z"
    )
    approved: bool = False
    approved_at: Optional[str] = None

    def to_dict(self) -> dict:
        return {
            "owner_name": self.owner_name,
            "authorization_statement": self.authorization_statement,
            "targets": [t.to_dict() if isinstance(t, ScopeTarget) else t for t in self.targets],
            "created_at": self.created_at,
            "approved": self.approved,
            "approved_at": self.approved_at,
        }

    @staticmethod
    def from_dict(d: dict) -> "ScopeManifest":
        targets = [
            ScopeTarget(**t) if not isinstance(t, ScopeTarget) else t
            for t in d.get("targets", [])
        ]
        return ScopeManifest(
            owner_name=d.get("owner_name", ""),
            authorization_statement=d.get("authorization_statement", ""),
            targets=targets,
            created_at=d.get("created_at", ""),
            approved=d.get("approved", False),
            approved_at=d.get("approved_at"),
        )

    def save(self, path: str | Path) -> None:
        Path(path).write_text(json.dumps(self.to_dict(), indent=2, ensure_ascii=False), encoding="utf-8")

    @staticmethod
    def load(path: str | Path) -> "ScopeManifest":
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        return ScopeManifest.from_dict(data)


def _host_matches(target_host: str, scoped_identifier: str) -> bool:
    """True if target_host is covered by scoped_identifier (exact host,
    or inside a scoped CIDR range)."""
    if target_host == scoped_identifier:
        return True
    try:
        network = ipaddress.ip_network(scoped_identifier, strict=False)
        addr = ipaddress.ip_address(target_host)
        return addr in network
    except ValueError:
        return False


def _looks_like_url(value: str) -> bool:
    try:
        scheme = urlparse(value).scheme
        return scheme in ("http", "https")
    except Exception:
        return False


def is_in_scope(target: str, asset_type: str, manifest: ScopeManifest) -> bool:
    """Strictly re-validate a target/asset_type pair against an APPROVED
    manifest. Must be called immediately before every tool invocation --
    never cached across the run."""
    if not manifest or not manifest.approved:
        return False

    for t in manifest.targets:
        if t.asset_type != asset_type:
            continue
        if asset_type == "network_host":
            host = target
            try:
                parsed = urlparse("//" + target) if "//" not in target else urlparse(target)
                if parsed.hostname:
                    host = parsed.hostname
            except Exception:
                pass
            if _host_matches(host, t.identifier):
                return True
        elif asset_type == "web_url":
            try:
                target_host = urlparse(target).hostname or target
                scope_host = urlparse(t.identifier).hostname or t.identifier
            except Exception:
                target_host, scope_host = target, t.identifier
            if target_host == scope_host or target == t.identifier:
                return True
        elif asset_type == "api_asset":
            # The target's own declared identifier is always considered
            # in scope for itself, regardless of which shape it has.
            if target == t.identifier:
                return True
            # An api_asset target can be re-validated either as a URL
            # (the live API base URL, or any endpoint URL under it -- the
            # HTTP checker probes many endpoints under the same base) or
            # as a local file path (the OpenAPI spec / Postman collection
            # file). Try whichever matches `target`'s own shape.
            if _looks_like_url(target):
                scope_base = t.api_base_url or t.identifier
                if not scope_base:
                    continue
                try:
                    target_host = urlparse(target).hostname or target
                    scope_host = urlparse(scope_base).hostname or scope_base
                except Exception:
                    target_host, scope_host = target, scope_base
                if target_host == scope_host or target == scope_base or target.startswith(scope_base):
                    return True
            else:
                for candidate in (t.openapi_spec_path, t.postman_collection_path):
                    if not candidate:
                        continue
                    try:
                        if Path(target).resolve() == Path(candidate).resolve():
                            return True
                    except Exception:
                        if target == candidate:
                            return True
        else:
            # source_path / android_apk -- normalize and compare paths
            try:
                if str(Path(target).resolve()) == str(Path(t.identifier).resolve()):
                    return True
                # allow subpaths of an approved directory
                target_resolved = Path(target).resolve()
                scope_resolved = Path(t.identifier).resolve()
                if scope_resolved in target_resolved.parents or target_resolved == scope_resolved:
                    return True
            except Exception:
                if target == t.identifier:
                    return True
    return False


def require_in_scope(target: str, asset_type: str, manifest: ScopeManifest) -> None:
    """Raise ScopeViolation if target is not covered. Call this at the top
    of every adapter.run(), AND again in the Tool Broker immediately before
    the real subprocess/network call -- defense in depth."""
    if not is_in_scope(target, asset_type, manifest):
        raise ScopeViolation(
            f"Target '{target}' (type={asset_type}) is NOT present in the approved "
            f"Scope Manifest. Refusing to run any tool against it."
        )
