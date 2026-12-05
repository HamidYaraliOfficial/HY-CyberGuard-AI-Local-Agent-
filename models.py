"""
HY CyberGuard AI - Local Agent (HAMID YARAALI UCAP v2 - Local Edition)
models.py

Core data models shared across the platform: execution-honesty status
enum, Finding, Asset and AdapterResult records.

Design principle (unchanged from v2 spec): every adapter MUST report one
of the ToolStatus values below truthfully. Nothing is ever fabricated.
If a real tool is not installed, the adapter reports TOOL_UNAVAILABLE
with an install hint -- it never invents findings.
"""
from __future__ import annotations

import dataclasses
import datetime as _dt
import enum
import uuid
from typing import Any, Optional


class ToolStatus(str, enum.Enum):
    """Execution-honesty status enum. Every adapter result carries exactly
    one of these. This is the backbone of the platform's honesty guarantee."""

    SUCCESS = "SUCCESS"                      # Tool ran, real output parsed
    PARTIAL = "PARTIAL"                      # Tool ran, output partially parsed
    TOOL_UNAVAILABLE = "TOOL_UNAVAILABLE"    # Required binary/library not found
    NOT_ASSESSED = "NOT_ASSESSED"            # Could not assess (no auth tool, etc.)
    SKIPPED_OUT_OF_SCOPE = "SKIPPED_OUT_OF_SCOPE"  # Target rejected by scope guard
    BLOCKED_PROHIBITED = "BLOCKED_PROHIBITED"      # Action matched prohibited-ops guard
    ERROR = "ERROR"                          # Tool ran but errored/crashed
    TIMEOUT = "TIMEOUT"                       # Tool exceeded time budget
    NOT_APPLICABLE = "NOT_APPLICABLE"        # This check has no relevant target in scope at all
                                              # (e.g. no API asset declared in the Scope Manifest) --
                                              # distinct from NOT_ASSESSED, which means a relevant
                                              # target exists but could not be assessed.


class VerificationStatus(str, enum.Enum):
    """How solid is a Finding's evidence? Used anywhere a result is
    derived from indirect signals (e.g. a version-banner CVE match)
    rather than a tool that directly confirmed the issue.

    CONFIRMED      -- the underlying tool directly observed/validated the
                       issue (e.g. a real header missing from a real HTTP
                       response, a real AST pattern match in real source).
    SUSPECTED      -- inferred/correlated (e.g. "this version string looks
                       like it might be affected by CVE-x"); MUST be
                       verified manually against NVD/vendor advisories.
    NOT_VERIFIED   -- default/unknown; no verification claim is made.
    """
    CONFIRMED = "CONFIRMED"
    SUSPECTED = "SUSPECTED"
    NOT_VERIFIED = "NOT_VERIFIED"


class Severity(str, enum.Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


def _new_id() -> str:
    return uuid.uuid4().hex[:12]


@dataclasses.dataclass
class Finding:
    """A single, real, tool-attributed security observation."""
    id: str = dataclasses.field(default_factory=_new_id)
    title_en: str = ""
    title_fa: str = ""
    description_en: str = ""
    description_fa: str = ""
    severity: Severity = Severity.INFO
    source_tool: str = ""
    target: str = ""
    evidence: str = ""           # raw excerpt of real tool output supporting the finding
    verification_status: VerificationStatus = VerificationStatus.NOT_VERIFIED
    confidence_note_en: str = ""  # e.g. "offline seed data -- verify against NVD/vendor advisories"
    confidence_note_fa: str = ""
    recommendation_en: str = ""
    recommendation_fa: str = ""
    created_at: str = dataclasses.field(
        default_factory=lambda: _dt.datetime.utcnow().isoformat() + "Z"
    )

    def to_dict(self) -> dict:
        d = dataclasses.asdict(self)
        d["severity"] = self.severity.value if isinstance(self.severity, Severity) else self.severity
        d["verification_status"] = (self.verification_status.value
                                     if isinstance(self.verification_status, VerificationStatus)
                                     else self.verification_status)
        return d


@dataclasses.dataclass
class Asset:
    """An in-scope asset under assessment (host, URL, source path, APK, ...)."""
    identifier: str
    asset_type: str   # "network_host" | "web_url" | "source_path" | "android_apk"
    notes: str = ""

    def to_dict(self) -> dict:
        return dataclasses.asdict(self)


@dataclasses.dataclass
class AdapterResult:
    """Standard envelope every adapter returns from run()."""
    adapter_name: str
    target: str
    status: ToolStatus
    findings: list = dataclasses.field(default_factory=list)   # list[Finding]
    raw_output: str = ""
    message_en: str = ""
    message_fa: str = ""
    install_hint: Optional[str] = None
    duration_seconds: float = 0.0
    started_at: str = dataclasses.field(
        default_factory=lambda: _dt.datetime.utcnow().isoformat() + "Z"
    )

    def to_dict(self) -> dict:
        return {
            "adapter_name": self.adapter_name,
            "target": self.target,
            "status": self.status.value if isinstance(self.status, ToolStatus) else self.status,
            "findings": [f.to_dict() if isinstance(f, Finding) else f for f in self.findings],
            "raw_output": self.raw_output[:20000],
            "message_en": self.message_en,
            "message_fa": self.message_fa,
            "install_hint": self.install_hint,
            "duration_seconds": self.duration_seconds,
            "started_at": self.started_at,
        }
