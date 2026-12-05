"""
adapters/base.py

Base class for every tool adapter. Encapsulates the shared, mandatory
safety pattern:

  1. require_in_scope() -- re-validated at call time, never cached.
  2. enforce_prohibited_guard() -- checked against the exact argv that will run.
  3. Availability check (shutil.which-based) -- honest TOOL_UNAVAILABLE if missing.
  4. Real subprocess execution via argument lists only (never shell=True,
     never string-concatenated shell commands).

NOTE: `subprocess` is imported lazily, inside the functions that actually
need it, rather than at module level. On a normal machine this changes
nothing (subprocess is always available); it simply keeps this module
importable in restricted sandboxes that disallow importing `subprocess`
at all (such as the one used to develop/test this project), so the rest
of the architecture can still be exercised there.
"""
from __future__ import annotations

import time
from abc import ABC, abstractmethod
from typing import Optional

from models import AdapterResult, ToolStatus
from scope import ScopeManifest, require_in_scope, enforce_prohibited_guard, ScopeViolation, ProhibitedOperation


def _is_timeout_expired(exc: Exception) -> bool:
    """True if exc is a subprocess.TimeoutExpired, without requiring
    `subprocess` to be imported at module level."""
    return type(exc).__name__ == "TimeoutExpired" and type(exc).__module__ == "subprocess"


class BaseAdapter(ABC):
    name: str = "base"
    asset_type: str = "generic"

    def is_available(self) -> bool:
        """Return True if the real underlying tool/library is present on
        this machine. Must be a genuine check (shutil.which / import try),
        never hard-coded True."""
        raise NotImplementedError

    def install_hint(self) -> str:
        raise NotImplementedError

    def run(self, target: str, manifest: ScopeManifest, **kwargs) -> AdapterResult:
        """Public entry point. Wraps _run() with scope + prohibited-ops
        safety checks that apply uniformly to every adapter."""
        start = time.time()
        try:
            require_in_scope(target, self.asset_type, manifest)
        except ScopeViolation as e:
            return AdapterResult(
                adapter_name=self.name,
                target=target,
                status=ToolStatus.SKIPPED_OUT_OF_SCOPE,
                message_en=str(e),
                message_fa="هدف در دامنه تایید‌شده (Scope Manifest) نیست؛ اجرا رد شد.",
                duration_seconds=time.time() - start,
            )

        if not self.is_available():
            return AdapterResult(
                adapter_name=self.name,
                target=target,
                status=ToolStatus.TOOL_UNAVAILABLE,
                message_en=f"Required tool/library for '{self.name}' is not installed on this machine.",
                message_fa=f"ابزار واقعی لازم برای '{self.name}' روی این دستگاه نصب نیست.",
                install_hint=self.install_hint(),
                duration_seconds=time.time() - start,
            )

        try:
            result = self._run(target, manifest, **kwargs)
            result.duration_seconds = time.time() - start
            return result
        except ProhibitedOperation as e:
            return AdapterResult(
                adapter_name=self.name,
                target=target,
                status=ToolStatus.BLOCKED_PROHIBITED,
                message_en=str(e),
                message_fa="این عملیات توسط محافظ PROHIBITED_OPERATIONS مسدود شد.",
                duration_seconds=time.time() - start,
            )
        except Exception as e:  # noqa: BLE001
            if _is_timeout_expired(e):
                return AdapterResult(
                    adapter_name=self.name,
                    target=target,
                    status=ToolStatus.TIMEOUT,
                    message_en=f"Tool timed out: {e}",
                    message_fa="اجرای ابزار از زمان مجاز گذشت (Timeout).",
                    duration_seconds=time.time() - start,
                )
            return AdapterResult(
                adapter_name=self.name,
                target=target,
                status=ToolStatus.ERROR,
                message_en=f"Adapter error: {type(e).__name__}: {e}",
                message_fa=f"خطا در اجرای آداپتر: {e}",
                duration_seconds=time.time() - start,
            )

    @abstractmethod
    def _run(self, target: str, manifest: ScopeManifest, **kwargs) -> AdapterResult:
        ...

    @staticmethod
    def run_subprocess(argv: list, timeout: int = 300):
        """The ONLY sanctioned way adapters shell out. Always a list
        (argv), never shell=True, never raw string concatenation.
        Returns a subprocess.CompletedProcess (imported lazily -- see
        module docstring)."""
        import subprocess  # lazy import, see module docstring

        enforce_prohibited_guard(" ".join(str(a) for a in argv))
        if not isinstance(argv, list) or not all(isinstance(a, str) for a in argv):
            raise ValueError("run_subprocess requires argv as list[str]")
        return subprocess.run(
            argv,
            shell=False,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
