"""
adapters/sbom_inventory_adapter.py

Basic license/SBOM-lite inventory step. This is INFORMATIONAL, not a
vulnerability scan by itself (that is dependency_cve_adapter.py) --
it simply parses requirements.txt / package.json for direct dependency
names+versions into a simple inventory table that appears in the
report. Pure stdlib (re/json), no installation required.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

from adapters.base import BaseAdapter
from models import AdapterResult, Finding, Severity, ToolStatus
from scope import ScopeManifest

_REQ_LINE_RE = re.compile(r"^\s*([A-Za-z0-9_.\-]+)\s*([=<>!~]=?\s*[^;#\s]+)?")


class SbomInventoryAdapter(BaseAdapter):
    name = "sbom_inventory"
    asset_type = "source_path"

    def is_available(self) -> bool:
        return True  # pure stdlib

    def install_hint(self) -> str:
        return "Built on the Python standard library -- no installation required."

    def _run(self, target: str, manifest: ScopeManifest, **kwargs) -> AdapterResult:
        root = Path(target)
        inventory = []

        req_file = root / "requirements.txt" if root.is_dir() else (root if root.name == "requirements.txt" else None)
        if req_file and req_file.exists():
            for line in req_file.read_text(encoding="utf-8", errors="replace").splitlines():
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                m = _REQ_LINE_RE.match(line)
                if m:
                    name = m.group(1)
                    version = (m.group(2) or "").strip()
                    inventory.append({"ecosystem": "python", "name": name, "version": version})

        pkg_json = root / "package.json" if root.is_dir() else None
        if pkg_json and pkg_json.exists():
            try:
                data = json.loads(pkg_json.read_text(encoding="utf-8", errors="replace"))
                for section in ("dependencies", "devDependencies"):
                    for name, version in (data.get(section) or {}).items():
                        inventory.append({"ecosystem": "npm", "name": name, "version": version})
            except json.JSONDecodeError:
                pass

        if not inventory:
            return AdapterResult(
                adapter_name=self.name, target=target, status=ToolStatus.NOT_ASSESSED,
                message_en="No requirements.txt or package.json found; dependency inventory NOT built.",
                message_fa="هیچ requirements.txt یا package.json یافت نشد؛ فهرست وابستگی‌ها ساخته نشد.",
            )

        table_rows = "\n".join(f"| {i['ecosystem']} | {i['name']} | {i['version'] or '(unpinned)'} |" for i in inventory)
        evidence = "| Ecosystem | Package | Version |\n|---|---|---|\n" + table_rows

        finding = Finding(
            title_en=f"Direct dependency inventory (SBOM-lite): {len(inventory)} package(s)",
            title_fa=f"فهرست وابستگی‌های مستقیم (SBOM سبک): {len(inventory)} بسته",
            description_en="Informational inventory of direct dependencies declared by the project's own "
                           "manifest file(s). This is NOT a vulnerability scan -- see dependency_cve_check for that.",
            description_fa="فهرست اطلاع‌رسانی وابستگی‌های مستقیم اعلام‌شده در فایل(های) مانیفست پروژه. این یک "
                           "اسکن آسیب‌پذیری نیست -- برای آن به dependency_cve_check مراجعه کنید.",
            severity=Severity.INFO,
            source_tool=self.name,
            target=target,
            evidence=evidence[:4000],
            recommendation_en="Keep this inventory current; cross-reference it manually against vendor advisories "
                               "if a live CVE scanner is unavailable.",
            recommendation_fa="این فهرست را به‌روز نگه دارید؛ در صورت عدم دسترسی به اسکنر CVE زنده، آن را به صورت "
                               "دستی با اطلاعیه‌های سازنده مطابقت دهید.",
        )
        return AdapterResult(
            adapter_name=self.name, target=target, status=ToolStatus.SUCCESS,
            findings=[finding],
            message_en=f"Built a direct-dependency inventory with {len(inventory)} package(s).",
            message_fa=f"فهرست وابستگی‌های مستقیم با {len(inventory)} بسته ساخته شد.",
        )
