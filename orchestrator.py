"""
orchestrator.py

Four-gate execution-oriented assessment flow:

  Gate 1 -- Scope approval: the user must explicitly approve the Scope
            Manifest (ownership/authorization attestation + target list)
            before anything runs.
  Gate 2 -- Plan approval: the user is shown exactly which adapters will
            run against which targets, and must approve the plan.
  Gate 3 -- Sensitive-action approval: reserved for any future
            state-changing/high-impact action. All adapters wired in this
            build are read-only/non-destructive, so Gate 3 is a no-op
            pass-through today -- but the check point exists and MUST be
            consulted before any action tagged `sensitive=True` is ever
            added, per the Autonomy rule.
  Gate 4 -- Report approval / sign-off before the report is finalized.

Autonomy rule: once Gate 1 and Gate 2 are approved (interactively, or via
--approve-all-nonsensitive passed knowingly by the user on their own
machine), the orchestrator runs ALL applicable/available adapters against
ALL in-scope assets automatically, without re-prompting per individual
check -- it only pauses again for a Gate-3 sensitive action (none exist in
this build) or for Gate 4 at the end.
"""
from __future__ import annotations

import datetime as _dt
import json
from pathlib import Path

from agents.api_security_agent import assess_not_applicable, has_api_asset_target
from models import AdapterResult, ToolStatus
from scope import ScopeManifest
from tool_broker import ToolBroker, adapters_for_asset_type


class Gate:
    SCOPE = "gate1_scope"
    PLAN = "gate2_plan"
    SENSITIVE_ACTION = "gate3_sensitive_action"
    REPORT = "gate4_report"


def build_plan(manifest: ScopeManifest) -> list:
    """Return the list of (adapter_name, target, asset_type) tuples that
    would run against the approved scope -- shown to the user at Gate 2."""
    plan = []
    for t in manifest.targets:
        for adapter in adapters_for_asset_type(t.asset_type):
            plan.append({"adapter": adapter.name, "target": t.identifier, "asset_type": t.asset_type})
    return plan


def render_plan_text(plan: list) -> str:
    lines = ["Planned actions / اقدامات برنامه‌ریزی‌شده:", ""]
    for i, item in enumerate(plan, 1):
        lines.append(f"  {i:>2}. [{item['asset_type']}] {item['adapter']}  ->  {item['target']}")
    lines.append("")
    lines.append(f"Total: {len(plan)} adapter runs across {len(set(p['target'] for p in plan))} target(s).")
    return "\n".join(lines)


class Orchestrator:
    def __init__(self, manifest: ScopeManifest, approve_all_nonsensitive: bool = False):
        self.manifest = manifest
        self.approve_all_nonsensitive = approve_all_nonsensitive
        self.broker = ToolBroker(manifest)
        self.results: list = []

    def gate1_scope_approved(self) -> bool:
        return bool(self.manifest and self.manifest.approved)

    def gate2_confirm_plan(self, prompt_fn=input) -> bool:
        plan = build_plan(self.manifest)
        print(render_plan_text(plan))
        if self.approve_all_nonsensitive:
            print("[Gate 2] --approve-all-nonsensitive set: plan auto-approved "
                  "(all actions in this plan are non-destructive/read-only).")
            return True
        answer = prompt_fn("Approve this plan and execute all actions now? [yes/no]: ")
        return answer.strip().lower() in ("y", "yes")

    def gate3_sensitive_action_check(self, action_name: str, prompt_fn=input) -> bool:
        """No adapter registered in this build is sensitive/state-changing.
        This remains as the enforcement point: if a future adapter sets
        `sensitive = True`, it MUST call this and get an explicit human
        'yes' even when --approve-all-nonsensitive was passed."""
        if self.approve_all_nonsensitive:
            # approve-all-nonsensitive explicitly does NOT cover sensitive
            # actions -- Gate 3 always re-prompts for those, by design.
            pass
        answer = prompt_fn(f"[Gate 3 - SENSITIVE ACTION] '{action_name}' is state-changing/high-impact. "
                            f"Approve explicitly? [yes/no]: ")
        return answer.strip().lower() in ("y", "yes")

    def run_all(self, **kwargs) -> list:
        """Autonomy rule: run every applicable adapter against every
        in-scope target, in sequence, without per-check re-prompting.
        Extra kwargs (e.g. nvd_lookup=True to opt into the real,
        optional NVD API correlation lookup) are forwarded to every
        adapter dispatch; adapters that do not recognize a given kwarg
        simply ignore it (**kwargs on every _run signature)."""
        self.results = []
        for target in self.manifest.targets:
            for adapter in adapters_for_asset_type(target.asset_type):
                if getattr(adapter, "sensitive", False):
                    approved = self.gate3_sensitive_action_check(f"{adapter.name} -> {target.identifier}")
                    if not approved:
                        self.results.append(
                            AdapterResult(
                                adapter_name=adapter.name, target=target.identifier,
                                status=ToolStatus.BLOCKED_PROHIBITED,
                                message_en="Sensitive action rejected at Gate 3 by user.",
                                message_fa="اقدام حساس در گیت ۳ توسط کاربر رد شد.",
                            )
                        )
                        continue
                result = self.broker.dispatch(adapter, target.identifier, **kwargs)
                self.results.append(result)
        # API security is a per-asset-type domain like the others, but
        # when the Scope Manifest declares NO api_asset target at all the
        # loop above never iterates it -- report that fact honestly as
        # NOT_APPLICABLE instead of silently omitting the domain from
        # the report (same honesty principle as every other status).
        if not has_api_asset_target(self.manifest):
            self.results.append(assess_not_applicable(self.manifest))
        return self.results

    def save_run(self, path: str | Path) -> None:
        payload = {
            "ran_at": _dt.datetime.utcnow().isoformat() + "Z",
            "manifest": self.manifest.to_dict(),
            "results": [r.to_dict() for r in self.results],
        }
        Path(path).write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")

    @staticmethod
    def load_run(path: str | Path) -> dict:
        return json.loads(Path(path).read_text(encoding="utf-8"))
