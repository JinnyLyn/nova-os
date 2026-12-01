"""Policy engine: LLM output is a proposal, never an action.

Deterministic guardrails decide what may execute: risk caps, allow-lists,
snapshot requirement, rate limiting. This is the layer that makes an
LLM-driven OS safe enough to run unattended.
"""

from __future__ import annotations

from dataclasses import dataclass

from nova_os.model import Proposal, RepairAction

ALLOWED_KINDS = {"load_driver", "bind_generic", "blacklist_driver", "rollback_snapshot",
                 "restart_unit", "thermal_throttle", "block_ip", "patch_package"}
MIN_CONFIDENCE = 0.5
# Security actions can deny service or change trusted code, so they face a
# stricter bar than ordinary repairs.
SECURITY_KINDS = {"block_ip", "patch_package"}
MIN_CONFIDENCE_SECURITY = 0.65
MAX_ACTIONS_PER_INCIDENT = 3
BOOT_ACTION_BUDGET = 20


@dataclass
class Decision:
    approved: list[RepairAction]
    rejected: list[tuple[RepairAction, str]]


class PolicyEngine:
    def __init__(self) -> None:
        self.actions_this_boot = 0

    def review(self, proposal: Proposal, *, snapshots_available: bool) -> Decision:
        approved: list[RepairAction] = []
        rejected: list[tuple[RepairAction, str]] = []
        for a in proposal.actions:
            if a.kind not in ALLOWED_KINDS:
                rejected.append((a, f"kind '{a.kind}' not in allow-list"))
                continue
            if a.kind in SECURITY_KINDS and a.confidence < MIN_CONFIDENCE_SECURITY:
                rejected.append((a, f"security action confidence {a.confidence:.2f} "
                                   f"< {MIN_CONFIDENCE_SECURITY}"))
                continue
            if a.confidence < MIN_CONFIDENCE:
                rejected.append((a, f"confidence {a.confidence:.2f} < {MIN_CONFIDENCE}"))
                continue
            if a.kind == "rollback_snapshot" and not snapshots_available:
                rejected.append((a, "no snapshot available - refusing blind rollback"))
                continue
            if len(approved) >= MAX_ACTIONS_PER_INCIDENT:
                rejected.append((a, "max actions per incident reached"))
                continue
            if self.actions_this_boot >= BOOT_ACTION_BUDGET:
                rejected.append((a, "boot action budget exhausted -> enter safe mode"))
                continue
            approved.append(a)
            self.actions_this_boot += 1
        return Decision(approved=approved, rejected=rejected)
