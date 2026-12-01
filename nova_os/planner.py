"""Planner: case-based reasoning front-door + LLM back-door.

Zero-interaction policy: the planner NEVER asks the user anything. It
either dispatches a repair plan or records the incident for later.
"""
from __future__ import annotations

from dataclasses import dataclass

from .model import Model, Proposal
from .memory import Memory


@dataclass
class Plan:
    source: str  # "memory" (instant, no LLM) or "model" (LLM reasoning)
    proposal: Proposal
    reason: str
    case_id: str | None = None


class Planner:
    def __init__(self, model: Model, memory: Memory):
        self.model = model
        self.memory = memory
        self.llm_calls = 0

    def plan(self, fingerprint: str, context_text: str) -> Plan | None:
        # Fast path: a healed past incident replays without touching the LLM.
        case = self.memory.lookup(fingerprint)
        if case and case.healed:
            actions = self.memory.replay_actions(case)
            if actions:
                return Plan(source="memory",
                            proposal=Proposal(actions=actions),
                            reason=f"known incident - case {case.id} instant replay",
                            case_id=case.id)
        # Slow path: reason over the logs.
        self.llm_calls += 1
        proposal = self.model.propose(fingerprint, context_text)
        if not proposal.actions:
            return None
        return Plan(source="model", proposal=proposal,
                    reason="model reasoning over incident logs")
