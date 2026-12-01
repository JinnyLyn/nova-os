"""Episodic memory: incident ledger with case-based replay.

This is the OS AI's long-term memory. Every incident, its diagnosis, the
actions taken, and whether the system healed, is stored. Repeat faults
replay from memory instantly - the LLM is a fallback, not the hot path.
"""
from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from .model import RepairAction


@dataclass
class Case:
    id: str
    fingerprint: str
    summary: str
    actions: list[dict]
    outcome: str = "open"  # open | healed | failed
    hits: int = 0

    @property
    def healed(self) -> bool:
        return self.outcome == "healed"


class Memory:
    def __init__(self, path: str | Path | None = None):
        self.cases: dict[str, Case] = {}
        self._by_fingerprint: dict[str, list[str]] = {}
        self._seq = 0
        self.path = Path(path) if path else None
        if self.path and self.path.exists():
            self._load(self.path)

    def record(self, fingerprint: str, summary: str,
               actions: list[RepairAction]) -> Case:
        self._seq += 1
        case = Case(id=f"case-{self._seq:04d}", fingerprint=fingerprint,
                    summary=summary, actions=[asdict(a) for a in actions])
        self.cases[case.id] = case
        self._by_fingerprint.setdefault(fingerprint, []).append(case.id)
        self._save()
        return case

    def lookup(self, fingerprint: str) -> Case | None:
        ids = self._by_fingerprint.get(fingerprint) or []
        for cid in reversed(ids):  # newest healed case wins
            c = self.cases[cid]
            if c.healed:
                c.hits += 1
                self._save()
                return c
        return None

    def replay_actions(self, case: Case) -> list[RepairAction]:
        return [RepairAction(**a) for a in case.actions]

    def mark(self, case_id: str, outcome: str) -> None:
        self.cases[case_id].outcome = outcome
        self._save()

    def stats(self) -> dict[str, Any]:
        return {"cases": len(self.cases),
                "healed": sum(1 for c in self.cases.values() if c.healed),
                "failed": sum(1 for c in self.cases.values() if c.outcome == "failed")}

    def _save(self) -> None:
        if not self.path:
            return
        self.path.parent.mkdir(parents=True, exist_ok=True)
        payload = {cid: asdict(c) for cid, c in self.cases.items()}
        self.path.write_text(json.dumps(payload, indent=2))

    def _load(self, path: Path) -> None:
        payload = json.loads(path.read_text())
        for cid, d in payload.items():
            self.cases[cid] = Case(**d)
            self._by_fingerprint.setdefault(d["fingerprint"], []).append(cid)
            n = int(cid.split("-")[1])
            self._seq = max(self._seq, n)
