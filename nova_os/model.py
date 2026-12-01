"""LLM stub standing in for the on-device model (Qwen/Llama class).

Real system: model sees incident context + tool schema, emits structured JSON.
Simulation: deterministic rule table keyed on incident patterns, so demos are
reproducible while exercising the same propose -> decide -> act path.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field, replace


@dataclass
class RepairAction:
    kind: str  # load_driver | bind_generic | blacklist_driver | rollback_snapshot | restart_unit | thermal_throttle | block_ip | patch_package | alert_user
    params: dict = field(default_factory=dict)
    confidence: float = 0.0
    rationale: str = ""


@dataclass
class Proposal:
    actions: list[RepairAction]
    model: str = "nova-qwen-8b-local"


# Pattern -> repair plan (the "knowledge" of the stub model)
MODEL_RULES: list[tuple[str, list[RepairAction]]] = [
    (r"unbound:", [
        RepairAction("bind_generic", {}, 0.75,
                     "no registry driver for this modalias - generic fallback bind so the device reaches a usable state"),
    ]),
    (r"failed to enable link training", [
        RepairAction("restart_unit", {"unit": "display-link-retrain@.service"}, 0.78,
                     "transient eDP link-train failure usually clears after a display pipeline reset"),
    ]),
    (r"failed to probe", [
        RepairAction("load_driver", {"force": True}, 0.86,
                     "probe failure usually means driver not auto-loaded; force-load newest matched version"),
    ]),
    (r"gpu hang|gpu reset", [
        RepairAction("restart_unit", {"unit": "gpu-reset@.service"}, 0.71,
                     "hang recovered via reset; restart helper unit to restore pipeline"),
        RepairAction("thermal_throttle", {"cap_mhz": 1400}, 0.4,
                     "secondary: cap clocks if hangs recur"),
    ]),
    (r"failed to mount|unable to mount", [
        RepairAction("rollback_snapshot", {"dataset": "@", "snapshot": "auto-latest"}, 0.9,
                     "mount failure after update -> roll root to last good snapshot"),
    ]),
    (r"call trace|bug:.*warning", [
        RepairAction("blacklist_driver", {"autodetect": True}, 0.66,
                     "trace implicates loaded module; blacklist + rollback to previous known-good"),
        RepairAction("rollback_snapshot", {"dataset": "@", "snapshot": "auto-latest"}, 0.6,
                     "revert to pre-regression state"),
    ]),
    (r"oom (?:killed|constraint)", [
        RepairAction("restart_unit", {"unit": "memory-pressure-relief.target"}, 0.55,
                     "restart pressure-relief target; consider zswap policy next boot"),
    ]),
    (r"temperature above threshold", [
        RepairAction("thermal_throttle", {"cap_mhz": 800}, 0.8,
                     "over-temp: cap CPU clocks until temps normalize"),
    ]),
    # Security rules: proposed intent only. Concrete arguments (IP, component,
    # version, CVE id) are bound by the OS from verified sources, never from
    # model free text - the model cannot invent a patch target or a victim.
    (r"failed password for", [
        RepairAction("block_ip", {"ip": "auto"}, 0.82,
                     "brute-force authentication attack: block source at the firewall"),
    ]),
    (r"syn flooding", [
        RepairAction("block_ip", {"ip": "auto"}, 0.85,
                     "SYN flood from a single source: drop rule at the firewall"),
    ]),
    (r"cve candidate:", [
        RepairAction("patch_package", {"component": "auto"}, 0.85,
                     "symptoms correlate with a known CVE: patch the affected component"),
    ]),
]


class Model:
    def __init__(self) -> None:
        self.calls: list[dict] = []

    def propose(self, fingerprint: str, context_text: str) -> Proposal:
        """Simulate one inference call. Input = incident fingerprint + dmesg context."""
        user_prompt = f"{fingerprint}\n{context_text}"
        self.calls.append({"input": user_prompt})
        actions: list[RepairAction] = []
        blob = (fingerprint + " " + context_text).lower()
        for pattern, acts in MODEL_RULES:
            if re.search(pattern, blob):
                # Fresh copies: rule objects are shared module state, binding
                # must never mutate the rule table itself.
                actions.extend(replace(act, params=dict(act.params)) for act in acts)
        if not actions:
            actions = [RepairAction("rollback_snapshot", {"dataset": "@", "snapshot": "auto-latest"},
                                    0.3, "unknown fault -> conservative rollback")]
        # Real model emits structured JSON; serialize like the real thing
        _ = json.dumps([vars(a) for a in actions], default=str)
        return Proposal(actions=actions)
