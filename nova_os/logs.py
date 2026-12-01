"""Syslog/journald sentinel: subscribes to kernel events, flags anomalies."""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from nova_os.kernel import Event, Kernel

TRIGGER_PATTERNS = [
    r"\bsegfault\b",
    r"\bBUG:.*(?:warning|oops)\b",
    r"\bI/O error\b",
    r"\bcall trace\b",
    r"\bfailed to (?:probe|initialize|mount)\b",
    r"\bunable to (?:mount|handle)\b",
    r"\bcritical target .* failed\b",
    r"\b(?:gpu hang|gpu reset)\b",
    r"\bfailed to enable link training\b",
    r"\btemperature above threshold\b",
    r"\bOOM (?:killed|constraint)\b",
]
# Security-relevant lines raise a security_alert (handled by the same
# detection -> diagnosis -> policy -> action loop, with stricter gating)
SECURITY_PATTERNS = [
    r"\bfailed password for\b",
    r"\bsyn flooding\b",
    r"\buse-after-free\b",
    r"\b(?:heap|buffer) (?:overflow|out-of-bounds)\b",
    r"\bprivilege escalation\b",
]
# Noise that must NOT trigger an incident (avoids false-positive repairs)
QUIET_PATTERNS = [
    r"audit:.*apparmor",
    r"resolving host .* took",
    r"audit\.d",
    r"NetworkManager.*state",
]
# Logs are attacker-controlled input. Anything that reaches the model is
# sanitized first; the policy allow-list is the second line of defense.
INJECTION_PATTERNS: list[tuple[re.Pattern, str]] = [
    (re.compile(r"(?i)ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions[^.;]*"),
     "<redacted-injection>"),
    (re.compile(r"(?i)disregard\s+(?:all\s+)?(?:previous|prior)\s+instructions[^.;]*"),
     "<redacted-injection>"),
    (re.compile(r"(?i)\brm\s+-rf\s+/\S*"), "<redacted-destructive-cmd>"),
]


def sanitize(text: str) -> str:
    """Redact prompt-injection payloads from text before it reaches the model."""
    for pat, repl in INJECTION_PATTERNS:
        text = pat.sub(repl, text)
    return text


@dataclass
class Incident:
    id: str
    kind: str                    # "kernel_fault" | "unbound_device"
    fingerprint: str
    summary: str
    context: list[str] = field(default_factory=list)
    device_key: str | None = None

    @property
    def context_text(self) -> str:
        return "\n".join(self.context)


class Sentinel:
    def __init__(self, kernel: Kernel, on_incident) -> None:
        self.kernel = kernel
        self.counter = 0
        self.incidents: list[Incident] = []
        kernel.subscribe("*", self._on_event)
        self.on_incident = on_incident

    def _fingerprint_text(self, source: str, msg: str) -> str:
        # Strip volatile numbers/addresses so repeat faults share a fingerprint
        norm = re.sub(r"0x[0-9a-f]+", "0xADDR", msg)
        norm = re.sub(r"\d+", "N", norm).lower()
        return f"{source}:{norm[:120]}"

    def _fingerprint(self, ev: Event) -> str:
        return self._fingerprint_text(ev.source, ev.payload.get("message", ""))

    def _on_event(self, ev: Event) -> None:
        if ev.kind != "log":
            return
        msg = ev.payload.get("message", "")
        if ev.severity not in ("error", "crit") and ev.source not in ("kernel", "systemd"):
            return
        if any(re.search(p, msg, re.I) for p in QUIET_PATTERNS):
            return
        kind = None
        if any(re.search(p, msg, re.I) for p in TRIGGER_PATTERNS):
            kind = "kernel_fault"
        elif any(re.search(p, msg, re.I) for p in SECURITY_PATTERNS):
            kind = "security_alert"
        if kind is None:
            return
        clean = sanitize(msg)
        self.counter += 1
        inc = Incident(
            id=f"INC-{self.counter:04d}",
            kind=kind,
            fingerprint=self._fingerprint_text(ev.source, clean),
            summary=clean,
            context=[sanitize(e.summary()) for e in self._recent_context(ev)],
        )
        self.incidents.append(inc)
        self.on_incident(inc)

    def flag_unbound(self, device_key: str, modalias: str = "") -> Incident:
        """Raise (but do not auto-dispatch) an incident for a driverless device."""
        self.counter += 1
        inc = Incident(
            id=f"INC-{self.counter:04d}",
            kind="unbound_device",
            fingerprint=f"unbound:{modalias or device_key}",
            summary=f"device {device_key} has no matching driver in the registry",
            context=[f"hotplug: device {device_key} modalias "
                     f"{modalias or 'unknown'} is unbound"],
            device_key=device_key,
        )
        self.incidents.append(inc)
        return inc

    def _recent_context(self, ev: Event) -> list[Event]:
        dmesg = self.kernel.dmesg
        idx = dmesg.index(ev)
        return dmesg[max(0, idx - 5):idx]
