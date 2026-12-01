"""Simulated Linux kernel: event bus + eBPF-style tracepoints."""

from __future__ import annotations

import itertools
import time
from dataclasses import dataclass, field
from typing import Callable

_counter = itertools.count(1)


@dataclass
class Event:
    """Normalized kernel-space signal (udev uevent / kmsg line / eBPF sample)."""

    kind: str  # "device_add" | "device_remove" | "log" | "anomaly"
    source: str
    severity: str = "info"  # info | warn | error | crit
    payload: dict = field(default_factory=dict)
    ts: float = field(default_factory=time.time)
    event_id: int = field(default_factory=lambda: next(_counter))

    def summary(self) -> str:
        return f"[{self.severity:>5}] {self.kind} from {self.source}: {self.payload}"


class Kernel:
    """Stock kernel stand-in: producers emit, subscribers (Sentinel) consume."""

    def __init__(self) -> None:
        # topic ("device_add" | "log" | ... | "*" wildcard) -> handlers
        self.subscribers: dict[str, list[Callable[[Event], None]]] = {}
        self.dmesg: list[Event] = []

    def subscribe(self, kind: str, handler: Callable[[Event], None]) -> None:
        self.subscribers.setdefault(kind, []).append(handler)

    def emit(self, event: Event) -> None:
        self.dmesg.append(event)
        for handler in self.subscribers.get(event.kind, []) + self.subscribers.get("*", []):
            handler(event)

    # --- tracepoint-style producers -------------------------------------

    def device_add(self, key: str) -> Event:
        ev = Event(kind="device_add", source="udev", payload={"device": key})
        self.emit(ev)
        return ev

    def log(self, source: str, severity: str, message: str, **extra) -> Event:
        ev = Event(kind="log", source=source, severity=severity,
                   payload={"message": message, **extra})
        self.emit(ev)
        return ev
