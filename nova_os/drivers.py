"""Driver registry + resolver: modalias -> best-known driver version."""

from __future__ import annotations

import fnmatch
from dataclasses import dataclass


@dataclass
class DriverRecord:
    name: str
    version: str
    provides: str  # modalias pattern this driver binds
    source: str  # "in-tree" | "ubuntu-repo" | "vendor-ppa" | "firmware"
    signature_ok: bool = True
    notes: str = ""


class DriverRegistry:
    """Stand-in for depmod tables + package-manager metadata."""

    def __init__(self) -> None:
        self.records: list[DriverRecord] = []

    def add(self, rec: DriverRecord) -> None:
        self.records.append(rec)

    @staticmethod
    def modalias_matches(pattern: str, modalias: str) -> bool:
        """Linux depmod semantics: the driver alias is a prefix(-glob) of
        the device modalias; glob characters are honored when present."""
        if "*" in pattern:
            return fnmatch.fnmatch(modalias.upper(), pattern.upper())
        return modalias.upper().startswith(pattern.upper())

    def resolve(self, modalias: str) -> DriverRecord | None:
        """Latest version among drivers binding this modalias (newest wins)."""
        candidates = [r for r in self.records
                      if self.modalias_matches(r.provides, modalias)]
        if not candidates:
            return None
        return max(candidates, key=lambda r: tuple(int(x) for x in r.version.split(".")))
