"""CVE correlator: symptom keywords + software inventory -> candidate CVEs.

Real system: live retrieval against CVE feeds (CVEProject cvelistV5, OSV,
CISA KEV) with EPSS scores for exploit-likelihood prioritization.
Simulation: offline record set keeps demos deterministic while exercising
the same retrieve -> reason -> act path.

Security property: the model never invents patch targets. Concrete
component/version arguments are bound here from the verified feed, never
taken from model output.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field


@dataclass(frozen=True)
class CVERecord:
    cve_id: str
    component: str            # inventory/package name, e.g. "linux-kernel"
    summary: str
    keywords: tuple[str, ...] = ()   # symptom keywords matched against logs
    fixed_version: str = ""           # first version containing the fix
    priority: float = 0.0             # EPSS-like exploit likelihood


@dataclass
class CVECandidate:
    record: CVERecord
    installed_version: str
    match_reason: str

    @property
    def context_line(self) -> str:
        return (f"cve candidate: {self.record.cve_id} affects "
                f"{self.record.component} (installed {self.installed_version} "
                f"< fixed {self.record.fixed_version}, "
                f"exploit priority {self.record.priority:.2f})")


def _vt(version: str) -> tuple[int, ...]:
    return tuple(int(n) for n in re.findall(r"\d+", version)[:4])


DEFAULT_CVE_FEED: list[CVERecord] = [
    CVERecord(
        cve_id="CVE-2024-1086",
        component="linux-kernel",
        summary="nftables use-after-free in nft_verdict_init (local privilege escalation)",
        keywords=("nftables", "nft_verdict", "nft_set"),
        fixed_version="6.1.76",
        priority=0.97,
    ),
    CVERecord(
        cve_id="CVE-2024-6387",
        component="openssh",
        summary="OpenSSH signal handler race (regreSSHion), remote code execution",
        keywords=("sshd", "regresshion", "signal handler"),
        fixed_version="9.8p1",
        priority=0.85,
    ),
    CVERecord(
        cve_id="CVE-2021-3156",
        component="sudo",
        summary="sudo heap overflow in argument parsing (Baron Samedit)",
        keywords=("sudo", "heap overflow", "baron samedit"),
        fixed_version="1.9.5p2",
        priority=0.95,
    ),
]


class CVECorrelator:
    """Retrieval stand-in: candidates are facts from the feed, never model output."""

    def __init__(self, inventory: dict[str, str],
                 records: list[CVERecord] | None = None) -> None:
        self.inventory = inventory
        self.records = list(records) if records is not None else list(DEFAULT_CVE_FEED)

    def correlate(self, symptoms: str) -> list[CVECandidate]:
        """Exploit-prioritized candidate CVEs for the observed symptoms."""
        text = symptoms.lower()
        cands: list[CVECandidate] = []
        for rec in self.records:
            installed = self.inventory.get(rec.component)
            if not installed or _vt(installed) >= _vt(rec.fixed_version):
                continue                    # not installed / already patched
            hits = [k for k in rec.keywords if k in text]
            if not hits:
                continue
            cands.append(CVECandidate(
                record=rec,
                installed_version=installed,
                match_reason="symptom keywords: " + ", ".join(hits),
            ))
        cands.sort(key=lambda c: c.record.priority, reverse=True)
        return cands

    def apply_patch(self, component: str, version: str) -> None:
        self.inventory[component] = version
