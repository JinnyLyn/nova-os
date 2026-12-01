"""NOVAKernel - the self-healing OS orchestrator.

Wires: kernel event bus -> HAL/driver store -> Sentinel (log watcher)
-> Memory (case replay) -> Planner (LLM fallback) -> Policy (guardrails)
-> Executor (snapshot-first actions). Zero user interaction end-to-end.

Security path: security_alert incidents additionally correlate symptoms
against the CVE feed; action arguments are bound from verified sources
(IPs from the log record, patch targets from the feed), never from model
free text. Incidents that cannot be safely auto-fixed escalate to the
user (graduated autonomy) instead of guessing.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .cve import DEFAULT_CVE_FEED, CVECorrelator, CVERecord
from .drivers import DriverRegistry
from .executor import ActionResult, Executor
from .hal import HAL
from .kernel import Event, Kernel
from .logs import Incident, Sentinel
from .memory import Memory
from .model import Model, RepairAction
from .planner import Planner
from .policy import PolicyEngine

_IP_RE = re.compile(
    r"\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}"
    r"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b")


@dataclass
class IncidentReport:
    incident: Incident
    source: str | None = None       # "memory" | "model" | None
    actions: list[ActionResult] = field(default_factory=list)
    healed: bool = False
    notes: list[str] = field(default_factory=list)

    @property
    def trace(self) -> str:
        lines = [f"incident {self.incident.id} [{self.incident.kind}] "
                 f"fingerprint={self.incident.fingerprint} source={self.source or 'none'}"]
        for ar in self.actions:
            lines.append(f"  - {ar.action.kind} -> {'ok' if ar.ok else 'FAIL'} | {ar.detail}")
        for n in self.notes:
            lines.append(f"  * {n}")
        lines.append(f"  healed={self.healed}")
        return "\n".join(lines)


class NOVAKernel:
    def __init__(self, memory_path: str | Path | None = None,
                 packages: dict[str, str] | None = None,
                 cve_records: list[CVERecord] | None = None):
        self.kernel = Kernel()
        self.hal = HAL()
        self.drivers = DriverRegistry()
        self.memory = Memory(memory_path)
        self.model = Model()
        self.planner = Planner(self.model, self.memory)
        self.policy = PolicyEngine()
        # Simulated software inventory (dpkg/rpmdb stand-in).
        self.packages = packages if packages is not None else {
            "linux-kernel": "6.1.0", "openssh": "9.2p1", "sudo": "1.8.31",
        }
        # CVE feed retrieval: OSV/KEV/EPSS stand-in, offline records.
        self.cve = CVECorrelator(self.packages,
                                 cve_records if cve_records is not None
                                 else DEFAULT_CVE_FEED)
        self.executor = Executor(self.kernel, self.hal, self.drivers,
                                 packages=self.packages)
        self.sentinel = Sentinel(self.kernel, self._handle)
        self.reports: list[IncidentReport] = []
        self.notes: list[str] = []
        self._booted = False

        self.kernel.subscribe("device_add", self._on_device_add)

    # ---- boot ----------------------------------------------------------
    def boot(self) -> None:
        """Cold boot: bind drivers for every pre-existing device, AI-style."""
        self._booted = True
        for dev in list(self.hal.devices.values()):
            if dev.driver:
                continue
            rec = self.drivers.resolve(dev.modalias)
            if rec:
                self.executor.run(RepairAction(kind="load_driver",
                                               params={"driver": rec.name,
                                                       "device": dev.key}))
            else:
                self.notes.append(self._resolve_unknown(dev))
        self.notes.append(f"boot complete: {len(self.hal.devices)} devices, "
                          f"{len(self.hal.operational())} operational")

    # ---- device hotplug -------------------------------------------------
    def plug_in(self, key: str, modalias: str, *, vendor: str = "",
                product: str = "", devclass: str = "", sysfs_path: str = "") -> str:
        """User plugs hardware in. Returns final device status, no questions asked."""
        self.hal.attach(key, modalias, vendor=vendor, product=product,
                        devclass=devclass, sysfs_path=sysfs_path)
        self.kernel.device_add(key)
        return self.hal.get(key).status

    def _on_device_add(self, event: Event) -> None:
        dev = self.hal.get(event.payload.get("device", ""))
        if dev is None or dev.driver:
            return
        rec = self.drivers.resolve(dev.modalias)
        if rec and rec.name not in self.hal.blacklisted:
            # Fast path: known device -> install newest matching driver.
            ar = self.executor.run(RepairAction(kind="load_driver",
                                                params={"driver": rec.name,
                                                        "device": dev.key}))
            self.notes.append(f"hotplug {dev.key}: auto-installed {rec.name} v{rec.version}"
                              f" -> {'ok' if ar.ok else 'FAIL'}")
            if not ar.ok:
                self._handle(self.sentinel.flag_unbound(dev.key, dev.modalias))
            return
        # Slow path: no driver in store -> the AI searches and binds.
        note = self._resolve_unknown(dev)
        self.notes.append(f"hotplug {dev.key}: {note}")

    def _resolve_unknown(self, dev) -> str:
        """The AI 'searches for the latest driver' and installs it."""
        inc = self.sentinel.flag_unbound(dev.key, dev.modalias)
        report = self._run_incident(inc)
        return f"auto-bound generic driver -> {'ok' if report.healed else 'FAIL'}"

    # ---- self-repair -----------------------------------------------------
    def log(self, text: str) -> None:
        """Feed a dmesg/journal line; the Sentinel may trigger a repair."""
        self.kernel.log("kernel", "error", text)

    def _handle(self, incident: Incident) -> None:
        self._run_incident(incident)

    def _run_incident(self, incident: Incident) -> IncidentReport:
        report = IncidentReport(incident=incident)
        candidates = []
        if incident.kind == "security_alert":
            # Security diagnosis reasons over the CURRENT event + verified
            # CVE data only. A rolling dmesg window would let one attack's
            # lines contaminate the next incident's diagnosis.
            candidates = self.cve.correlate(incident.summary)
            context_text = incident.summary
            for c in candidates:
                line = f"{c.context_line} ({c.match_reason})"
                incident.context.append(line)
                context_text += "\n" + line
        else:
            context_text = incident.context_text
        plan = self.planner.plan(incident.fingerprint, context_text)
        if plan is None:
            report.notes.append("planner produced no actions - logged only")
            self.reports.append(report)
            return report
        report.source = plan.source
        self._bind_action_args(plan, incident, candidates)
        decision = self.policy.review(plan.proposal, snapshots_available=True)
        for a, reason in decision.rejected:
            report.notes.append(f"policy veto: {a.kind} ({reason})")
        for a in decision.approved:
            if incident.device_key and a.kind in ("load_driver", "bind_generic"):
                a.params.setdefault("device", incident.device_key)
            report.actions.append(self.executor.run(a))
        if incident.kind == "security_alert" and not decision.approved:
            # Graduated autonomy: nothing safe was approved, so escalate
            # instead of guessing. Escalation is OS logic, not model output.
            alert = RepairAction(kind="alert_user",
                                 params={"message": incident.summary},
                                 confidence=1.0,
                                 rationale="no safe action approved - notify the user")
            report.actions.append(self.executor.run(alert))
            report.notes.append("escalated to user: no safe auto-fix existed")
        fixed = [r for r in report.actions if r.action.kind != "alert_user"]
        report.healed = bool(fixed) and all(r.ok for r in fixed)
        case = self.memory.record(incident.fingerprint, incident.summary,
                                  plan.proposal.actions)
        self.memory.mark(case.id, "healed" if report.healed else "failed")
        report.notes.append(f"memory: {case.id} marked "
                            f"{'healed' if report.healed else 'failed'}")
        self.reports.append(report)
        return report

    # ---- security helpers -------------------------------------------------
    def _bind_action_args(self, plan, incident: Incident, candidates) -> None:
        """Bind concrete action arguments from verified sources.

        The model proposes intent ("block the attacker", "patch the affected
        component"); the OS fills in facts: IPs come from the triggering log
        record, patch targets from the CVE feed. Model free text can never
        name a victim or a patch target.
        """
        top = candidates[0] if candidates else None
        ip = self._extract_ip(incident.summary)
        for a in plan.proposal.actions:
            if a.kind == "block_ip":
                # Always rebind to the CURRENT incident's source address:
                # memory replays would otherwise block the previous attacker.
                if ip:
                    a.params["ip"] = ip
            if a.kind == "patch_package" and a.params.get("component") == "auto":
                if top is None:
                    a.confidence = 0.0
                    a.rationale += " [no verified CVE candidate - demoted]"
                else:
                    a.params.update(component=top.record.component,
                                    version=top.record.fixed_version,
                                    cve=top.record.cve_id)

    @staticmethod
    def _extract_ip(text: str) -> str | None:
        m = _IP_RE.search(text)
        return m.group(0) if m else None

    # ---- observability -----------------------------------------------------
    def stats(self) -> dict[str, Any]:
        return {
            "devices": len(self.hal.devices),
            "operational": len(self.hal.operational()),
            "incidents": len(self.reports),
            "healed_incidents": sum(1 for r in self.reports if r.healed),
            "llm_calls": self.planner.llm_calls,
            "snapshots": len(self.executor.snapshots),
            "blocked_ips": sorted(self.hal.firewall),
            "user_alerts": list(self.executor.alerts),
            "memory": self.memory.stats(),
        }
