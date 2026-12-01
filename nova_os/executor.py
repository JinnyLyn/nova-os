"""Action executor: applies approved actions against simulated kernel/HAL.

Every mutating action takes a btrfs snapshot first (pre-action), so any
repair is reversible. Results are emitted back onto the event bus as logs.
"""

from __future__ import annotations

from dataclasses import dataclass

from nova_os.drivers import DriverRegistry
from nova_os.hal import HAL
from nova_os.kernel import Kernel
from nova_os.model import RepairAction


@dataclass
class ActionResult:
    ok: bool
    action: RepairAction
    detail: str = ""


class Executor:
    def __init__(self, kernel: Kernel, hal: HAL, drivers: DriverRegistry,
                 packages: dict[str, str] | None = None) -> None:
        self.kernel = kernel
        self.hal = hal
        self.drivers = drivers
        self.packages = packages if packages is not None else {}  # software inventory
        self.alerts: list[str] = []          # escalations shown to the user
        self.snapshots: list[str] = []
        self._snap_seq = 0

    def snapshot(self, label: str) -> str:
        self._snap_seq += 1
        name = f"snapshot-{self._snap_seq:03d}-{label}"
        self.snapshots.append(name)
        self.kernel.log("nova-init", "info", "snapshot created " + name)
        return name

    @property
    def latest_snapshot(self) -> str | None:
        return self.snapshots[-1] if self.snapshots else None

    def run(self, action: RepairAction) -> ActionResult:
        handler = getattr(self, "do_" + action.kind, None)
        if handler is None:
            self.kernel.log("nova-exec", "error", f"unknown action kind {action.kind!r}")
            return ActionResult(False, action, detail="unknown kind")
        ok = handler(action)
        status = "ok" if ok else "failed"
        self.kernel.log("nova-exec", "info" if ok else "error",
                        f"{action.kind} {status} :: {action.rationale}")
        return ActionResult(ok, action, detail=status)

    def _target_device(self, a: RepairAction):
        """Explicit target from params, else the first non-operational device."""
        key = a.params.get("device")
        if key:
            return self.hal.get(key)
        return next((d for d in self.hal.devices.values() if not d.operational), None)

    def do_load_driver(self, a: RepairAction) -> bool:
        target = self._target_device(a)
        if target is None:
            return False
        rec = self.drivers.resolve(target.modalias)
        if rec is None:
            self.kernel.log("nova-exec", "warn", f"no driver found for {target.modalias}")
            return False
        self.snapshot(f"pre-load-{target.key}")
        self.hal.bound_drivers.add(rec.name)   # "modprobe": module enters the kernel
        return self.hal.bind(target.key, rec.name)

    def do_bind_generic(self, a: RepairAction) -> bool:
        target = self._target_device(a)
        if target is None:
            return False
        self.snapshot(f"pre-generic-{target.key}")
        return self.hal.bind_generic(target.key)

    def do_blacklist_driver(self, a: RepairAction) -> bool:
        mod = a.params.get("module") or self._guess_module_from_trace()
        if not mod:
            return False
        self.snapshot("pre-blacklist")
        self.hal.blacklist(mod)
        return True

    def _guess_module_from_trace(self) -> str | None:
        for ev in reversed(self.kernel.dmesg):
            msg = ev.payload.get("message", "")
            if "call trace" in msg.lower() or "bug:" in msg.lower():
                # trace lines in the sim carry the module name
                for tok in msg.replace(",", " ").split():
                    if tok.endswith("_mod") or tok in {"nouveau", "i915", "amdgpu", "rtlwifi"}:
                        return tok
        return None

    def do_rollback_snapshot(self, a: RepairAction) -> bool:
        snap = a.params.get("snapshot")
        if snap == "auto-latest":
            snap = self.latest_snapshot
        if not snap or snap not in self.snapshots:
            return False
        self.kernel.log("nova-init", "warn", f"rolled root to {snap}")
        return True

    def do_restart_unit(self, a: RepairAction) -> bool:
        unit = a.params.get("unit", "")
        if not unit:
            return False
        self.kernel.log("systemd", "info", f"restart queued for {unit}")
        return True

    def do_thermal_throttle(self, a: RepairAction) -> bool:
        cap = int(a.params.get("cap_mhz", 0))
        if cap <= 0:
            return False
        self.kernel.log("kernel", "warn", f"cpufreq: clocks capped to {cap} MHz")
        return True

    def do_block_ip(self, a: RepairAction) -> bool:
        ip = a.params.get("ip")
        if not ip or ip == "auto":
            return False
        self.snapshot(f"pre-block-{ip.replace('.', '-')}")
        self.hal.block_ip(ip)
        self.kernel.log("nftables", "warn", f"drop rule added for source {ip}")
        return True

    def do_patch_package(self, a: RepairAction) -> bool:
        component = a.params.get("component")
        version = a.params.get("version")
        if not component or not version or component not in self.packages:
            return False
        snap = self.snapshot(f"pre-patch-{component}")
        self.packages[component] = version
        self.kernel.log("nova-sec", "info",
                        f"patched {component} to {version} "
                        f"(fixes {a.params.get('cve', 'unknown')}), rollback point {snap}")
        return True

    def do_alert_user(self, a: RepairAction) -> bool:
        msg = a.params.get("message", "")
        self.alerts.append(msg)
        self.kernel.log("nova-sec", "warn", f"USER ALERT: {msg}")
        return True
