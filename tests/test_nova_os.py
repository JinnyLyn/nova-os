"""End-to-end behavior tests for the NOVAKernel simulation."""
from nova_os import NOVAKernel, DriverRecord
from nova_os.drivers import DriverRegistry
from nova_os.model import Proposal, RepairAction
from nova_os.policy import PolicyEngine


def make_kernel(**kwargs) -> NOVAKernel:
    k = NOVAKernel(**kwargs)
    k.hal.attach("pci-gpu", "pci:v000010DEd00002715sv*sd*bc*sc*i*",
                 vendor="10de", product="2715")
    k.drivers.add(DriverRecord("nvidia", "535.129", "pci:v000010DEd00002715", "ubuntu-repo"))
    k.drivers.add(DriverRecord("nvidia", "550.90.07", "pci:v000010DEd00002715", "ubuntu-repo"))
    k.drivers.add(DriverRecord("nouveau", "1.0.4", "pci:v000010DEd00002715", "in-tree"))
    k.boot()
    return k


def test_boot_binds_newest_driver():
    k = make_kernel()
    dev = k.hal.get("pci-gpu")
    assert dev.driver == "nvidia"
    assert dev.operational


def test_hotplug_known_device_installs_driver():
    k = make_kernel()
    k.drivers.add(DriverRecord("i915", "6.8.0", "pci:v00008086d0000A780", "in-tree"))
    status = k.plug_in("pci-i915", "pci:v00008086d0000A780sv*sd*bc*sc*i*")
    assert status == "operational"
    assert k.hal.get("pci-i915").driver == "i915"


def test_hotplug_unknown_device_generic_bind():
    k = make_kernel()
    status = k.plug_in("platform-ec", "acpi:PNP0C09:")
    dev = k.hal.get("platform-ec")
    assert dev.driver == "generic"
    assert status == "operational"
    assert k.reports[-1].healed is True


def test_unknown_device_replay_skips_llm():
    k = make_kernel()
    k.plug_in("platform-ec", "acpi:PNP0C09:")
    before = k.planner.llm_calls
    k.plug_in("platform-ec", "acpi:PNP0C09:")
    assert k.planner.llm_calls == before
    assert k.hal.get("platform-ec").status == "operational"


def test_self_repair_link_training():
    k = make_kernel()
    k.log("[ 412.881903] i915 0000:00:02.0: [drm] *ERROR* failed to enable link training")
    rep = k.reports[-1]
    assert rep.source == "model"
    assert rep.healed is True


def test_repeat_fault_replays_without_llm():
    k = make_kernel()
    line = "[ 500.000000] i915 0000:00:02.0: [drm] *ERROR* failed to enable link training"
    k.log(line)
    before = k.planner.llm_calls
    k.log(line)
    rep = k.reports[-1]
    assert rep.source == "memory"
    assert k.planner.llm_calls == before
    assert rep.healed is True


def test_thermal_incident_throttles():
    k = make_kernel()
    k.log("[ 977.550001] CPU0: Temperature above threshold, cpu clock throttled")
    rep = k.reports[-1]
    assert rep.healed is True
    assert rep.actions[0].action.kind == "thermal_throttle"


def test_quiet_pattern_creates_no_incident():
    k = make_kernel()
    n_reports = len(k.reports)
    k.log('audit: type=1701 apparmor="DENIED" operation="open"')
    assert len(k.reports) == n_reports
    assert len(k.sentinel.incidents) == 0


def test_low_confidence_fallback_is_vetoed():
    k = make_kernel()
    k.log("[ 900.0] BUG: unable to handle kernel NULL pointer dereference at 0000000000000048")
    rep = k.reports[-1]
    assert rep.healed is False
    assert any("policy veto" in n for n in rep.notes)


def test_blacklist_unbinds_devices():
    k = make_kernel()
    k.hal.blacklist("nvidia")
    dev = k.hal.get("pci-gpu")
    assert dev.driver is None
    assert not dev.operational


def test_rollback_requires_existing_snapshot():
    k = make_kernel()
    k.executor.snapshot("pre-test")
    ok = k.executor.run(RepairAction(kind="rollback_snapshot",
                                     params={"snapshot": "auto-latest"}))
    assert ok.ok
    bad = k.executor.run(RepairAction(kind="rollback_snapshot",
                                       params={"snapshot": "snapshot-999-missing"}))
    assert not bad.ok


def test_unknown_action_kind_rejected():
    k = make_kernel()
    ar = k.executor.run(RepairAction(kind="rm_rf_slash"))
    assert ar.ok is False
    assert ar.detail == "unknown kind"


def test_policy_caps_actions_per_incident():
    pe = PolicyEngine()
    acts = [RepairAction(kind="restart_unit", params={"unit": "x"}, confidence=0.9)
            for _ in range(10)]
    d = pe.review(Proposal(actions=acts), snapshots_available=True)
    assert len(d.approved) == 3
    assert len(d.rejected) == 7


def test_modalias_prefix_and_glob_matching():
    assert DriverRegistry.modalias_matches("pci:v000010DEd00002715",
                                            "pci:v000010DEd00002715sv*sd*bc*sc*i*")
    assert DriverRegistry.modalias_matches("usb:v1D6Bp0002*",
                                           "usb:v1D6Bp0002d0100dc*ef00*00*")
    assert not DriverRegistry.modalias_matches("pci:v00008086",
                                              "pci:v000010DEd00002715sv*")


def test_memory_persists_across_boots(tmp_path):
    ledger = tmp_path / "ledger.json"
    k = NOVAKernel(memory_path=ledger)
    k.hal.attach("pci-gpu", "pci:v000010DEd00002715sv*sd*bc*sc*i*")
    k.drivers.add(DriverRecord("nvidia", "550.90.07", "pci:v000010DEd00002715", "ubuntu-repo"))
    k.boot()
    line = "[ 500.0] i915 0000:00:02.0: [drm] *ERROR* failed to enable link training"
    k.log(line)
    assert ledger.exists()

    k2 = NOVAKernel(memory_path=ledger)
    k2.log(line)
    assert k2.reports[-1].source == "memory"
    assert k2.reports[-1].healed is True
