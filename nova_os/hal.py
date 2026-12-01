"""Hardware abstraction layer - simulated sysfs + driver binding state."""
from __future__ import annotations

from dataclasses import dataclass


@dataclass
class Device:
    key: str                      # stable path, e.g. pci 0000:01:00.0
    modalias: str
    vendor: str = ""
    product: str = ""
    devclass: str = ""
    sysfs_path: str = ""
    driver: str | None = None
    status: str = "unbound"       # unbound | operational | failed

    @property
    def operational(self) -> bool:
        return self.status == "operational"


class HAL:
    """The AI sees hardware exactly as Linux does: modalias strings and
    driver symlinks under /sys. Generic/wildcard driver binding is the
    last-resort fallback so unknown devices still reach a usable state."""

    def __init__(self) -> None:
        self.devices: dict[str, Device] = {}
        self.bound_drivers: set[str] = set()   # "modules loaded into the kernel"
        self.blacklisted: set[str] = set()
        self.firewall: set[str] = set()        # nftables drop rules (blocked IPs)

    def attach(self, key: str, modalias: str, *, vendor: str = "",
               product: str = "", devclass: str = "",
               sysfs_path: str = "") -> Device:
        dev = Device(key, modalias, vendor=vendor, product=product,
                     devclass=devclass, sysfs_path=sysfs_path)
        self.devices[key] = dev
        return dev

    def unplug(self, key: str) -> None:
        self.devices.pop(key, None)

    def get(self, key: str) -> Device | None:
        return self.devices.get(key)

    def operational(self) -> list[Device]:
        return [d for d in self.devices.values() if d.operational]

    def bind(self, key: str, driver_name: str) -> bool:
        dev = self.devices.get(key)
        if dev is None or driver_name not in self.bound_drivers:
            return False                     # module not loaded in kernel
        dev.driver = driver_name
        dev.status = "operational"
        return True

    def bind_generic(self, key: str) -> bool:
        """Last-resort binding: attach a generic/wildcard driver so the
        device is usable even without a device-specific driver match."""
        dev = self.devices.get(key)
        if dev is None:
            return False
        dev.driver = "generic"
        dev.status = "operational"
        return True

    def mark_operational(self, key: str) -> None:
        if key in self.devices:
            self.devices[key].status = "operational"

    def mark_failed(self, key: str) -> None:
        if key in self.devices:
            self.devices[key].status = "failed"

    def block_ip(self, ip: str) -> None:
        """nftables-style drop rule for a source address."""
        self.firewall.add(ip)

    def unblock_ip(self, ip: str) -> None:
        self.firewall.discard(ip)

    def blacklist(self, driver_name: str) -> None:
        """Blacklist a module and unbind every device using it."""
        self.blacklisted.add(driver_name)
        self.bound_drivers.discard(driver_name)
        for dev in self.devices.values():
            if dev.driver == driver_name:
                dev.driver = None
                dev.status = "failed"
