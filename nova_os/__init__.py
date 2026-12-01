"""NOVA-OS: AI-native self-healing operating system simulation."""
from nova_os.os import NOVAKernel
from nova_os.cve import CVECorrelator, CVERecord
from nova_os.drivers import DriverRecord
from nova_os.hal import Device
from nova_os.model import RepairAction

__all__ = ["NOVAKernel", "DriverRecord", "Device", "RepairAction",
           "CVECorrelator", "CVERecord"]
