"""Upgrade the kernel and the core libraries of the host. The fix is active only after a reboot."""
from __future__ import annotations

import re

from ..host import HostAccess, Step
from ..models import Finding, FixAction, Impact
from .apt import AptUpgrade, checked_packages
from .base import Facts
from .kernels import is_kernel, upgrade_packages

CORE_LIBRARY = re.compile(r"^(libc6|libc-bin|systemd|dbus|dbus-daemon|dbus-system-bus-common)$")
KERNEL_IMAGE_META = re.compile(r"^linux-image-[a-z]+$")


class Kernel(AptUpgrade):
    name = "kernel"
    impact = Impact.HIGH
    reboot = True
    summary = "Upgrade the kernel or core libraries of the host"
    effect = ("The fix is active only after a reboot of the host. A reboot stops each service until the boot ends. "
              "\"Approve\" installs the packages and does not reboot: reboot the host later.")

    def takes(self, finding: Finding, facts: Facts) -> bool:
        return is_kernel(package=finding.package) or CORE_LIBRARY.match(finding.package) is not None

    def packages(self, findings: list[Finding]) -> tuple[str, ...]:
        return upgrade_packages(names=[finding.package for finding in findings])

    def steps(self, action: FixAction, host: HostAccess) -> list[Step]:
        """The upgrade. A new kernel then removes the packages that apt marks as removable, e.g. the old kernels."""
        packages = checked_packages(action=action)
        return host.upgrade_steps(packages=packages, autoremove=any(KERNEL_IMAGE_META.match(p) for p in packages))
