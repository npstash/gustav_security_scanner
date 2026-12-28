"""Upgrade the apt packages of the host that no earlier solver took."""
from __future__ import annotations

from ..models import Finding, Impact
from .apt import AptUpgrade
from .base import Facts


class HostPackages(AptUpgrade):
    name = "host_packages"
    impact = Impact.LOW
    summary = "Upgrade host packages"
    effect = "The services keep running. needrestart only lists the processes to restart."

    def takes(self, finding: Finding, facts: Facts) -> bool:
        return True
