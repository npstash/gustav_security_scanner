"""Upgrade the Docker engine of the host."""
from __future__ import annotations

import re

from ..models import Finding, Impact
from .apt import AptUpgrade
from .base import Facts

DOCKER_ENGINE = re.compile(r"^(docker-ce|docker\.io|docker-engine|containerd|containerd\.io|runc)$")


class DockerEngine(AptUpgrade):
    name = "docker_engine"
    impact = Impact.MEDIUM
    summary = "Upgrade the Docker engine of the host"
    effect = "The upgrade restarts dockerd: each container, Nextcloud included, stops for a time."

    def takes(self, finding: Finding, facts: Facts) -> bool:
        return DOCKER_ENGINE.match(finding.package) is not None
