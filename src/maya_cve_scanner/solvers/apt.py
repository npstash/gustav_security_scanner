"""The parts that the solvers of the apt packages of the host share."""
from __future__ import annotations

import re
from abc import abstractmethod

from ..host import HostAccess, Step
from ..models import Candidate, Finding, FixAction, Impact, Target, TargetKind
from .base import Facts, FixError, Solver, by_target, fix_digest

APT_PACKAGE_TYPES = frozenset({"ubuntu", "debian"})
PACKAGE_NAME = re.compile(r"^[a-z0-9][a-z0-9+.-]{0,99}$")
SUMMARY_PACKAGES = 8  # the packages that a summary names


def from_apt(finding: Finding) -> bool:
    return finding.package_type in APT_PACKAGE_TYPES and PACKAGE_NAME.match(finding.package) is not None


def is_host(target: Target) -> bool:
    return target.kind is TargetKind.HOST


class AptUpgrade(Solver):
    """An upgrade of host packages from apt. A subclass selects the packages and gives the texts."""

    impact: Impact
    effect: str
    summary: str  # the start of the summary; the packages follow
    reboot = False

    @abstractmethod
    def takes(self, finding: Finding, facts: Facts) -> bool:
        """True if the solver takes this finding of an apt package of the host."""

    def packages(self, findings: list[Finding]) -> tuple[str, ...]:
        """The packages to upgrade."""
        return tuple(sorted({finding.package for finding in findings}))

    def candidates(self, facts: Facts, findings: list[Finding]) -> list[Candidate]:
        mine = [finding for finding in findings if from_apt(finding=finding) and self.takes(finding=finding, facts=facts)]
        result: list[Candidate] = []
        for target, members in by_target(targets=facts.targets, findings=mine, matches=is_host):
            packages = self.packages(findings=members)
            names = ", ".join(packages[:SUMMARY_PACKAGES]) + (" …" if len(packages) > SUMMARY_PACKAGES else "")
            result.append(Candidate(
                solver=self.name, key=f"{self.name}:{target.id}:{fix_digest(findings=members)}", target_ids=(target.id,),
                findings=tuple(members), impact=self.impact, summary=f"{self.summary}: {names}", effect=self.effect,
                values=packages, reboot=self.reboot))
        return result

    def steps(self, action: FixAction, host: HostAccess) -> list[Step]:
        """apt-get update and apt-get install --only-upgrade of the packages."""
        return host.upgrade_steps(packages=checked_packages(action=action), autoremove=False)


def checked_packages(action: FixAction) -> tuple[str, ...]:
    """The packages of the fix. Raise FixError if a name is not valid."""
    if not action.values:
        raise FixError("no packages")
    for package in action.values:
        if not PACKAGE_NAME.match(package):
            raise FixError(f"not a valid package name: {package!r}")
    return action.values
