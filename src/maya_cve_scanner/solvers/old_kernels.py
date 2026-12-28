"""Remove the packages of the kernels that are older than the running kernel."""
from __future__ import annotations

from ..host import HostAccess, Step
from ..models import Candidate, Finding, FixAction, Impact
from .apt import from_apt, is_host
from .base import Facts, Solver, by_target, digest
from .kernels import is_older, kernel_version, version_of


class OldKernels(Solver):
    name = "old_kernels"
    once = True  # apt can keep a kernel that the scan found

    def candidates(self, facts: Facts, findings: list[Finding]) -> list[Candidate]:
        mine = [finding for finding in findings
                if from_apt(finding=finding) and is_older(package=finding.package, running_kernel=facts.running_kernel)]
        result: list[Candidate] = []
        for target, members in by_target(targets=facts.targets, findings=mine, matches=is_host):
            versions = sorted({version_of(package=finding.package) for finding in members},
                              key=lambda version: kernel_version(text=version) or ())
            result.append(Candidate(
                solver=self.name, key=f"{self.name}:{target.id}:{digest(parts=versions)}", target_ids=(target.id,),
                findings=tuple(members), impact=Impact.LOW,
                summary=f"Remove the old kernels and the other removable packages of the host: {', '.join(versions)}",
                effect="The packages belong to kernels that do not run. The fix runs apt-get autoremove --purge: it "
                       "removes each package that apt marks as removable, the old kernels included. No service stops, "
                       "no reboot is necessary."))
        return result

    def steps(self, action: FixAction, host: HostAccess) -> list[Step]:
        return host.autoremove_steps()
