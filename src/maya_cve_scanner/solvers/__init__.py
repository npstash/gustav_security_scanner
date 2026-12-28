"""The solvers: each module knows one type of fix.

A new type of fix needs only a new module with a ``Solver``, and its entry in ``SOLVERS``.
"""
from __future__ import annotations

from dataclasses import dataclass

from ..models import Candidate, Finding
from .aio_update import AioUpdate
from .base import Facts, FixError, ManualSolver, Solver
from .docker_engine import DockerEngine
from .host_libraries import HostLibraries
from .host_packages import HostPackages
from .kernel import Kernel
from .newer_tag import NewerTag
from .old_kernels import OldKernels
from .own_libraries import OwnLibraries
from .own_packages import OwnPackages
from .rebuilt_image import RebuiltImage

__all__ = ["SOLVERS", "Facts", "FixError", "ManualSolver", "Solution", "Solver", "find", "solve"]

# The first solver that takes a finding gets it. The solvers with commands come before the manual solvers.
SOLVERS: tuple[Solver, ...] = (
    OldKernels(),
    Kernel(),
    DockerEngine(),
    HostPackages(),
    RebuiltImage(),
    NewerTag(),
    OwnPackages(),
    OwnLibraries(),
    HostLibraries(),
    AioUpdate(),
)


@dataclass(frozen=True)
class Solution:
    candidates: list[Candidate]
    waiting: list[str]  # the IDs of the targets with a finding that no solver took: no fix is available yet


def solve(facts: Facts, findings: list[Finding], solvers: tuple[Solver, ...] = SOLVERS) -> Solution:
    """Give each fixable finding to the first solver that takes it."""
    rest = [finding for finding in findings if finding.fixable]
    candidates: list[Candidate] = []
    for solver in solvers:
        found = solver.candidates(facts=facts, findings=rest)
        candidates += found
        taken = {finding for candidate in found for finding in candidate.findings}
        rest = [finding for finding in rest if finding not in taken]
    return Solution(candidates=candidates, waiting=sorted({finding.target_id for finding in rest}))


def find(name: str, solvers: tuple[Solver, ...] = SOLVERS) -> Solver:
    """The solver with this name. Raise FixError if there is none."""
    for solver in solvers:
        if solver.name == name:
            return solver
    raise FixError(f"no solver has the name {name}")
