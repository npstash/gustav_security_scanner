"""The solver: the part that knows one type of vulnerability and its fix."""
from __future__ import annotations

import hashlib
from abc import ABC, abstractmethod
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field

from ..config import Settings
from ..host import HostAccess, Step
from ..models import Candidate, Finding, FixAction, Target
from ..upstream import BaseImageCheck, ImageUpdate


class FixError(RuntimeError):
    """The solver cannot give the commands of a fix."""


@dataclass(frozen=True)
class Facts:
    """What the scan knows about the host, apart from the findings."""

    targets: list[Target]
    settings: Settings
    updates: dict[str, ImageUpdate] = field(default_factory=dict)  # the registry check, by target ID
    bases: dict[str, BaseImageCheck] = field(default_factory=dict)  # the base image check, by target ID
    running_kernel: str = ""  # the release of the host kernel, e.g. 7.0.0-44-generic; empty: unknown


class Solver(ABC):
    """One type of fix: it selects its findings, describes the fix, and gives its commands or its manual steps.

    ``name`` identifies the solver in the state database and in the keys of its fixes. Do not change it.
    """

    name: str
    manual = False  # true: a person does the steps; the solver has no command
    once = False  # true: a done fix is not proposed again with the same key

    @abstractmethod
    def candidates(self, facts: Facts, findings: list[Finding]) -> list[Candidate]:
        """The fixes for some of ``findings``: the fixable findings that no earlier solver took."""

    @abstractmethod
    def steps(self, action: FixAction, host: HostAccess) -> list[Step]:
        """The commands of a fix. Raise FixError if a value is not valid or a target is gone."""


class ManualSolver(Solver):
    """A solver whose fix is a list of steps for a person."""

    manual = True

    def steps(self, action: FixAction, host: HostAccess) -> list[Step]:
        raise FixError(f"the solver {self.name} has no command")


def digest(parts: Iterable[str]) -> str:
    """A short hash of the parts, for a key. The order of the parts does not change it."""
    return hashlib.sha256("\n".join(sorted(parts)).encode()).hexdigest()[:12]


def fix_digest(findings: Iterable[Finding]) -> str:
    """The hash of the packages and the fixed versions of the findings."""
    return digest(parts=(f"{finding.package}={finding.fixed}" for finding in findings))


def by_target(targets: list[Target], findings: list[Finding],
              matches: Callable[[Target], bool]) -> list[tuple[Target, list[Finding]]]:
    """Each matching target that has findings, with its findings."""
    result: list[tuple[Target, list[Finding]]] = []
    for target in targets:
        mine = [finding for finding in findings if finding.target_id == target.id]
        if mine and matches(target):
            result.append((target, mine))
    return result
