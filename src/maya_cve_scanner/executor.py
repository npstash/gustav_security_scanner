"""Run the commands of a fix. The solver of the fix gives them; the host access runs them through hostops."""
from __future__ import annotations

import logging
from dataclasses import dataclass

from .host import HostAccess, Step
from .models import FixAction
from .solvers import SOLVERS, Solver, find

log = logging.getLogger(__name__)

DRY_OUTPUT = "none - dry run"  # the output of a dry fix


@dataclass(frozen=True)
class Outcome:
    ok: bool
    text: str
    reboot_required: bool = False  # apt reports that a reboot of the host is necessary


class Executor:
    def __init__(self, host: HostAccess, solvers: tuple[Solver, ...] = SOLVERS) -> None:
        self._host = host
        self._solvers = solvers

    def prepare(self, action: FixAction) -> list[Step]:
        """The commands of the fix. Raise FixError."""
        return find(name=action.solver, solvers=self._solvers).steps(action=action, host=self._host)

    def execute(self, action: FixAction, steps: list[Step]) -> Outcome:
        """Run the commands, one after the other. A dry fix runs no command."""
        if action.dry:
            return Outcome(ok=True, text=DRY_OUTPUT)
        lines: list[str] = []
        reboot = False
        for step in steps:
            log.info("fix %s: %s", action.id, step.display)
            result = step.run()
            if not result.ok:
                lines.append(f"failed ({result.returncode}): {step.display}\n{result.tail(15)}")
                return Outcome(ok=False, text="\n".join(lines))
            lines += step.report(result)
            reboot = reboot or result.reboot_required is True
        return Outcome(ok=True, text="\n".join(lines), reboot_required=reboot)
