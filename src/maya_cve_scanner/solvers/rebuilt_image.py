"""Pull an image whose tag was rebuilt in the registry, and create its containers again."""
from __future__ import annotations

import re

from ..host import ComposeServices, HostAccess, Step
from ..images import is_own
from ..inventory import InventoryError, collect
from ..models import Candidate, Finding, FixAction, Impact, Target, TargetKind
from .aio_update import is_aio
from .base import Facts, FixError, Solver, by_target

SAFE_SERVICE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,99}$")
SAFE_PROJECT = re.compile(r"^[a-z0-9][a-z0-9_-]{0,99}$")


def is_public(target: Target, facts: Facts) -> bool:
    """True for an image of another publisher from a registry, apart from Nextcloud AIO."""
    return (target.kind is TargetKind.IMAGE and not is_own(target=target, deployment=facts.settings.deployment)
            and not is_aio(target=target, facts=facts))


class RebuiltImage(Solver):
    name = "rebuilt_image"
    once = True

    def candidates(self, facts: Facts, findings: list[Finding]) -> list[Candidate]:
        result: list[Candidate] = []
        for target, mine in by_target(targets=facts.targets, findings=findings,
                                      matches=lambda target: is_public(target=target, facts=facts)):
            update = facts.updates.get(target.id)
            if update is None or not update.rebuilt or not target.compose:
                continue
            fixed = [finding for finding in mine if (finding.package, finding.vuln_id) in update.rebuilt_fixes]
            if not fixed:
                continue
            containers = ", ".join(target.containers)
            result.append(Candidate(
                solver=self.name, key=f"{self.name}:{target.id}:{update.rebuilt[7:19]}", target_ids=(target.id,),
                findings=tuple(fixed), impact=Impact.MEDIUM,
                summary=f"Pull the rebuilt {target.image_ref} and create {containers} again",
                effect=f"The pull and the new container stop {containers} for a moment. The new image fixes "
                       f"{len(fixed)} of {len(mine)} findings."))
        return result

    def steps(self, action: FixAction, host: HostAccess) -> list[Step]:
        """docker compose pull and up of the services of the image, from the labels of its current containers."""
        try:
            by_id = {target.id: target for target in collect(host=host)}
        except (InventoryError, ValueError) as exc:
            raise FixError(str(exc)) from exc
        result: list[Step] = []
        for target_id in action.target_ids:
            target = by_id.get(target_id)
            if target is None or not target.compose:
                raise FixError(f"the target {target_id} has no Compose container now")
            projects: dict[str, set[str]] = {}
            for ref in target.compose:
                if not SAFE_PROJECT.match(ref.project):
                    raise FixError(f"not a valid Compose project name: {ref.project!r}")
                if not SAFE_SERVICE.match(ref.service):
                    raise FixError(f"not a valid Compose service name: {ref.service!r}")
                projects.setdefault(ref.project, set()).add(ref.service)
            for project, services in sorted(projects.items()):
                result += host.compose_steps(ComposeServices(project=project, services=tuple(sorted(services))))
        return result
