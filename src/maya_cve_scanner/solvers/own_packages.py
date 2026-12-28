"""Release an own image again: its build installs the fixed OS packages."""
from __future__ import annotations

from ..images import is_own, local_image
from ..models import Candidate, Finding, Impact
from .base import Facts, ManualSolver, by_target, fix_digest
from .deployment import release_steps

NOT_CONFIGURED = "The image is not in deployment.local_images of the configuration."


class OwnPackages(ManualSolver):
    name = "own_packages"

    def candidates(self, facts: Facts, findings: list[Finding]) -> list[Candidate]:
        deployment = facts.settings.deployment
        result: list[Candidate] = []
        for target, mine in by_target(targets=facts.targets, findings=[f for f in findings if f.os_layer],
                                      matches=lambda target: is_own(target=target, deployment=deployment)):
            local = local_image(target=target, deployment=deployment)
            result.append(Candidate(
                solver=self.name, key=f"{self.name}:{target.id}:{fix_digest(findings=mine)}", target_ids=(target.id,),
                findings=tuple(mine), impact=Impact.HIGH,
                summary=f"Release {target.image_ref} again: the build installs the fixed OS packages",
                effect="The build of the image upgrades the OS packages from the Ubuntu archive: a new release fixes "
                       "them." if local is not None else NOT_CONFIGURED,
                steps=release_steps(target=target, local=local, deployment=deployment) if local is not None else ()))
        return result
