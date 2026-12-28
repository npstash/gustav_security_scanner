"""Update Nextcloud AIO in its interface."""
from __future__ import annotations

from ..config import DeploymentSettings
from ..models import Candidate, Finding, Impact, Target, TargetKind
from .base import Facts, ManualSolver, by_target, digest
from .deployment import check_step


def is_aio(target: Target, facts: Facts) -> bool:
    """True for an image of Nextcloud AIO."""
    return target.kind is TargetKind.IMAGE and target.image_ref.startswith(facts.settings.docker.aio_image_prefix)


class AioUpdate(ManualSolver):
    """One update for all containers of Nextcloud AIO whose newer image fixes findings."""

    name = "aio_update"

    def candidates(self, facts: Facts, findings: list[Finding]) -> list[Candidate]:
        fixed: list[Finding] = []
        targets: list[Target] = []
        digests: list[str] = []
        for target, mine in by_target(targets=facts.targets, findings=findings,
                                      matches=lambda target: is_aio(target=target, facts=facts)):
            update = facts.updates.get(target.id)
            if update is None or not update.rebuilt:
                continue
            fixes = [finding for finding in mine if (finding.package, finding.vuln_id) in update.rebuilt_fixes]
            if fixes:
                fixed += fixes
                targets.append(target)
                digests.append(update.rebuilt)
        if not fixed:
            return []
        return [Candidate(
            solver=self.name, key=f"{self.name}:{digest(parts=digests)}",
            target_ids=tuple(target.id for target in targets), findings=tuple(fixed), impact=Impact.HIGH,
            summary="Update Nextcloud AIO in its interface",
            effect="The Nextcloud AIO update is manual, in the AIO interface, or automatic by AIO. It stops and "
                   "starts the Nextcloud containers.",
            steps=aio_steps(targets=targets, mastercontainer=facts.settings.docker.aio_mastercontainer,
                            deployment=facts.settings.deployment))]


def aio_steps(targets: list[Target], mastercontainer: str, deployment: DeploymentSettings) -> tuple[str, ...]:
    containers = tuple(sorted({container for target in targets for container in target.containers}))
    return (
        f"Open the Nextcloud AIO interface of {deployment.host_name}. The mastercontainer `{mastercontainer}` serves "
        f"it, by default on port 8080 of the host.",
        "If the interface offers a new version of the mastercontainer, update it first. Then click \"Stop "
        "containers\", then \"Start and update containers\". The Nextcloud containers stop for a time.",
        "Or let AIO do it: with automatic updates in its daily backup, AIO updates the containers at the time of "
        "the backup. Then mark this fix done after the next backup.",
        check_step(containers=containers),
    )
