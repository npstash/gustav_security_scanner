"""Raise an image of another publisher to a newer tag: a change of the deployment project."""
from __future__ import annotations

import posixpath

from ..config import DeploymentSettings
from ..models import Candidate, Finding, Impact, Target
from ..registry import ImageName
from ..versions import upgrade_kind
from .base import Facts, ManualSolver, by_target
from .deployment import check_step, deploy_step
from .rebuilt_image import is_public

POSTGRES = "postgres"  # the last part of the repository of the PostgreSQL image


class NewerTag(ManualSolver):
    name = "newer_tag"

    def candidates(self, facts: Facts, findings: list[Finding]) -> list[Candidate]:
        result: list[Candidate] = []
        deployment = facts.settings.deployment
        for target, mine in by_target(targets=facts.targets, findings=findings,
                                      matches=lambda target: is_public(target=target, facts=facts)):
            update = facts.updates.get(target.id)
            if update is None or update.image is None:
                continue
            containers = ", ".join(target.containers)
            fixed = [finding for finding in mine if (finding.package, finding.vuln_id) in update.patch_fixes]
            if update.patch_tag and fixed:
                result.append(Candidate(
                    solver=self.name, key=f"{self.name}:{target.id}:{update.patch_tag}", target_ids=(target.id,),
                    findings=tuple(fixed), impact=Impact.HIGH,
                    summary=f"Raise {target.image_ref} to {update.patch_tag} ({containers})",
                    effect=f"A new tag is a change of the deployment project. The new tag fixes {len(fixed)} of "
                           f"{len(mine)} findings.",
                    steps=tag_steps(target=target, image=update.image, new_tag=update.patch_tag, deployment=deployment,
                                    patch=True)))
            elif update.other_tag:
                result.append(Candidate(
                    solver=self.name, key=f"{self.name}:{target.id}:{update.other_tag}", target_ids=(target.id,),
                    findings=tuple(mine), impact=Impact.HIGH,
                    summary=f"Decide on an upgrade of {target.image_ref} to {update.other_tag} ({containers})",
                    effect="No patch fixes the findings. A minor or major upgrade needs a decision. The new version is "
                           "not scanned.",
                    steps=tag_steps(target=target, image=update.image, new_tag=update.other_tag, deployment=deployment,
                                    patch=False)))
        return result


def deploy_folder(target: Target) -> str:
    """The folder of the service in the deployment project: the name of the deploy folder on the host."""
    for ref in target.compose:
        return posixpath.basename(ref.working_dir.rstrip("/"))
    return ""


def postgres_steps(target: Target, deployment: DeploymentSettings) -> tuple[str, str]:
    """The dump before and the restore after a major upgrade of PostgreSQL.

    The new major version cannot read the data folder of the old version.
    """
    container = target.containers[0] if target.containers else "<container>"
    dump = f"{container}-dump.sql"
    return (
        f"On {deployment.host_name}, before the upgrade: stop each other container of the compose project, so that no "
        f"write comes after the dump. Dump each database with "
        f"`docker exec {container} pg_dumpall -U <user> > {dump}`. `<user>` is the database user of the compose "
        f"file. The new major version cannot read the old data folder. Stop `{container}`, then move its data "
        f"folder away: the new version then starts with an empty data folder.",
        f"On {deployment.host_name}, after the upgrade: restore the dump into the new version with "
        f"`docker exec -i {container} psql -U <user> -d postgres < {dump}`. Keep the old data folder until the "
        f"service works.",
    )


def tag_steps(target: Target, image: ImageName, new_tag: str, deployment: DeploymentSettings,
              patch: bool) -> tuple[str, ...]:
    """The change of the tag in the deployment project. ``patch``: no release notes and no backup are necessary."""
    folder = deploy_folder(target=target)
    workspace = deployment.workspace_folder
    before: list[str] = []
    after: list[str] = []
    if not patch:
        kind, old_numbers, new_numbers = upgrade_kind(image.tag, new_tag)
        notes = (f"This is a {kind} upgrade ({old_numbers} → {new_numbers}). Read the release notes of {image.name}."
                 if kind else f"Read the release notes of {image.name} before the upgrade ({image.tag} → {new_tag}).")
        before.append(f"{notes} It can change the data, e.g. a database migration. Back up the data folders "
                      f"that `{workspace}/{folder}/README.md` lists.")
        if kind == "major" and image.repository.rsplit("/", 1)[-1] == POSTGRES:
            dump, restore = postgres_steps(target=target, deployment=deployment)
            before.append(dump)
            after.append(restore)
    return (
        *before,
        f"In the workspace, in `{workspace}/{folder}/compose.yaml`: change `image: {target.image_ref}` "
        f"to `image: {image.with_tag(new_tag)}`. If `{folder}/README.md` names the version, change it too.",
        f"Commit and push only these files: `git -C {workspace} commit -m \"{folder}: {image.name} {new_tag}\" "
        f"-- {folder}/compose.yaml {folder}/README.md && git -C {workspace} push`",
        deploy_step(deployment=deployment, folder=folder),
        *after,
        check_step(containers=target.containers),
    )
