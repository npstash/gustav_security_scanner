"""Raise the libraries of an own image: a change of its project, then a new release."""
from __future__ import annotations

import re
from collections.abc import Callable

from ..config import DeploymentSettings, LocalImage
from ..images import is_own, local_image, repository
from ..models import Candidate, Finding, Impact, Target
from ..upstream import BaseImageCheck
from .base import Facts, ManualSolver, by_target, fix_digest
from .deployment import build_folder, dockerfile, release_steps
from .libraries import (GO_TYPES, MAX_PACKAGES, PYTHON_PACKAGE_TYPES, SEED_PACKAGES, SUMMARY_ITEMS, bump_text, bumps,
                        file_paths, files_text, join_items, stdlib_note, summary_text, vendored_part, vendored_steps)
from .own_packages import NOT_CONFIGURED

PYTHON_GROUP = "python"
GO_GROUP = "go"
OwnSteps = Callable[[list[Finding], LocalImage], tuple[str, ...]]


class OwnLibraries(ManualSolver):
    """One fix for each image and each group of library types."""

    name = "own_libraries"

    def candidates(self, facts: Facts, findings: list[Finding]) -> list[Candidate]:
        deployment = facts.settings.deployment
        result: list[Candidate] = []
        for target, mine in by_target(targets=facts.targets, findings=[f for f in findings if not f.os_layer],
                                      matches=lambda target: is_own(target=target, deployment=deployment)):
            groups: dict[str, list[Finding]] = {}
            for finding in mine:
                groups.setdefault(library_group(package_type=finding.package_type), []).append(finding)
            result += [self._candidate(target=target, group=group, members=groups[group], deployment=deployment,
                                       base=facts.bases.get(target.id)) for group in sorted(groups)]
        return result

    def _candidate(self, target: Target, group: str, members: list[Finding], deployment: DeploymentSettings,
                   base: BaseImageCheck | None) -> Candidate:
        """The files of the base image and the vendored packages stay in the group of their type.

        A vendored package does not count as a file of the base image.
        """
        local = local_image(target=target, deployment=deployment)
        own_steps: OwnSteps
        if group == PYTHON_GROUP:
            own_steps, prefix = python_library_steps, ""
            effect = "The libraries are pinned in the project: new pins are a change of the code."
        elif group == GO_GROUP:
            own_steps, prefix = go_binary_steps, "Go "
            effect = "The Go binaries come from the image build: a newer source is a change of the Dockerfile."
        else:
            own_steps, prefix = build_file_steps, ""
            effect = "The files come from the image build: a newer source is a change of the Dockerfile."
        vendored = [f for f in members if f.vendored]
        base_files = [f for f in members if f.in_base_image and not f.vendored]
        own = [f for f in members if not f.in_base_image and not f.vendored]
        if base_files and not own:
            effect = "The files come from the base image: a removal or a new base image is a change of the Dockerfile."
        if vendored and not own and not base_files:
            effect = "The packages are copies inside another package: a removal of that package is a change of the " \
                     "Dockerfile."
        steps: tuple[str, ...] = ()
        if local is not None:
            steps = ((own_steps(own, local) if own else ())
                     + (base_image_steps(base_files, local, base) if base_files else ())
                     + (vendored_steps(vendored, "in the image", "the image") if vendored else ())
                     + (f"Run `./run.sh test` in `{build_folder(local=local)}`.",)
                     + release_steps(target=target, local=local, deployment=deployment))
        return Candidate(
            solver=self.name, key=f"{self.name}:{target.id}:{group}:{fix_digest(findings=members)}",
            target_ids=(target.id,), findings=tuple(members), impact=Impact.HIGH,
            summary=library_summary(repository(image_ref=target.image_ref) or target.name, prefix, own, base_files,
                                    vendored),
            effect=effect if local is not None else NOT_CONFIGURED, steps=steps)


def library_group(package_type: str) -> str:
    """The group of a library finding: python, go, or its Trivy type, e.g. node-pkg."""
    if package_type in PYTHON_PACKAGE_TYPES:
        return PYTHON_GROUP
    if package_type in GO_TYPES:
        return GO_GROUP
    return re.sub(r"[^a-z0-9_.-]+", "-", package_type.lower()).strip("-") or "unknown"


def python_library_steps(findings: list[Finding], local: LocalImage) -> tuple[str, ...]:
    """The Python packages of the project build: the project pins them. The venv seed packages get a new pin.

    The caller removes the vendored findings: see vendored_steps.
    """
    folder = build_folder(local=local)
    pinned = [f for f in findings if f.package not in SEED_PACKAGES]
    seed = [f for f in findings if f.package in SEED_PACKAGES]
    steps: list[str] = []
    if pinned:
        steps.append(f"In the workspace, in `{folder}`: raise the pins in `requirements.txt` or `pyproject.toml`: "
                     f"{bump_text(pinned)}. A package that is not pinned comes from another package: raise that one.")
    if seed:
        pins = ", ".join(f"`{b.package}=={b.fixed}`" for b in bumps(seed))
        steps.append(f"In the workspace, in `{folder}`: add {pins} to `requirements.txt`. The venv seed "
                     f"(`python3 -m venv`) installs these packages, not a pin: pip upgrades itself during the build.")
    return tuple(steps)


def go_binary_steps(findings: list[Finding], local: LocalImage) -> tuple[str, ...]:
    """The Go binaries of the project build: they come from the image build."""
    return (
        f"The Go binaries {files_text(findings)} come from the image build, e.g. a `COPY --from` of another image or a "
        f"download. In the workspace, in `{dockerfile(local=local)}`: raise their source to a version with these modules: "
        f"{bump_text(findings)}.{stdlib_note(findings)}",
    )


def build_file_steps(findings: list[Finding], local: LocalImage) -> tuple[str, ...]:
    """The packages of another type in the project build, e.g. node-pkg or jar: they come from the image build."""
    return (
        f"The files {files_text(findings)} come from the image build. In the workspace, raise their source in "
        f"`{dockerfile(local=local)}`. The fixed versions: {bump_text(findings)}.",
    )


def base_image_steps(findings: list[Finding], local: LocalImage, base: BaseImageCheck | None) -> tuple[str, ...]:
    """The library files of the base image: remove them, or raise the base image.

    ``base`` is the registry check of the base image; None if the image does not name it.
    """
    file = dockerfile(local=local)
    paths = file_paths(findings)[:MAX_PACKAGES]
    remove = (f"remove them in `{file}`, e.g. `RUN rm -f {' '.join(paths)}`" if paths
              else f"remove them in `{file}`")
    first = (f"The files {files_text(findings)} come from the base image: the `FROM` of `{file}`. The fixed "
             f"versions: {bump_text(findings)}.{stdlib_note(findings)}")
    if base is not None and base.image is not None and base.newer:
        new_ref = f"{base.image.with_tag(base.image.tag)}@{base.current}"
        return (first,
                f"Option 1: make a new release: its build pulls `{new_ref}`. Not checked: the new image may "
                f"still contain the finding.",
                f"Option 2: if the service does not use these files, {remove}.")
    if base is not None and base.image is not None and not base.error:
        tag = base.image.with_tag(base.image.tag)
        return (first,
                f"The registry has no newer base image yet: `{tag}` still has the digest of the image.",
                f"Option 1: if the service does not use these files, {remove}.",
                f"Option 2: make a new release when the publisher ships a fix of `{tag}`.")
    return (first,
            f"Option 1: if the service does not use these files, {remove}.",
            "Option 2: make a new release when the publisher ships a fix of the base image.")


def library_summary(image: str, prefix: str, own: list[Finding], base: list[Finding],
                    vendored: list[Finding] | None = None) -> str:
    """The summary of a library fix, from the fixed versions, e.g. "Raise aiohttp to 3.14.4 in the x image".

    ``prefix`` names the language of the packages, e.g. "Go "; empty for none. ``vendored``: the findings of the
    packages that an SBOM lists.
    """
    parts: list[str] = []
    if own:
        parts.append("raise " + join_items([f"{prefix}{b.package} to {b.fixed}" for b in bumps(own)]))
    if base:
        files = join_items(file_paths(base)) or "the files"
        versions = ", ".join(f"{prefix}{b.package} {b.installed} → {b.fixed}" for b in bumps(base)[:SUMMARY_ITEMS])
        parts.append(f"remove or update {files} ({versions}) of the base image")
    if vendored:
        parts.append(vendored_part(prefix, vendored))
    return summary_text(parts, f"in the {image} image")[:200]
