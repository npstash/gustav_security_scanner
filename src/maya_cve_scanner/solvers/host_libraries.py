"""Raise the packages of the host that are not from apt, e.g. pip in a venv."""
from __future__ import annotations

from ..config import DeploymentSettings
from ..models import Candidate, Finding, Impact
from .apt import from_apt, is_host
from .base import Facts, ManualSolver, by_target, fix_digest
from .libraries import (PYTHON_PACKAGE_TYPES, SEED_PACKAGES, bump_text, bumps, file_paths, join_items, listed,
                        summary_text, vendored_part, vendored_steps)

VENV = ".venv"  # the name of the venv folder of a project


class HostLibraries(ManualSolver):
    name = "host_libraries"

    def candidates(self, facts: Facts, findings: list[Finding]) -> list[Candidate]:
        deployment = facts.settings.deployment
        return [Candidate(
            solver=self.name, key=f"{self.name}:{target.id}:{fix_digest(findings=mine)}", target_ids=(target.id,),
            findings=tuple(mine), impact=Impact.HIGH, summary=host_library_summary(deployment.host_name, mine),
            effect="These packages are not from apt. The scanner has no automatic fix for them.",
            steps=host_library_steps(mine, deployment),
        ) for target, mine in by_target(targets=facts.targets,
                                        findings=[f for f in findings if not from_apt(finding=f)], matches=is_host)]


def host_path(path: str) -> str:
    """The path of a host finding with a leading slash; inside a `.venv` folder, the path of the venv.

    E.g. `/opt/x/.venv` for `opt/x/.venv/lib/python3.14/site-packages/pip-25.1.1.dist-info/METADATA`.
    """
    path = path if path.startswith("/") else f"/{path}"
    parts = path.split("/")
    return "/".join(parts[:parts.index(VENV) + 1]) if VENV in parts else path


def _host_paths(findings: list[Finding]) -> list[str]:
    return sorted({host_path(path) for path in file_paths(findings)})


def venv_seed(finding: Finding) -> bool:
    """True for a venv seed package (pip, setuptools, wheel) of the Python types in a `.venv` folder.

    A vendored package is not a seed package.
    """
    return (not finding.vendored and finding.package in SEED_PACKAGES and finding.package_type in PYTHON_PACKAGE_TYPES
            and any(VENV in host_path(path).split("/") for path in file_paths([finding])))


def host_library_steps(findings: list[Finding], d: DeploymentSettings) -> tuple[str, ...]:
    """The library packages of the host, e.g. pip in a venv: the steps name the fixed versions and the paths.

    A venv seed package in a `.venv` folder gets a new pin in the project that makes the venv. A vendored package
    gets the steps of vendored_steps.
    """
    fixable = [f for f in findings if f.fixable]
    vendored = [f for f in fixable if f.vendored]
    seed = [f for f in fixable if venv_seed(f)]
    other = [f for f in fixable if not venv_seed(f) and not f.vendored]
    steps: list[str] = []
    for venv in _host_paths(seed):
        pins = ", ".join(f"`{b.package}=={b.fixed}`" for b in bumps([f for f in seed if venv in _host_paths([f])]))
        steps.append(f"Add {pins} to the `requirements.txt` of the project that makes the venv `{venv}` on "
                     f"{d.host_name}. Then run the script of the project that makes the venv, e.g. `install.sh` "
                     f"or `run.sh`: it upgrades the venv when `requirements.txt` changes.")
    if other:
        paths = _host_paths(other)
        where = f" The paths: {listed(paths)}." if paths else " The Trivy report of the host gives the paths."
        steps.append(f"On {d.host_name}: update these packages with the tool that installed them (pip, npm, …): "
                     f"{bump_text(other)}.{where}")
    if vendored:
        steps += vendored_steps(vendored, f"on {d.host_name}", "the venv")
    return tuple(steps)


def host_library_summary(host: str, findings: list[Finding]) -> str:
    """The summary of a library fix of the host, from the fixed versions, e.g. "Raise pip to 26.2.0 on the host"."""
    own = bumps([f for f in findings if not f.vendored])
    vendored = [f for f in findings if f.vendored]
    parts = [f"raise {join_items([f'{b.package} to {b.fixed}' for b in own])}"] if own else []
    if vendored:
        parts.append(vendored_part("", vendored))
    return summary_text(parts, f"on {host}")[:200]
