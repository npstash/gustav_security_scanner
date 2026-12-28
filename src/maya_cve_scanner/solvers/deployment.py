"""The manual steps that several solvers share: release, deploy and check."""
from __future__ import annotations

import posixpath

from ..config import DeploymentSettings, LocalImage
from ..models import Target


def build_folder(local: LocalImage) -> str:
    """The folder that builds the image: the folder of its Dockerfile, e.g. a component of the project."""
    folder = posixpath.dirname(local.dockerfile)
    return posixpath.join(local.project_folder, folder) if folder else local.project_folder


def dockerfile(local: LocalImage) -> str:
    return f"{local.project_folder}/{local.dockerfile}"


def check_step(containers: tuple[str, ...]) -> str:
    names = " ".join(f"--filter name=^{container}$" for container in containers)
    return f"Check: `docker ps {names} --format '{{{{.Names}}}} {{{{.Image}}}} {{{{.Status}}}}'` shows each container Up."


def deploy_step(deployment: DeploymentSettings, folder: str) -> str:
    return (f"On {deployment.host_name}: `git -C {deployment.host_clone} pull --ff-only && "
            f"{deployment.host_clone}/{folder}/deploy.sh`")


def release_steps(target: Target, local: LocalImage, deployment: DeploymentSettings) -> tuple[str, ...]:
    """A new release of an own image, then its deployment. A deployment of the same version changes nothing."""
    folder = f"{deployment.workspace_folder}/{local.deploy_folder}"
    return (
        f"Make a new release of `{local.project_folder}`: raise its version, merge the change, then push the release "
        f"tag. The release workflow builds the image from the current base image and with the current OS packages.",
        f"Raise the version of the image `{target.image_ref}` to the new release in `{folder}`. If this folder deploys "
        f"a bundle of several services, first raise the version in the project of the bundle and release the bundle. "
        f"Then raise the version of the bundle in this folder. Commit and push.",
        deploy_step(deployment=deployment, folder=local.deploy_folder),
        check_step(containers=target.containers),
    )
