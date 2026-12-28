"""The own images of the host: images of a project in the workspace."""
from __future__ import annotations

from .config import DeploymentSettings, LocalImage
from .models import Target, TargetKind
from .registry import RegistryError, parse_reference


def repository(image_ref: str) -> str:
    """The last part of the repository of an image reference. Empty for a reference that is not valid."""
    try:
        return parse_reference(image_ref).name.rsplit("/", 1)[-1]
    except RegistryError:
        return ""


def local_image(target: Target, deployment: DeploymentSettings) -> LocalImage | None:
    """The project and the deployment of an own image. None if the configuration does not have it."""
    return deployment.local_images.get(repository(image_ref=target.image_ref))


def is_own(target: Target, deployment: DeploymentSettings) -> bool:
    """True for an image of the configuration, and for an image that no registry has."""
    return target.kind is TargetKind.IMAGE and (
        not target.digest_ref or local_image(target=target, deployment=deployment) is not None)
