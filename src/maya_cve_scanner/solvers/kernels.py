"""The names and the versions of the kernel packages of Ubuntu."""
from __future__ import annotations

import re

KERNEL = re.compile(r"^linux(-(image|modules|headers|generic|signed|tools|cloud-tools|hwe|lowlatency)[a-z0-9.+-]*)?$")
# A package of one kernel version, e.g. linux-headers-7.0.0-43-generic: it never gets a newer version. Group 1 is the
# version, group 2 the flavour.
VERSIONED_KERNEL = re.compile(r"^linux-[a-z0-9-]+?-(\d+\.\d+\.\d+-\d+)(?:-([a-z]+))?$")
# The kind of each kernel meta package: linux-<flavour> and linux-<kind>-<flavour> install the newest kernel.
KERNEL_META_KINDS = ("", "image-", "headers-", "tools-")


def kernel_version(text: str) -> tuple[int, ...] | None:
    """The version of a kernel release as numbers, e.g. (7, 0, 0, 44) for 7.0.0-44-generic."""
    match = re.match(r"^(\d+)\.(\d+)\.(\d+)-(\d+)", text)
    return tuple(int(part) for part in match.groups()) if match is not None else None


def version_of(package: str) -> str:
    """The kernel version in the name of a package, e.g. 7.0.0-43. Empty for another package."""
    match = VERSIONED_KERNEL.match(package)
    return match.group(1) if match is not None else ""


def is_older(package: str, running_kernel: str) -> bool:
    """True for a package of a kernel version older than the running kernel."""
    running = kernel_version(text=running_kernel)
    version = kernel_version(text=version_of(package=package))
    return running is not None and version is not None and version < running


def is_kernel(package: str) -> bool:
    return KERNEL.match(package) is not None or VERSIONED_KERNEL.match(package) is not None


def upgrade_packages(names: list[str]) -> tuple[str, ...]:
    """The packages to upgrade. A package of one kernel version becomes the kernel meta packages of its flavour."""
    packages: set[str] = set()
    for name in names:
        match = VERSIONED_KERNEL.match(name)
        if match is None:
            packages.add(name)
        else:
            packages.update(f"linux-{kind}{match.group(2) or 'generic'}" for kind in KERNEL_META_KINDS)
    return tuple(sorted(packages))
