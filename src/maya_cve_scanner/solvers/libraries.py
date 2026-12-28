"""The texts of the library fixes: the fixed versions, the files and the steps."""
from __future__ import annotations

from dataclasses import dataclass

from ..models import Finding
from ..versions import compare, fix_version

MAX_PACKAGES = 12
GO_TYPES = frozenset({"gobinary"})
PYTHON_PACKAGE_TYPES = frozenset({"python-pkg", "pip", "pipenv", "poetry", "uv"})
SEED_PACKAGES = frozenset({"pip", "setuptools", "wheel"})  # the venv seed of `python3 -m venv` (ensurepip)
SUMMARY_ITEMS = 4  # the packages or files that a summary names


@dataclass(frozen=True)
class Bump:
    """The fixed version of one package: the highest of the fixed versions that its findings need."""

    package: str
    installed: str
    fixed: str


def bumps(findings: list[Finding]) -> list[Bump]:
    """The fixed version of each package of the library findings, sorted by the package.

    Each finding gives the fixed version of the release line of the installed version. The highest of these
    versions fixes each finding of the package.
    """
    result: dict[str, Bump] = {}
    for finding in findings:
        if finding.fixable and not finding.os_layer:
            fixed = fix_version(finding.installed, finding.fixed)
            old = result.get(finding.package)
            if old is None or compare(fixed, old.fixed) > 0:
                result[finding.package] = Bump(finding.package, finding.installed, fixed)
    return [result[name] for name in sorted(result)]


def bump_text(findings: list[Finding]) -> str:
    """The fixed version of each package: e.g. "`requests` 2.31.0 → 2.32.4", and a note if the list is long."""
    items = bumps(findings)
    listed = ", ".join(f"`{b.package}` {b.installed} → {b.fixed}" for b in items[:MAX_PACKAGES])
    more = f" and {len(items) - MAX_PACKAGES} more (see the Trivy report)" if len(items) > MAX_PACKAGES else ""
    return listed + more


def file_paths(findings: list[Finding]) -> list[str]:
    """The files of the findings as paths in the image, sorted. A location without a slash is the name of a
    language, e.g. Python, not a file."""
    return sorted({path if path.startswith("/") else f"/{path}" for f in findings for path in f.locations
                   if "/" in path})


def files_text(findings: list[Finding]) -> str:
    """The files of the findings as paths in the image, e.g. "`/usr/local/bin/hostops`"."""
    paths = file_paths(findings)
    return listed(paths) if paths else "(the Trivy report gives the paths)"


def listed(paths: list[str]) -> str:
    """The paths in backticks, and a note if the list is long."""
    more = f" and {len(paths) - MAX_PACKAGES} more (see the Trivy report)" if len(paths) > MAX_PACKAGES else ""
    return ", ".join(f"`{path}`" for path in paths[:MAX_PACKAGES]) + more


def stdlib_note(findings: list[Finding]) -> str:
    return (" The module `stdlib` is the Go version that built the binary."
            if any(f.package == "stdlib" and f.package_type in GO_TYPES for f in findings) else "")


def vendored_steps(findings: list[Finding], where: str, source: str) -> tuple[str, ...]:
    """The packages that an SBOM lists: copies inside another package. A pin does not change them.

    ``where`` is e.g. "in the image" or "on the host". ``source`` is e.g. "the image" or "the venv".
    """
    return (f"The packages {bump_text(findings)} are copies inside another package: an SBOM {where} lists them, e.g. "
            f"`pip/_vendor/bom.cdx.json` of pip. A pin does not change them. Only a new release of that package fixes "
            f"them. If the service does not need that package, remove it from {source}.",)


def join_items(items: list[str]) -> str:
    """"a", "a and b", "a, b and c"; after SUMMARY_ITEMS items, "and N more"."""
    shown = items[:SUMMARY_ITEMS]
    if len(items) > SUMMARY_ITEMS:
        return f"{', '.join(shown)} and {len(items) - SUMMARY_ITEMS} more"
    return " and ".join([", ".join(shown[:-1]), shown[-1]]) if len(shown) > 1 else "".join(shown)


def vendored_part(prefix: str, vendored: list[Finding]) -> str:
    """E.g. "copies of certifi and urllib3 inside another package (e.g. pip)"."""
    return f"copies of {join_items([f'{prefix}{b.package}' for b in bumps(vendored)])} inside another package (e.g. pip)"


def summary_text(parts: list[str], where: str) -> str:
    """The parts of a summary and the place: "A where", "A, and B, where", "A, B, and C, where"; the first letter
    in upper case. No parts give "Update the packages where"."""
    if not parts:
        parts = ["update the packages"]
    joined = parts[0] if len(parts) == 1 else f"{', '.join(parts[:-1])}, and {parts[-1]},"
    text = f"{joined} {where}"
    return text[:1].upper() + text[1:]
