"""The data of a scan run: targets, findings, fix candidates and fix actions."""
from __future__ import annotations

from dataclasses import dataclass
from enum import Enum


class Risk(Enum):
    """How dangerous a problem is.

    LOW: a compromise soon is unlikely. HIGH: a compromise is likely, but an immediate action is not necessary.
    CRITICAL: a compromise can occur at any time.
    """

    LOW = "low"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        return _RISK_RANK[self]


_RISK_RANK: dict[Risk, int] = {Risk.LOW: 0, Risk.HIGH: 1, Risk.CRITICAL: 2}


class Impact(Enum):
    """What a fix does to the services.

    LOW: automatic, no interruption of a service. MEDIUM: automatic after an approval, a service stops for a time.
    HIGH: a reboot or a manual step is necessary.
    """

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


def max_risk(*values: Risk) -> Risk:
    return max(values, key=lambda value: value.rank)


def risk_from_severity(severity: str) -> Risk:
    """The risk of a Trivy severity: CRITICAL is critical, HIGH is high, each other severity is low."""
    upper = severity.upper()
    if upper == "CRITICAL":
        return Risk.CRITICAL
    if upper == "HIGH":
        return Risk.HIGH
    return Risk.LOW


class TargetKind(Enum):
    HOST = "host"
    IMAGE = "image"


class ScanMethod(Enum):
    """How Trivy reads a target."""

    ROOTFS = "rootfs"  # the host file system, read-only
    REMOTE = "remote"  # the image from its registry, by digest
    ARCHIVE = "archive"  # the local image as a tar file: the containers.run mount source image:<id>


@dataclass(frozen=True)
class ComposeRef:
    """The Compose labels of a container."""

    project: str
    service: str
    working_dir: str
    config_files: tuple[str, ...]


@dataclass(frozen=True)
class Target:
    """One thing that Trivy scans: the host, or one image."""

    id: str
    kind: TargetKind
    name: str
    method: ScanMethod
    image_ref: str = ""  # the reference that the containers use, e.g. ollama/ollama:latest
    image_id: str = ""
    digest_ref: str = ""  # repository@sha256:..., for ScanMethod.REMOTE
    containers: tuple[str, ...] = ()
    compose: tuple[ComposeRef, ...] = ()
    base_image: str = ""  # the base image from the labels of the image, e.g. ubuntu:26.04@sha256:...; else empty


@dataclass(frozen=True)
class Finding:
    """One vulnerability of one package in one target."""

    target_id: str
    vuln_id: str
    package: str
    package_type: str  # e.g. ubuntu, debian, alpine, python-pkg, node-pkg, gobinary
    installed: str
    fixed: str  # empty if no fix is known
    severity: str
    title: str = ""
    # The files of the package in the target: PkgPath of Trivy, else the Target of its result, e.g.
    # usr/local/bin/hostops for a Go binary. Empty if Trivy gives none.
    locations: tuple[str, ...] = ()
    # True if the layer of the package is the first layer of the image: the package comes from the base image.
    in_base_image: bool = False
    # True if an SBOM in the target lists the package, e.g. pip/_vendor/bom.cdx.json of pip (Trivy AnalyzedBy
    # "sbom"): the package is a copy inside another package. A pin does not change it.
    vendored: bool = False

    @property
    def risk(self) -> Risk:
        return risk_from_severity(self.severity)

    @property
    def fixable(self) -> bool:
        return self.fixed != ""

    @property
    def os_layer(self) -> bool:
        """A package of the operating system, not a library of a language."""
        return self.package_type in OS_PACKAGE_TYPES


OS_PACKAGE_TYPES = frozenset({"ubuntu", "debian", "alpine", "wolfi", "chainguard", "redhat", "centos", "rocky",
                              "alma", "amazon", "oracle", "photon", "suse", "opensuse", "opensuse.leap",
                              "opensuse.tumbleweed", "azurelinux", "cbl-mariner", "bitnami"})


@dataclass(frozen=True)
class Candidate:
    """A fix that a solver can do for some findings."""

    solver: str  # the name of the solver
    key: str  # the same fix in two runs has the same key
    target_ids: tuple[str, ...]
    findings: tuple[Finding, ...]
    impact: Impact
    summary: str  # what the fix does
    effect: str  # what the fix does to the system
    values: tuple[str, ...] = ()  # the values that the commands of the solver need, e.g. package names
    reboot: bool = False  # true: the fix is active only after a reboot of the host
    steps: tuple[str, ...] = ()  # the steps of a manual fix, exact commands where possible

    @property
    def risk(self) -> Risk:
        return max_risk(*(finding.risk for finding in self.findings))


class ActionStatus(Enum):
    PLANNED = "planned"
    AUTO = "auto"  # runs without an approval
    AWAITING = "awaiting"  # waits for an approval in Mattermost
    MANUAL = "manual"  # a person must do it; the pipeline runs nothing
    APPROVED = "approved"
    RUNNING = "running"
    REBOOT_WAITING = "waiting for a reboot"  # the commands are done; the host did not restart yet
    REBOOTING = "rebooting"  # the scanner asked for the reboot
    DONE = "done"
    FAILED = "failed"
    SUPERSEDED = "superseded"  # a later scan found another fix of the same solver for the same target
    RESOLVED = "resolved"  # a later scan did not find it any more
    IGNORED = "ignored"  # a person ignores it: a later scan does not post it again


# The first states of a fix: its root post shows its description and no status line.
FIRST_STATES = (ActionStatus.PLANNED, ActionStatus.AUTO, ActionStatus.AWAITING, ActionStatus.MANUAL)


class RebootChoice(Enum):
    """What the approver chose for a fix that needs a reboot."""

    NONE = ""  # no reboot
    NOW = "now"  # immediately after the commands
    SCHEDULED = "scheduled"  # at the reboot time of the configuration


@dataclass
class FixAction:
    """A fix of a run, with its state."""

    id: str
    run_id: str
    key: str  # the same fix in two runs has the same key
    solver: str  # the name of the solver
    target_ids: tuple[str, ...]
    values: tuple[str, ...]  # the values that the commands of the solver need, e.g. package names
    risk: Risk
    impact: Impact
    summary: str
    effect: str
    manual_steps: tuple[str, ...]
    finding_keys: tuple[str, ...]
    status: ActionStatus = ActionStatus.PLANNED
    manual: bool = False  # a person does the steps; the solver has no command
    reboot: bool = False  # the fix is active only after a reboot of the host
    post_id: str = ""  # the root post of the fix in Mattermost
    dry: bool = False  # a fix of a dry run: it runs no command
    approved_line: str = ""  # the approval, e.g. "Approved at … by …"; empty without an approval
    status_line: str = ""  # the last other state change, e.g. "Done at …"; empty in the first state
    description_post_id: str = ""  # the reply with the description, after the fix left its first state
    target_name: str = ""  # the short name for the header, e.g. host or nextcloud-aio (9 containers)
    target_text: str = ""  # each container of the targets
    token: str = ""
    approved_by: str = ""
    approved_at: str = ""  # ISO 8601, UTC
    result: str = ""
    reboot_choice: RebootChoice = RebootChoice.NONE
    reboot_at: str = ""  # ISO 8601: the time of the planned reboot; while it reboots, the time of the request
    boot_id: str = ""  # the boot of the host in which the commands ran


def finding_key(finding: Finding) -> str:
    return f"{finding.target_id}|{finding.package}|{finding.vuln_id}"
