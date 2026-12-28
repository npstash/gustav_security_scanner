"""Test doubles: a host access in memory, and a poster that keeps the messages."""
from __future__ import annotations

import json
import threading
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from pathlib import Path

from maya_creds import FakeSecret

from maya_cve_scanner.config import Folders, SecretRef, Settings, parse
from maya_cve_scanner.executor import Executor
from maya_cve_scanner.fixposts import FixPosts
from maya_cve_scanner.host import (ComposeServices, ContainerInfo, ContainerRun, HostAccess, ImageInfo, Step,
                                   StepResult)
from maya_cve_scanner.lock import HostLock
from maya_cve_scanner.mattermost import Poster
from maya_cve_scanner.models import Candidate, Finding, Target
from maya_cve_scanner.pipeline import Pipeline
from maya_cve_scanner.reboots import Reboots
from maya_cve_scanner.registry import ImageName, Registry
from maya_cve_scanner.runner import CommandResult
from maya_cve_scanner.solvers import Facts, solve
from maya_cve_scanner.store import Store
from maya_cve_scanner.upstream import BaseImageCheck, ImageUpdate

Scan = Callable[[ContainerRun], CommandResult]
Job = tuple[str, ...]  # an operation of a fix and its values, e.g. ("upgrade-packages", "openssl")


def _empty_scan(run: ContainerRun) -> CommandResult:
    return CommandResult(("hostops", "run-container", run.image), 0, json.dumps({"Results": []}), "")


@dataclass
class FakeHost(HostAccess):
    """The host access in memory. ``scan`` gives the result of each Trivy container. ``jobs`` keeps each operation
    of a fix that ran; ``runs`` keeps each container."""

    containers_list: list[ContainerInfo] = field(default_factory=list)
    image_info: dict[str, ImageInfo] = field(default_factory=dict)
    scan: Scan = _empty_scan
    job_exit_code: int = 0
    reboot_required: bool = False
    boot_id: str = "boot-1"
    runs: list[ContainerRun] = field(default_factory=list)
    jobs: list[Job] = field(default_factory=list)

    def add(self, name: str, image_id: str, image_ref: str, project: str = "", service: str = "",
            digests: tuple[str, ...] = ()) -> None:
        """A container and its image. With ``project``: the Compose labels. An image that is known keeps its data."""
        labels: dict[str, str] = {}
        if project:
            labels = {"com.docker.compose.project": project, "com.docker.compose.service": service,
                      "com.docker.compose.project.working_dir": f"/home/u/containers/{project}",
                      "com.docker.compose.project.config_files": f"/home/u/containers/{project}/compose.yaml"}
        self.containers_list.append(ContainerInfo(name, image_ref, image_id, labels))
        self.image_info.setdefault(image_id, ImageInfo(image_id, (), digests))

    def containers(self) -> list[ContainerInfo]:
        return list(self.containers_list)

    def images(self, image_ids: list[str]) -> dict[str, ImageInfo]:
        return {i: self.image_info[i] for i in image_ids if i in self.image_info}

    def run_container(self, run: ContainerRun) -> CommandResult:
        self.runs.append(run)
        return self.scan(run)

    def _step(self, job: Job, display: str, report_reboot: bool) -> Step:
        def run() -> StepResult:
            self.jobs.append(job)
            if self.job_exit_code != 0 or not report_reboot:
                return StepResult(self.job_exit_code, "done")
            return StepResult(0, "done", self.reboot_required)
        return Step(display=display, run=run)

    def upgrade_steps(self, packages: tuple[str, ...], autoremove: bool) -> list[Step]:
        steps = [self._step(("upgrade-packages", *packages), "upgrade-packages: apt-get update, then apt-get install "
                            "--only-upgrade " + " ".join(packages), report_reboot=not autoremove)]
        return steps + (self.autoremove_steps() if autoremove else [])

    def autoremove_steps(self) -> list[Step]:
        return [self._step(("autoremove-packages",), "autoremove-packages: apt-get autoremove --purge -y",
                           report_reboot=True)]

    def compose_steps(self, project: ComposeServices) -> list[Step]:
        return [self._step(("update-compose-services", project.project, *project.services),
                           f"update-compose-services: project {project.project}, services "
                           f"{' '.join(project.services)}", report_reboot=False)]

    def reboot(self) -> StepResult:
        self.jobs.append(("reboot",))
        return StepResult(self.job_exit_code, "done")


class FakePoster(Poster):
    """Keeps the posts of the channel: post ID -> message, and the replies of each root post."""

    def __init__(self) -> None:
        self.messages: list[dict[str, object]] = []  # each root post, in order, also a deleted one
        self.channel: dict[str, dict[str, object]] = {}
        self._replies: dict[str, tuple[str, str]] = {}  # reply ID -> (root post ID, text)
        self.deleted: list[str] = []
        self.log: list[tuple[str, str]] = []  # (post, reply, update or delete; the post ID)
        self._next = 0

    def post(self, payload: dict[str, object], root_id: str = "") -> str:
        self._next += 1
        post_id = f"p{self._next}"
        if root_id:
            assert root_id in self.channel, root_id
            self._replies[post_id] = (root_id, str(payload["text"]))
            self.log.append(("reply", root_id))
        else:
            self.messages.append(payload)
            self.channel[post_id] = payload
            self.log.append(("post", post_id))
        return post_id

    def update(self, post_id: str, payload: dict[str, object]) -> None:
        assert post_id in self.channel, post_id
        self.channel[post_id] = payload
        self.log.append(("update", post_id))

    def delete(self, post_id: str) -> None:
        """A root post takes its replies with it, as in Mattermost."""
        assert post_id in self.channel or post_id in self._replies, post_id
        self.channel.pop(post_id, None)
        self._replies.pop(post_id, None)
        for reply_id in [r for r, (root, _) in self._replies.items() if root == post_id]:
            del self._replies[reply_id]
        self.deleted.append(post_id)
        self.log.append(("delete", post_id))

    def permalink(self, post_id: str) -> str:
        return f"https://mm.example/home-ops/pl/{post_id}"

    @property
    def replies(self) -> dict[str, list[str]]:
        """Root post ID -> the texts of its replies, in order."""
        result: dict[str, list[str]] = {}
        for root, text in self._replies.values():
            result.setdefault(root, []).append(text)
        return result

    def attachment(self, post_id: str) -> dict[str, object]:
        attachments = self.channel[post_id]["attachments"]
        assert isinstance(attachments, list)
        first = attachments[0]
        assert isinstance(first, dict)
        return first

    def text_of(self, post_id: str) -> str:
        return json.dumps(self.channel[post_id], ensure_ascii=False)

    def texts(self) -> str:
        return "\n".join(json.dumps(m, ensure_ascii=False) for m in self.messages)


DIGEST = "aquasec/trivy:0.76.2@sha256:" + "a" * 64
# The secrets of the configuration of the tests, and their values in the fake credential store. The names are invented.
VAULT = "vault-example"
SECRETS = {
    "mattermost_token": SecretRef(system="Example Mattermost 01", key="token",
                                  env="MAYA_CVE_SCANNER_MATTERMOST_TOKEN"),
}
SECRET_VALUES = {"mattermost_token": "token-1"}
FAKE_SECRETS = [FakeSecret(vault=VAULT, system=SECRETS[name].system, key=SECRETS[name].key, value=value)
                for name, value in SECRET_VALUES.items()]


def settings(dry: bool = True) -> Settings:
    """``dry``: as scan --dry-run."""
    return replace(parse({
        "schedule": "22:00",
        "approvers": ["nestor"],
        "mattermost": {"base_url": "http://mattermost:8065", "channel": "home-ops:security-alerts",
                       "callback_url": "http://maya_cve_scanner:8080/mattermost/action"},
        "trivy": {"image": DIGEST, "hidden_paths": ["/home", "/var/lib/docker"]},
        "deployment": {"workspace_folder": "projects/deployment_h", "host_clone": "/home/u/repos/deployment_h",
                       "host_name": "h",
                       "local_images": {"example_broker": {"project_folder": "projects/example/example_broker",
                                                         "deploy_folder": "example_broker"},
                                        "maya_cve_scanner": {"project_folder": "projects/maya/maya_cve_scanner",
                                                             "deploy_folder": "maya_cve_scanner"}}},
        "credentials": {"vault": VAULT, "socket": "/run/example/maya-creds-vaultkeeper-daemon.sock", "secrets": {
            name: {"system": ref.system, "key": ref.key, "env": ref.env} for name, ref in SECRETS.items()}},
    }), dry_run=dry)


@dataclass
class FakeClock:
    now: datetime = datetime(2026, 12, 28, 22, 0, tzinfo=timezone.utc)


def trivy_report(*vulns: tuple[str, str, str, str, str], package_type: str = "ubuntu", target: str = "t") -> str:
    """(id, package, installed, fixed, severity) for each vulnerability."""
    return json.dumps({"Results": [{"Target": target, "Type": package_type, "Vulnerabilities": [
        {"VulnerabilityID": v[0], "PkgName": v[1], "InstalledVersion": v[2], "FixedVersion": v[3],
         "Severity": v[4], "Title": f"title of {v[0]}"} for v in vulns]}]})


class FakeRegistry(Registry):
    """Each tag has the digest of `digests`, else `default`."""

    def __init__(self, default: str, tags: list[str] | None = None, digests: dict[str, str] | None = None) -> None:
        self.default = default
        self.tag_list = tags or []
        self.digests = digests or {}

    def digest(self, image: ImageName, tag: str) -> str:
        return self.digests.get(tag, self.default)

    def tags(self, image: ImageName) -> list[str]:
        return list(self.tag_list)


def candidates(targets: list[Target], findings: list[Finding], settings: Settings,
               updates: dict[str, ImageUpdate] | None = None, running_kernel: str = "",
               bases: dict[str, BaseImageCheck] | None = None) -> list[Candidate]:
    """The fixes of all solvers."""
    return solve(facts=Facts(targets=targets, settings=settings, updates=updates or {}, bases=bases or {},
                             running_kernel=running_kernel), findings=findings).candidates


def make_pipeline(tmp_path: Path, host: FakeHost, settings: Settings, registry: Registry,
                  poster: FakePoster | None = None, running_kernel: str = "",
                  clock: FakeClock | None = None) -> tuple[Pipeline, Store, Reboots]:
    """A pipeline with test doubles. A second pipeline with the same tmp_path and poster shares the state."""
    folders = Folders(tmp_path / "c", tmp_path / "d", tmp_path / "s", tmp_path / "k", "/hc-trivy")
    store = Store(path=folders.data / "state.db")
    posts = FixPosts(store=store, poster=poster or FakePoster(), callback_url="http://cb",
                     reboot_time=settings.reboot_time)
    lock, order, time = HostLock(path=tmp_path / "host.lock"), threading.Lock(), clock or FakeClock()
    reboots = Reboots(host=host, store=store, posts=posts, lock=lock, order=order, hour=settings.reboot_time[0],
                      minute=settings.reboot_time[1], boot_id=lambda: host.boot_id, now=lambda: time.now,
                      sleep=lambda seconds: None)
    return Pipeline(host=host, settings=settings, folders=folders, store=store, fix_posts=posts,
                    executor=Executor(host=host), lock=lock, order=order, registry=registry, reboots=reboots,
                    running_kernel=lambda: running_kernel), store, reboots
