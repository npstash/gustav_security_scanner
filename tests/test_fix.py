"""Fix commands, approvals, schedule and configuration."""
from __future__ import annotations

import json
import threading
from dataclasses import replace
from datetime import datetime
from pathlib import Path

import pytest
import yaml
from fakes import FakeHost, FakePoster

from maya_cve_scanner.approvals import Approvals
from maya_cve_scanner.config import ConfigError, parse
from maya_cve_scanner.executor import Executor
from maya_cve_scanner.fixposts import FixPosts
from maya_cve_scanner.mattermost import ApiPoster
from maya_cve_scanner.models import ActionStatus, FixAction, Impact, RebootChoice, Risk
from maya_cve_scanner.reboots import next_time
from maya_cve_scanner.solvers import FixError
from maya_cve_scanner.store import Store, StoreError


def action(solver: str = "host_packages", packages: tuple[str, ...] = ("openssl",),
           status: ActionStatus = ActionStatus.AWAITING, targets: tuple[str, ...] = ("host",),
           action_id: str = "a1", token: str = "tok", dry: bool = False) -> FixAction:
    return FixAction(id=action_id, run_id="r1", key=f"k-{action_id}", solver=solver, manual=status is ActionStatus.MANUAL, target_ids=targets,
                     values=packages, risk=Risk.HIGH, impact=Impact.MEDIUM, summary="s", effect="e",
                     manual_steps=(), finding_keys=(), status=status, token=token, post_id=f"post-{action_id}",
                     dry=dry)


def executor(host: FakeHost | None = None) -> Executor:
    return Executor(host or FakeHost())


def test_apt_fix_runs_only_the_upgrade_of_the_packages() -> None:
    host = FakeHost(reboot_required=True)
    fix = executor(host)
    outcome = fix.execute(action(), fix.prepare(action()))
    assert outcome.ok, outcome.text
    assert host.jobs == [("upgrade-packages", "openssl")]
    assert outcome.text.splitlines()[-1] == "A reboot is necessary."


def test_a_kernel_fix_runs_autoremove_and_other_apt_fixes_do_not() -> None:
    host = FakeHost()
    fix = executor(host)
    kernel = action("kernel", packages=("linux-generic", "linux-image-generic"))
    outcome = fix.execute(kernel, fix.prepare(kernel))
    assert host.jobs == [("upgrade-packages", "linux-generic", "linux-image-generic"), ("autoremove-packages",)]
    assert outcome.ok and sum("reboot" in line for line in outcome.text.splitlines()) == 1
    assert len(executor().prepare(action(packages=("openssl",)))) == 1


def test_remove_old_kernels_runs_autoremove() -> None:
    host = FakeHost()
    fix = executor(host)
    old = action("old_kernels", ())
    assert fix.execute(old, fix.prepare(old)).ok and host.jobs == [("autoremove-packages",)]


def test_a_failed_step_stops_the_fix() -> None:
    host = FakeHost(job_exit_code=100)
    fix = executor(host)
    kernel = action("kernel", packages=("linux-generic",))
    outcome = fix.execute(kernel, fix.prepare(kernel))
    assert not outcome.ok and outcome.text.startswith("failed (100): upgrade-packages")
    assert host.jobs == [("upgrade-packages", "linux-generic")]       # no autoremove after the failure


def test_apt_fix_refuses_a_bad_package_name() -> None:
    with pytest.raises(FixError):
        executor().prepare(action(packages=("openssl; rm -rf /",)))


def test_apt_fix_refuses_an_empty_package_list() -> None:
    with pytest.raises(FixError, match="no packages"):
        executor().prepare(action(packages=()))


def test_a_dry_fix_runs_no_command() -> None:
    host = FakeHost()
    fix_executor = executor(host)
    fix = action(dry=True)
    steps = fix_executor.prepare(fix)
    assert steps[0].display.startswith("upgrade-packages: apt-get update")
    outcome = fix_executor.execute(fix, steps)
    assert outcome.ok and outcome.text == "none - dry run" and host.jobs == []


def test_pull_recreate_uses_the_compose_labels_of_the_current_containers() -> None:
    host = FakeHost()
    host.add("ollama", "sha256:1", "ollama/ollama", "ollama", "ollama", digests=("ollama/ollama@sha256:" + "1" * 64,))
    host.add("ollama-web", "sha256:1", "ollama/ollama", "ollama", "web")
    host.add("other", "sha256:1", "ollama/ollama", "other", "x")
    fix_executor = executor(host)
    fix = action("rebuilt_image", (), targets=("image-ollama-ollama",))
    outcome = fix_executor.execute(fix, fix_executor.prepare(fix))
    assert outcome.ok, outcome.text
    assert host.jobs == [("update-compose-services", "ollama", "ollama", "web"),
                         ("update-compose-services", "other", "x")]


def test_pull_recreate_refuses_a_bad_project_name() -> None:
    host = FakeHost()
    host.add("x", "sha256:1", "x/x", "Bad Project", "x", digests=("x/x@sha256:" + "1" * 64,))
    with pytest.raises(FixError, match="Compose project name"):
        executor(host).prepare(action("rebuilt_image", (), targets=("image-x-x",)))


def test_pull_recreate_stops_if_the_target_is_gone() -> None:
    with pytest.raises(FixError, match="no Compose container"):
        executor().prepare(action("rebuilt_image", (), targets=("image-gone",)))


def test_a_manual_fix_and_an_unknown_solver_have_no_command() -> None:
    with pytest.raises(FixError, match="has no command"):
        executor().prepare(action("own_libraries", ()))
    with pytest.raises(FixError, match="no solver has the name gone"):
        executor().prepare(action("gone", ()))


ORDER = threading.Lock()


def approvals(tmp_path: Path) -> tuple[Store, Approvals, list[int], FakePoster]:
    store = Store(tmp_path / "state.db")
    woken: list[int] = []
    poster = FakePoster()
    handler = Approvals(store, ("nestor",), lambda: woken.append(1), FixPosts(store, poster, "http://cb", (3, 0)), ORDER,
                        lambda work: work())
    return store, handler, woken, poster


def add(store: Store, poster: FakePoster, fix: FixAction) -> FixAction:
    post_id = poster.post({"text": "request"})
    store.add_action(replace(fix, post_id=post_id))
    return replace(fix, post_id=post_id)


def request(user: str, context: dict[str, object]) -> bytes:
    return json.dumps({"user_name": user, "context": context}).encode()


def test_approve_with_the_right_token(tmp_path: Path) -> None:
    store, handler, woken, poster = approvals(tmp_path)
    fix = add(store, poster, action())
    status, reply = handler.handle(request("nestor", {"op": "approve", "action_id": "a1", "token": "tok"}))
    assert status == 200 and woken and not ORDER.locked()
    assert poster.replies[fix.post_id] == ["risk: 🟠 high, impact: 🟠 medium, target: -\ninfo: e"]  # the description
    root = poster.attachment(fix.post_id)
    approval, queued = str(root["text"]).split("\n")
    assert approval.startswith("**Approved at ") and approval.endswith(" by nestor.**")
    assert queued.startswith("**Queued at ")
    assert "actions" not in root                                       # the button is gone
    approved = store.get("a1")
    assert approved is not None and approved.status is ActionStatus.APPROVED and approved.approved_by == "nestor"
    status, reply = handler.handle(request("nestor", {"op": "approve", "action_id": "a1", "token": "tok"}))
    assert "Not changed" in json.dumps(reply) and not ORDER.locked() and len(poster.replies[fix.post_id]) == 1


def test_approve_refuses_a_wrong_token_and_other_users(tmp_path: Path) -> None:
    store, handler, woken, poster = approvals(tmp_path)
    add(store, poster, action())
    status, _ = handler.handle(request("nestor", {"op": "approve", "action_id": "a1", "token": "bad"}))
    assert status == 403 and not ORDER.locked()
    status, _ = handler.handle(request("mallory", {"op": "approve", "action_id": "a1", "token": "tok"}))
    stored = store.get("a1")
    assert stored is not None and stored.status is ActionStatus.AWAITING and not woken and not poster.replies
    status, _ = handler.handle(request("nestor", {"op": "approve_all", "action_id": "a1", "token": "tok"}))
    assert status == 400


class FailingStore(Store):
    """A store that cannot change the state of a fix."""

    def transition(self, action_id: str, old: tuple[ActionStatus, ...], new: ActionStatus,
                   approved_by: str | None = None, result: str | None = None,
                   reboot_choice: RebootChoice | None = None) -> bool:
        raise StoreError("the database is not writable")


def test_a_store_error_of_a_click_does_not_block_the_next_click(tmp_path: Path) -> None:
    store = FailingStore(path=tmp_path / "state.db")
    poster = FakePoster()
    order = threading.Lock()
    handler = Approvals(store=store, approvers=("nestor",), wake=lambda: None,
                        posts=FixPosts(store=store, poster=poster, callback_url="http://cb", reboot_time=(3, 0)), order=order,
                        later=lambda work: work())
    add(store=store, poster=poster, fix=action())
    click = request(user="nestor", context={"op": "approve", "action_id": "a1", "token": "tok"})
    with pytest.raises(StoreError):
        handler.handle(body=click)
    assert not order.locked()
    stored = store.get(action_id="a1")
    assert stored is not None and stored.status is ActionStatus.AWAITING and not poster.replies


def test_mark_done_ticks_a_manual_fix(tmp_path: Path) -> None:
    store, handler, woken, poster = approvals(tmp_path)
    fix = add(store, poster, action(solver="own_libraries", status=ActionStatus.MANUAL))
    status, _ = handler.handle(request("nestor", {"op": "approve", "action_id": "a1", "token": "tok"}))
    assert "Not changed" in json.dumps(_) and not poster.replies     # a manual fix has no approval
    status, _ = handler.handle(request("nestor", {"op": "mark_done", "action_id": "a1", "token": "tok"}))
    assert status == 200 and not woken and not ORDER.locked()
    assert poster.replies[fix.post_id][0].startswith("risk: ")       # only the description
    root = poster.attachment(fix.post_id)
    assert str(root["title"]).startswith("✅ ") and "actions" not in root
    assert str(root["text"]).startswith("**Marked done at ") and str(root["text"]).endswith(" by nestor.**")
    done = store.get("a1")
    assert done is not None and done.status is ActionStatus.DONE


def test_the_next_time_is_today_or_tomorrow() -> None:
    assert next_time(datetime(2026, 11, 22, 21, 0), 22, 0) == datetime(2026, 11, 22, 22, 0)
    assert next_time(datetime(2026, 11, 22, 22, 0), 22, 0) == datetime(2026, 11, 23, 22, 0)


CONFIG = """\
schedule: "off"
limits: {approve: 20, manual: 20}
approvers: [nestor]
listen: {host: 0.0.0.0, port: 8080}
mattermost:
  base_url: http://mattermost:8065
  channel: my-team:security-alerts
  callback_url: http://maya_cve_scanner:8080/mattermost/action
  token_secret: mattermost_token
  mention_on_critical: all
trivy:
  image: aquasec/trivy:<version>@sha256:<index digest>
  timeout: 30m
  hidden_paths: [/home, /root, /mnt, /media, /var/lib/docker, /proc, /sys, /run]
docker:
  hostops: /run/maya/hostops.sock
  aio_mastercontainer: nextcloud-aio-mastercontainer
  aio_image_prefix: ghcr.io/nextcloud-releases/
deployment:
  workspace_folder: projects/deployment_h
  host_clone: <host clone>
  host_name: h
  local_images:
    app: {project_folder: projects/g/app, deploy_folder: app}
log_level: INFO
credentials:
  vault: vault-example
  socket: /run/example/maya-creds-vaultkeeper-daemon.sock
  secrets:
    mattermost_token: {system: Example Mattermost 01, key: token, env: MAYA_CVE_SCANNER_MATTERMOST_TOKEN}
"""


def test_the_configuration_needs_a_digest() -> None:
    raw = yaml.safe_load(CONFIG)
    raw["deployment"]["host_clone"] = "/home/u/repos/deployment_h"
    with pytest.raises(ConfigError, match="digest"):
        parse(raw)
    raw["trivy"]["image"] = "aquasec/trivy:0.76.2@sha256:" + "b" * 64
    assert parse(raw).schedule is None
    raw["schedule"] = "22:00"
    assert parse(raw).schedule == (22, 0)
    del raw["schedule"]
    assert parse(raw).schedule is None                     # the deployment sets the time
    assert parse(raw).reboot_time == (3, 0)
    raw["reboot_time"] = "04:30"
    assert parse(raw).reboot_time == (4, 30)
    raw["reboot_time"] = "off"
    with pytest.raises(ConfigError, match="reboot_time: expected HH:MM"):
        parse(raw)


def test_the_hostops_socket_has_a_default_and_is_required() -> None:
    raw = yaml.safe_load(CONFIG)
    raw["trivy"]["image"] = "aquasec/trivy:0.76.2@sha256:" + "b" * 64
    raw["deployment"]["host_clone"] = "/home/u/repos/deployment_h"
    assert parse(raw).docker.hostops == "/run/maya/hostops.sock"
    del raw["docker"]["hostops"]
    assert parse(raw).docker.hostops == "/run/maya/hostops.sock"
    for bad in ("", "hostops.sock"):
        raw["docker"]["hostops"] = bad
        with pytest.raises(ConfigError, match="docker.hostops"):
            parse(raw)


class FakeApi(ApiPoster):
    """The REST API of Mattermost with two pages of posts: bot posts, a bot reply to a user post, user posts."""

    def __init__(self) -> None:
        super().__init__("http://mm", "token", "team:channel")
        self.deleted: list[str] = []
        self.pages = [{"posts": {"r1": {"id": "r1", "user_id": "bot", "root_id": ""},
                                 "a1": {"id": "a1", "user_id": "bot", "root_id": "r1"},
                                 "u1": {"id": "u1", "user_id": "nestor", "root_id": ""}}},
                      {"posts": {"a2": {"id": "a2", "user_id": "bot", "root_id": "u1"},
                                 "u2": {"id": "u2", "user_id": "nestor", "root_id": "r1"}}},
                      {"posts": {}}]

    def _call(self, method: str, path: str, body: object | None = None) -> object:
        if path == "/api/v4/users/me":
            return {"id": "bot", "username": "security-scan"}
        if "/teams/name/" in path:
            return {"id": "c1"}
        if method == "GET":
            return self.pages[int(path.split("page=")[1].split("&")[0])]
        assert method == "DELETE"
        self.deleted.append(path.rsplit("/", 1)[-1])
        return None


def test_clear_deletes_only_the_posts_of_the_bot() -> None:
    api = FakeApi()
    assert api.delete_own_posts() == 2
    assert api.deleted == ["r1", "a2"]                     # the reply a1 goes with its root post r1
