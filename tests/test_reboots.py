"""The reboots after a fix: the three approval buttons, the reboot time, a shared reboot and the checks after it."""
from __future__ import annotations

import json
import threading
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from fakes import FakeClock, FakeHost, FakePoster, FakeRegistry, make_pipeline, settings, trivy_report

from maya_cve_scanner.approvals import Approvals
from maya_cve_scanner.models import ActionStatus, FixAction
from maya_cve_scanner.pipeline import Pipeline
from maya_cve_scanner.reboots import Reboots
from maya_cve_scanner.runner import CommandResult
from maya_cve_scanner.store import Store

KERNEL = ("CVE-1", "linux-image-6.8.0-44-generic", "1", "2", "HIGH")
DOCKER = ("CVE-2", "docker-ce", "1", "2", "HIGH")


@dataclass
class Service:
    """The pipeline and its test doubles after one run. The clock starts at 22:00, the reboot time is 03:00."""

    pipeline: Pipeline
    store: Store
    reboots: Reboots
    host: FakeHost
    poster: FakePoster
    clock: FakeClock

    def fix(self, solver: str) -> FixAction:
        [action] = [a for status in ActionStatus for a in self.store.by_status(status) if a.solver == solver]
        return action

    def text(self, solver: str) -> str:
        return str(self.poster.attachment(self.fix(solver).post_id)["text"])

    def click(self, op: str, solver: str) -> str:
        """Click a button. The text of the reply."""
        action = self.fix(solver)
        body = json.dumps({"user_name": "nestor", "context": {"op": op, "action_id": action.id, "token": action.token}})
        approvals = Approvals(store=self.store, approvers=("nestor",), wake=lambda: None, posts=self.pipeline.fix_posts,
                              order=threading.Lock(), later=lambda work: work())
        return str(approvals.handle(body.encode())[1]["ephemeral_text"])

    def approve(self, op: str, solver: str = "kernel") -> None:
        assert self.click(op, solver) == "Approved."
        self.pipeline.run_approved()
        self.reboots.check()

    def reboot_requests(self) -> int:
        return self.host.jobs.count(("reboot",))


@pytest.fixture
def service(tmp_path: Path) -> Service:
    host, poster, clock = FakeHost(reboot_required=True), FakePoster(), FakeClock()
    host.scan = lambda run: CommandResult(("trivy",), 0, trivy_report(KERNEL, DOCKER), "")
    pipeline, store, reboots = make_pipeline(tmp_path=tmp_path, host=host, settings=settings(dry=False),
                                             registry=FakeRegistry("sha256:" + "2" * 64), poster=poster, clock=clock)
    pipeline.run()
    return Service(pipeline, store, reboots, host, poster, clock)


def buttons(service: Service, solver: str) -> list[str]:
    actions = service.poster.attachment(service.fix(solver).post_id)["actions"]
    assert isinstance(actions, list)
    return [str(item["name"]) for item in actions]


def test_only_a_fix_with_a_reboot_has_the_reboot_buttons(service: Service) -> None:
    assert buttons(service, "kernel") == ["Approve", "Approve and reboot now", "Approve and reboot at 03:00", "Ignore"]
    assert buttons(service, "docker_engine") == ["Approve", "Ignore"]
    assert service.click("approve_reboot_now", "docker_engine").startswith("Not changed")
    assert service.fix("docker_engine").status is ActionStatus.AWAITING


def test_approve_installs_and_does_not_reboot(service: Service) -> None:
    service.approve("approve")
    fix = service.fix("kernel")
    assert fix.status is ActionStatus.DONE and "A reboot is necessary." in fix.result
    assert service.reboot_requests() == 0


def test_reboot_now_is_done_when_the_host_restarted(service: Service) -> None:
    service.approve("approve_reboot_now")
    assert service.reboot_requests() == 1
    assert service.fix("kernel").status is ActionStatus.REBOOTING
    assert "with a reboot now." in service.text("kernel") and "The host reboots now" in service.text("kernel")
    service.clock.now += timedelta(minutes=2)
    service.reboots.check()
    assert service.fix("kernel").status is ActionStatus.REBOOTING  # the host still has the boot ID of before
    service.host.boot_id = "boot-2"
    service.reboots.check()
    assert service.fix("kernel").status is ActionStatus.DONE
    assert "The host restarted." in service.text("kernel") and service.reboot_requests() == 1


def test_a_scheduled_reboot_installs_now_and_waits_for_the_time(service: Service) -> None:
    service.approve("approve_reboot_scheduled")
    fix = service.fix("kernel")
    assert [job[0] for job in service.host.jobs] == ["upgrade-packages", "autoremove-packages"]
    assert fix.status is ActionStatus.REBOOT_WAITING and service.reboot_requests() == 0
    assert datetime.fromisoformat(fix.reboot_at) == datetime(2026, 12, 29, 3, 0, tzinfo=timezone.utc)
    assert "with a reboot at 03:00." in service.text("kernel") and "Installed at" in service.text("kernel")
    service.clock.now = datetime(2026, 12, 29, 2, 59, tzinfo=timezone.utc)
    service.reboots.check()
    assert service.reboot_requests() == 0
    service.clock.now = datetime(2026, 12, 29, 3, 0, tzinfo=timezone.utc)
    service.reboots.check()
    assert service.reboot_requests() == 1


def test_waiting_fixes_share_one_reboot(service: Service) -> None:
    service.approve("approve_reboot_scheduled")
    first = service.fix("kernel")
    service.host.scan = lambda run: CommandResult(("trivy",), 0, trivy_report(
        ("CVE-1", "linux-image-6.8.0-44-generic", "1", "3", "HIGH")), "")
    service.pipeline.run()
    [second] = service.store.by_status(ActionStatus.AWAITING)
    body = json.dumps({"user_name": "nestor", "context": {"op": "approve_reboot_scheduled", "action_id": second.id,
                                                          "token": second.token}})
    Approvals(store=service.store, approvers=("nestor",), wake=lambda: None, posts=service.pipeline.fix_posts,
              order=threading.Lock(), later=lambda work: work()).handle(body.encode())
    service.pipeline.run_approved()
    service.clock.now = datetime(2026, 12, 29, 3, 0, tzinfo=timezone.utc)
    service.reboots.check()
    assert service.reboot_requests() == 1
    service.host.boot_id = "boot-2"
    service.reboots.check()
    assert {a.id for a in service.store.by_status(ActionStatus.DONE)} >= {first.id, second.id}


def test_another_reboot_of_the_host_ends_a_waiting_fix(service: Service) -> None:
    service.approve("approve_reboot_scheduled")
    service.host.boot_id = "boot-2"
    service.reboots.check()
    assert service.fix("kernel").status is ActionStatus.DONE and service.reboot_requests() == 0


def test_a_late_reboot_moves_to_the_next_reboot_time(service: Service) -> None:
    service.approve("approve_reboot_scheduled")
    service.clock.now = datetime(2026, 12, 29, 9, 0, tzinfo=timezone.utc)
    service.reboots.check()
    fix = service.fix("kernel")
    assert service.reboot_requests() == 0 and fix.status is ActionStatus.REBOOT_WAITING
    assert datetime.fromisoformat(fix.reboot_at) == datetime(2026, 12, 30, 3, 0, tzinfo=timezone.utc)
    assert "did not start in time" in service.text("kernel")


def test_a_host_that_does_not_restart_fails_the_fix(service: Service) -> None:
    service.approve("approve_reboot_now")
    service.clock.now += timedelta(minutes=16)
    service.reboots.check()
    fix = service.fix("kernel")
    assert fix.status is ActionStatus.FAILED and "did not restart" in fix.result


def test_a_refused_reboot_fails_the_fix(service: Service) -> None:
    assert service.click("approve_reboot_now", "kernel") == "Approved."
    service.pipeline.run_approved()
    service.host.job_exit_code = 125
    service.reboots.check()
    fix = service.fix("kernel")
    assert fix.status is ActionStatus.FAILED and "the reboot did not start (125)" in fix.result


def test_no_reboot_when_apt_needs_none(service: Service) -> None:
    service.host.reboot_required = False
    service.approve("approve_reboot_now")
    assert service.fix("kernel").status is ActionStatus.DONE and service.reboot_requests() == 0


def test_no_reboot_after_a_failed_upgrade(service: Service) -> None:
    service.host.job_exit_code = 1
    service.approve("approve_reboot_now")
    assert service.fix("kernel").status is ActionStatus.FAILED and service.reboot_requests() == 0
