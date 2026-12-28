"""The reboots of the host after the fixes that need one.

A fix waits for its reboot after its commands. All fixes that wait share the next reboot of the host, also a reboot
that the scanner did not ask for. The boot ID of the kernel shows that the host restarted.
"""
from __future__ import annotations

import logging
import threading
import time
from collections.abc import Callable
from datetime import datetime, timedelta
from pathlib import Path

from .fixposts import FixPosts
from .host import HostAccess
from .lock import HostLock
from .mattermost import output_reply, stamp
from .models import ActionStatus, FixAction, RebootChoice
from .store import Store

log = logging.getLogger(__name__)

BOOT_ID = Path("/proc/sys/kernel/random/boot_id")  # a container shares the kernel of the host
WAITING = (ActionStatus.REBOOT_WAITING, ActionStatus.REBOOTING)
LATE = timedelta(minutes=30)  # a reboot that is later than this moves to the next reboot time
TIMEOUT = timedelta(minutes=15)  # from the request to the restart of the host
HOLD_SECONDS = 60.0  # no scan and no fix starts between the request and the restart


def read_boot_id() -> str:
    return BOOT_ID.read_text(encoding="ascii").strip()


def local_now() -> datetime:
    return datetime.now().astimezone()


def next_time(now: datetime, hour: int, minute: int) -> datetime:
    """The next time HH:MM after `now`, in the time zone of `now`."""
    candidate = now.replace(hour=hour, minute=minute, second=0, microsecond=0)
    return candidate if candidate > now else candidate + timedelta(days=1)


class Reboots:
    def __init__(self, host: HostAccess, store: Store, posts: FixPosts, lock: HostLock, order: threading.Lock,
                 hour: int, minute: int, boot_id: Callable[[], str] = read_boot_id,
                 now: Callable[[], datetime] = local_now, sleep: Callable[[float], None] = time.sleep) -> None:
        """``order`` is the lock of the fix posts. ``hour`` and ``minute``: the reboot time of the configuration."""
        self._host = host
        self._store = store
        self._posts = posts
        self._lock = lock
        self._order = order
        self._hour = hour
        self._minute = minute
        self._boot_id = boot_id
        self._now = now
        self._sleep = sleep

    def _next(self, now: datetime) -> datetime:
        return next_time(now=now, hour=self._hour, minute=self._minute)

    def add(self, action: FixAction, output: str) -> None:
        """The commands of the fix are done, and the host needs a reboot. The fix waits for it."""
        now = self._now()
        at = now if action.reboot_choice is RebootChoice.NOW else self._next(now=now)
        self._store.set_reboot(action_id=action.id, at=at.isoformat(), boot_id=self._boot_id())
        self._store.transition(action.id, (ActionStatus.RUNNING,), ActionStatus.REBOOT_WAITING, result=output)
        self._posts.change(action.id, f"Installed at {stamp(now)}. The host reboots at {stamp(at)}.", output_reply(output))

    def check(self) -> None:
        """End the fixes whose reboot is over. Start the reboot that is due."""
        now = self._now()
        with self._order:
            self._finish(now=now)
            due = self._due(now=now)
            if due and now - min(datetime.fromisoformat(action.reboot_at) for action in due) > LATE:
                self._move(due=due, now=now)
                return
        if due:
            self._reboot()

    def _due(self, now: datetime) -> list[FixAction]:
        return [action for action in self._store.by_status(ActionStatus.REBOOT_WAITING)
                if datetime.fromisoformat(action.reboot_at) <= now]

    def _finish(self, now: datetime) -> None:
        boot_id = self._boot_id()
        for action in self._store.by_status(*WAITING):
            if action.boot_id != boot_id:
                if self._store.transition(action.id, WAITING, ActionStatus.DONE):
                    self._posts.change(action.id, f"Done at {stamp(now)}. The host restarted.")
            elif action.status is ActionStatus.REBOOTING and now - datetime.fromisoformat(action.reboot_at) > TIMEOUT:
                self._fail(action=action, output="the host did not restart after the request")

    def _fail(self, action: FixAction, output: str) -> None:
        if self._store.transition(action.id, WAITING, ActionStatus.FAILED, result=output):
            self._posts.change(action.id, f"Failed at {stamp(self._now())}.", output_reply(output))

    def _move(self, due: list[FixAction], now: datetime) -> None:
        """The scanner did not run at the time of the reboot: do not reboot at a time that nobody expects."""
        at = self._next(now=now)
        for action in due:
            self._store.set_reboot(action_id=action.id, at=at.isoformat(), boot_id=action.boot_id)
            self._posts.change(action.id, f"The reboot did not start in time. The host reboots at {stamp(at)}.")

    def _reboot(self) -> None:
        with self._lock:
            with self._order:
                now = self._now()
                due = self._due(now=now)
                for action in due:
                    self._store.set_reboot(action_id=action.id, at=now.isoformat(), boot_id=action.boot_id)
                    self._store.transition(action.id, (ActionStatus.REBOOT_WAITING,), ActionStatus.REBOOTING)
                    self._posts.change(action.id, f"The host reboots now, at {stamp(now)}.")
                log.info("reboot of the host for %d fixes", len(due))
                result = self._host.reboot()
                if not result.ok:
                    for action in due:
                        self._fail(action=action, output=f"the reboot did not start ({result.returncode}): "
                                                         f"{result.tail()}")
                    return
            self._sleep(HOLD_SECONDS)
