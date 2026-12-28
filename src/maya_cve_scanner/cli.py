"""Command line of the service.

    python -m maya_cve_scanner serve   the daily scan, the approval listener and the fix worker (default)
    python -m maya_cve_scanner scan [--dry-run]
                                       one scan run now, with the reports and the automatic fixes; then stop.
                                       --dry-run: this run makes dry fixes; they run no command.
                                       The approvals go to the listener of the running service.
    python -m maya_cve_scanner check   load the configuration and the secret; post nothing
    python -m maya_cve_scanner clear   delete each post of the bot in the channel; the state database stays
"""
from __future__ import annotations

import argparse
from dataclasses import replace
import logging
import signal
import sys
import threading
from types import FrameType

from maya_hostops_client import hostops_client
from maya_creds import CredentialStore, CredentialStoreError, CredentialStoreFactory

from .config import ConfigError, Credentials, Folders, Settings, environment, load
from .executor import Executor
from .fixposts import FixPosts
from .hostops import HostopsHost
from .lock import HostLock
from .mattermost import ApiPoster, PostError
from .pipeline import Pipeline
from .reboots import Reboots
from .registry import HttpRegistry
from .service import Service
from .store import Store, StoreError

log = logging.getLogger("maya_cve_scanner")


def _logging(level: str, folders: Folders | None) -> None:
    handlers: list[logging.Handler] = [logging.StreamHandler(sys.stderr)]
    if folders is not None:
        folders.state.mkdir(parents=True, exist_ok=True)
        handlers.append(logging.FileHandler(folders.state / "maya_cve_scanner.log", encoding="utf-8"))
    logging.basicConfig(level=level, handlers=handlers, force=True,
                        format="%(asctime)s %(levelname)s %(name)s: %(message)s")


def preload(credentials_store: CredentialStore, creds: Credentials) -> None:
    """Preload each secret of ``creds`` into the store. A missing secret raises SecretNotFoundError."""
    with credentials_store.preload() as block:
        for ref in creds.secrets.values():
            block.read(vault=creds.vault, system=ref.system, key=ref.key, env=ref.env)


def read_secret(credentials_store: CredentialStore, creds: Credentials, name: str) -> str:
    """The value of the secret ``name`` of ``creds``."""
    ref = creds.secrets[name]
    return credentials_store.get_secret(vault=creds.vault, system=ref.system, key=ref.key)


def _build(settings: Settings, folders: Folders,
           credentials_store: CredentialStore) -> tuple[Store, Pipeline, ApiPoster, Reboots]:
    creds = settings.credentials
    mm = settings.mattermost
    poster = ApiPoster(mm.base_url, read_secret(credentials_store, creds, mm.token_secret), mm.channel)
    log.info("host access: hostops at %s", settings.docker.hostops)
    host = HostopsHost(hostops_client(settings.docker.hostops))
    store = Store(folders.data / "state.db")
    lock = HostLock(folders.data / "host.lock")
    posts = FixPosts(store=store, poster=poster, callback_url=mm.callback_url, reboot_time=settings.reboot_time)
    order = threading.Lock()
    reboots = Reboots(host=host, store=store, posts=posts, lock=lock, order=order, hour=settings.reboot_time[0],
                      minute=settings.reboot_time[1])
    pipeline = Pipeline(host=host, settings=settings, folders=folders, store=store, fix_posts=posts,
                        executor=Executor(host=host), lock=lock, order=order, registry=HttpRegistry(), reboots=reboots)
    return store, pipeline, poster, reboots


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="maya_cve_scanner")
    parser.add_argument("command", nargs="?", default="serve", choices=["serve", "scan", "check", "clear"])
    parser.add_argument("--dry-run", action="store_true", help="scan: make dry fixes in this run; they run no command")
    args = parser.parse_args(argv)
    folders = Folders.from_env(environment())
    _logging("INFO", None)
    try:
        settings = load(folders)
        if args.dry_run:
            if args.command != "scan":
                raise ConfigError("--dry-run works only with scan")
            settings = replace(settings, dry_run=True)
        _logging(settings.log_level, folders)
        credentials_store = CredentialStoreFactory.default(socket=settings.credentials.socket)
        preload(credentials_store, settings.credentials)
        store, pipeline, poster, reboots = _build(settings, folders, credentials_store)
    except (ConfigError, CredentialStoreError, PostError, StoreError, OSError) as exc:
        log.error("start failed: %s", exc)
        return 1
    if args.command == "check":
        try:
            bot = poster.check()
        except PostError as exc:
            log.error("check failed: %s", exc)
            return 1
        log.info("configuration and secrets are valid; Mattermost user %s, channel %s",
                 bot, settings.mattermost.channel)
        return 0
    if args.command == "clear":
        try:
            count = poster.delete_own_posts()
        except PostError as exc:
            log.error("clear failed: %s", exc)
            return 1
        log.info("deleted %d posts of the bot in the channel %s", count, settings.mattermost.channel)
        return 0
    if args.command == "scan":
        pipeline.run()
        return 0
    service = Service(settings, store, pipeline, poster, reboots)

    def stop(signum: int, frame: FrameType | None) -> None:
        log.info("stop (signal %d)", signum)
        service.stop()

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    service.run()
    return 0
