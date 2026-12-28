"""Registry references and tags, the upstream check, and the state database."""
from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest
from fakes import FakeHost, FakeRegistry, settings, trivy_report

from maya_cve_scanner.config import Folders
from maya_cve_scanner.host import ContainerRun
from maya_cve_scanner.models import (ActionStatus, Finding, FixAction, Impact, RebootChoice, Risk, ScanMethod,
                                     Target, TargetKind)
from maya_cve_scanner.registry import newer_tags, parse_reference
from maya_cve_scanner.runner import CommandResult
from maya_cve_scanner.store import Store, StoreError
from maya_cve_scanner.trivy import TrivyScanner
from maya_cve_scanner.upstream import UpstreamChecker

LOCAL = "sha256:" + "1" * 64
REBUILT = "sha256:" + "2" * 64
PATCH = "sha256:" + "3" * 64


def test_parse_reference() -> None:
    hub = parse_reference("postgres:18.7-alpine")
    assert (hub.registry, hub.repository, hub.tag, hub.name) == ("docker.io", "library/postgres", "18.7-alpine", "postgres")
    ghcr = parse_reference("ghcr.io/qdm12/ddns-updater:v2.10.0")
    assert (ghcr.registry, ghcr.repository, ghcr.tag) == ("ghcr.io", "qdm12/ddns-updater", "v2.10.0")
    assert parse_reference("ollama/ollama").tag == "latest"
    assert parse_reference("ollama/ollama").with_digest(LOCAL) == f"ollama/ollama@{LOCAL}"


def test_newer_tags_keep_the_form() -> None:
    tags = ["2.11.9-alpine", "2.11.10-alpine", "2.11.11", "2.12.0-alpine", "3.0.0-alpine", "latest", "2.11.12-builder"]
    newer = newer_tags("2.11.9-alpine", tags)
    assert newer.patch == "2.11.10-alpine" and newer.other == "2.12.0-alpine" and newer.major == "3.0.0-alpine"
    assert newer_tags("18.7-alpine", ["19.0-alpine"]).other == "19.0-alpine"
    assert newer_tags("v2.38.1", ["v2.38.2", "2.38.3"]).patch == "v2.38.2"
    assert newer_tags("latest", tags).patch == ""


def folders(tmp_path: Path) -> Folders:
    return Folders(tmp_path / "c", tmp_path / "d", tmp_path / "s", tmp_path / "k", "/hc-trivy")


def test_upstream_finds_a_rebuilt_tag_and_a_patch_tag(tmp_path: Path) -> None:
    def trivy(run: ContainerRun) -> CommandResult:
        ref = run.args[-1]
        vulns = [] if ref.endswith(REBUILT) else [("CVE-1", "musl", "1", "2", "HIGH")] if ref.endswith(PATCH) else []
        return CommandResult(("hostops", "run-container", run.image), 0, trivy_report(*vulns, package_type="alpine"), "")

    target = Target(id="caddy", kind=TargetKind.IMAGE, name="caddy:2.11.9-alpine", method=ScanMethod.REMOTE,
                    image_ref="caddy:2.11.9-alpine", digest_ref=f"caddy@{LOCAL}")
    findings = [Finding("caddy", "CVE-1", "musl", "alpine", "1", "2", "HIGH"),
                Finding("caddy", "CVE-2", "ssl", "alpine", "1", "2", "CRITICAL")]
    registry = FakeRegistry(REBUILT, ["2.11.9-alpine", "2.11.10-alpine"], {"2.11.10-alpine": PATCH})
    scanner = TrivyScanner(FakeHost(scan=trivy), settings().trivy, folders(tmp_path))
    checker = UpstreamChecker(registry, scanner)
    update = checker.check(target, findings)
    assert update.rebuilt == REBUILT and update.rebuilt_fixes == {("musl", "CVE-1"), ("ssl", "CVE-2")}
    assert update.patch_tag == "2.11.10-alpine" and update.patch_fixes == {("ssl", "CVE-2")}
    same = UpstreamChecker(FakeRegistry(LOCAL), scanner)
    assert same.check(target, findings).rebuilt == ""


def test_store_keeps_a_fix_and_counts_done_fixes(tmp_path: Path) -> None:
    store = Store(tmp_path / "s.db")
    store.start_run("r1", dry=False)
    action = FixAction(id="a1", run_id="r1", key="k", solver="host_packages", target_ids=("host",),
                       values=("x",), risk=Risk.LOW, impact=Impact.LOW, summary="s", effect="e", manual_steps=(),
                       finding_keys=(), status=ActionStatus.AUTO, reboot=True,
                       reboot_choice=RebootChoice.NOW)
    store.add_action(action)
    store.transition("a1", (ActionStatus.AUTO,), ActionStatus.DONE, result="ok")
    stored = store.get("a1")
    assert stored is not None and stored.values == ("x",) and stored.reboot and stored.reboot_choice is RebootChoice.NOW
    assert store.done_since("2000-01-01", dry=False) == 1 and store.done_since("2000-01-01", dry=True) == 0


def test_the_store_refuses_a_database_with_another_schema(tmp_path: Path) -> None:
    path = tmp_path / "s.db"
    Store(path=path)
    Store(path=path)                                       # the current schema opens again
    database = sqlite3.connect(str(path), isolation_level=None)
    database.execute("PRAGMA user_version = 99")
    database.close()
    with pytest.raises(StoreError, match="schema version 99"):
        Store(path=path)
