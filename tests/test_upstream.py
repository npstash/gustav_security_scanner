"""Registry references and tags, exposure, the upstream check, rebuild fixes and the audit files."""
from __future__ import annotations

import json
import logging
import sqlite3
from pathlib import Path

import pytest
from fakes import FakeAsker, FakeHost, FakeRegistry, settings, trivy_report

from gustav_security_scanner.candidates import build
from gustav_security_scanner.config import Folders
from gustav_security_scanner.executor import Executor
from gustav_security_scanner.host import ContainerRun
from gustav_security_scanner.exposure import ProxyRoutes, describe, traefik_routes
from gustav_security_scanner.models import (ActionStatus, ComposeRef, Finding, FixAction, FixKind, Impact, Risk, ScanMethod,
                                     Target, TargetKind)
from gustav_security_scanner.pipeline import agent_changes
from gustav_security_scanner.planner import Planner, fallback, parse_plan
from gustav_security_scanner.registry import newer_tags, parse_reference
from gustav_security_scanner.runner import CommandResult
from gustav_security_scanner.store import Store
from gustav_security_scanner.trivy import TrivyScanner
from gustav_security_scanner.upstream import UpstreamChecker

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


ROUTES = """\
entryPoints: {web: {address: ":80"}}
http:
  routers:
    one: {rule: "Host(`a.example.org`)", service: nextcloud}
    two: {rule: "Host(`b.example.org`, `c.example.org`)", service: mattermost}
    three: {rule: "Host(`d.example.org`) || Host(`e.example.org`)", service: login, middlewares: [limit]}
    hooks: {rule: "Host(`b.example.org`) && PathPrefix(`/hooks/`)", service: mattermost, middlewares: [deny]}
    mqtt: {rule: "Host(`m.example.org`) && Path(`/mqtt`)", service: mqtt, priority: 10}
    broken: {rule: "Host(`x.example.org`)", service: missing}
    no_rule: {service: nextcloud}
  middlewares:
    deny: {ipAllowList: {sourceRange: [127.0.0.1/32]}}
  services:
    nextcloud: {loadBalancer: {servers: [{url: "http://host.docker.internal:11000"}]}}
    mattermost: {loadBalancer: {servers: [{url: "http://host.docker.internal:8065"}]}}
    login: {loadBalancer: {servers: [{url: "http://gustav_voice_code:38447"}], passHostHeader: true}}
    mqtt: {loadBalancer: {servers: [{url: "http://host.docker.internal:9001"}]}}
"""


def test_traefik_routes_give_the_host_names_of_each_target() -> None:
    routes = traefik_routes(ROUTES)
    assert routes.by_port == {"11000": ["a.example.org"], "8065": ["b.example.org", "c.example.org"],
                              "9001": ["m.example.org"]}
    assert routes.by_container == {"gustav_voice_code": ["d.example.org", "e.example.org"]}


def test_traefik_routes_of_a_file_that_is_not_valid_are_empty() -> None:
    assert traefik_routes("http: [") == ProxyRoutes()
    assert traefik_routes("tcp: {routers: {}}") == ProxyRoutes()
    assert traefik_routes("") == ProxyRoutes()


VARIANTS = """\
http:
  routers:
    quotes: {rule: 'Host("q.example.org")', service: plain@file}
    negated: {rule: "!Host(`n.example.org`) && PathPrefix(`/x`)", service: plain}
    regexp: {rule: "HostRegexp(`^.+\\\\.example\\\\.org$`)", service: plain}
    ipv4: {rule: "Host(`v4.example.org`)", service: ipv4}
    ipv6: {rule: "Host(`v6.example.org`)", service: ipv6}
    dot: {rule: "Host(`dot.example.org`)", service: dot}
    secure: {rule: "Host(`s.example.org`)", service: secure}
    case: {rule: "Host(`k.example.org`)", service: case}
    weighted: {rule: "Host(`w.example.org`)", service: weighted}
  services:
    plain: {loadBalancer: {servers: [{url: "http://host.docker.internal:8065"}]}}
    ipv4: {loadBalancer: {servers: [{url: "http://172.17.0.1:11000"}]}}
    ipv6: {loadBalancer: {servers: [{url: "http://[::1]:2586"}]}}
    dot: {loadBalancer: {servers: [{url: "http://host.docker.internal.:9001"}]}}
    secure: {loadBalancer: {servers: [{url: "https://app"}]}}
    case: {loadBalancer: {servers: [{url: "http://LiveKit:7880"}]}}
    weighted: {weighted: {services: [{name: plain, weight: 1}]}}
"""


def test_traefik_routes_read_the_variants_of_rules_and_services(caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.WARNING)
    routes = traefik_routes(text=VARIANTS)
    assert routes.by_port == {"8065": ["q.example.org"], "11000": ["v4.example.org"], "2586": ["v6.example.org"],
                              "9001": ["dot.example.org"]}
    assert routes.by_container == {"app": ["s.example.org"], "livekit": ["k.example.org"]}
    assert "the Traefik router negated reaches a service, but its host names are not known" in caplog.text
    assert "the Traefik router regexp reaches a service, but its host names are not known" in caplog.text
    assert "the Traefik service weighted has no load balancer servers" in caplog.text


def test_a_url_with_no_port_gives_the_port_of_its_scheme() -> None:
    secure = traefik_routes(text=VARIANTS.replace('"https://app"', '"https://host.docker.internal"'))
    plain = traefik_routes(text=VARIANTS.replace('"https://app"', '"http://host.docker.internal"'))
    assert secure.by_port["443"] == ["s.example.org"] and plain.by_port["80"] == ["s.example.org"]


def test_a_container_name_matches_without_case() -> None:
    target = Target(id="l", kind=TargetKind.IMAGE, name="l", method=ScanMethod.REMOTE, containers=("LiveKit",))
    assert describe(target=target, routes=traefik_routes(text=VARIANTS)) == "public via the reverse proxy: k.example.org"


def test_a_route_file_that_is_not_valid_yaml_gives_a_warning(caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.WARNING)
    assert traefik_routes(text="http: [") == ProxyRoutes()
    assert "the route file of Traefik is not valid YAML" in caplog.text


def test_exposure_of_a_target() -> None:
    routes = traefik_routes(ROUTES)
    target = Target(id="i", kind=TargetKind.IMAGE, name="x", method=ScanMethod.REMOTE,
                    ports=("172.17.0.1:11000", "0.0.0.0:4096", "127.0.0.1:2586"))
    text = describe(target, routes)
    assert text.startswith("public via the reverse proxy: a.example.org")
    assert "port 4096 on all interfaces (LAN)" in text and "port 2586 on localhost only" in text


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


def test_the_planner_keeps_its_request_and_reply(tmp_path: Path) -> None:
    host = Target(id="host", kind=TargetKind.HOST, name="host", method=ScanMethod.ROOTFS, exposure="the Docker host")
    cands = build([host], [Finding("host", "CVE-1", "openssl", "ubuntu", "1", "2", "HIGH")], settings(), {})
    Planner(FakeAsker('{"fixes": []}')).plan("r", cands, [host], [], tmp_path)
    assert '"exposure": "the Docker host"' in (tmp_path / "plan-request-1.txt").read_text()
    assert (tmp_path / "plan-reply-1-1.txt").read_text() == '{"fixes": []}'


def test_agent_changes_are_readable() -> None:
    host = Target(id="host", kind=TargetKind.HOST, name="host", method=ScanMethod.ROOTFS)
    cands = build([host], [Finding("host", "CVE-1", "openssl", "ubuntu", "1", "2", "HIGH")], settings(), {})
    plan = parse_plan(json.dumps({"fixes": [{"candidate": cands[0].key, "risk": "critical", "summary": "Upgrade ssl",
                                             "remark": "exposed"}]}), cands)
    lines = agent_changes(plan)
    assert "risk high → critical for “Upgrade ssl”" in lines and "remark on “Upgrade ssl”: exposed" in lines


def test_agent_changes_name_the_impact_the_packages_and_a_plan_that_is_not_valid() -> None:
    host = Target(id="host", kind=TargetKind.HOST, name="host", method=ScanMethod.ROOTFS)
    findings = [Finding(target_id="host", vuln_id=f"CVE-{number}", package=package, package_type="ubuntu", installed="1",
                        fixed="2", severity="HIGH") for number, package in ((1, "openssl"), (2, "curl"))]
    cands = build(targets=[host], findings=findings, settings=settings(), updates={})
    reply = {"fixes": [{"candidate": cands[0].key, "impact": "medium", "packages": ["openssl"], "summary": "Upgrade"}]}
    lines = agent_changes(plan=parse_plan(text=json.dumps(reply), candidates=cands))
    assert lines == ["impact low → medium for “Upgrade”", "1 of 2 packages for “Upgrade”"]
    assert agent_changes(plan=fallback(candidates=cands, reason="no reply")) == [
        "no valid plan: each fix waits for an approval"]


def test_store_keeps_the_remark_and_counts_done_fixes(tmp_path: Path) -> None:
    store = Store(tmp_path / "s.db")
    store.start_run("r1", dry=False)
    action = FixAction(id="a1", run_id="r1", key="k", kind=FixKind.APT_UPGRADE, target_ids=("host",),
                       packages=("x",), risk=Risk.LOW, impact=Impact.LOW, summary="s", effect="e", manual_steps=(),
                       finding_keys=(), status=ActionStatus.AUTO, remark="r")
    store.add_action(action)
    store.transition("a1", (ActionStatus.AUTO,), ActionStatus.DONE, result="ok")
    stored = store.get("a1")
    assert stored is not None and stored.remark == "r"
    assert store.done_since("2000-01-01", dry=False) == 1 and store.done_since("2000-01-01", dry=True) == 0


def _add_aio_row(path: Path, action_id: str, user_version: int) -> None:
    """Copy the fix a1 as a fix of the old kind aio_update, with a direct write to the database."""
    db = sqlite3.connect(str(path), isolation_level=None)
    columns = ", ".join(row[1] for row in db.execute("PRAGMA table_info(actions)").fetchall() if row[1] not in ("id", "kind"))
    db.execute(f"INSERT INTO actions(id, kind, {columns}) SELECT ?, 'aio_update', {columns} FROM actions WHERE id = 'a1'",
               (action_id,))
    db.execute(f"PRAGMA user_version = {user_version}")
    db.close()


def test_old_aio_update_fixes_are_deleted_once(tmp_path: Path) -> None:
    path = tmp_path / "state.db"
    store = Store(path)
    store.start_run("r1", dry=False)
    store.add_action(FixAction(id="a1", run_id="r1", key="k", kind=FixKind.APT_UPGRADE, target_ids=("host",),
                               packages=("x",), risk=Risk.LOW, impact=Impact.LOW, summary="s", effect="e",
                               manual_steps=(), finding_keys=(), status=ActionStatus.DONE))
    _add_aio_row(path, "old", user_version=0)          # a state.db of the earlier version
    reopened = Store(path)
    assert reopened.get("old") is None
    assert reopened.get("a1") is not None and reopened.last_run_start("r2", dry=False) != ""
    _add_aio_row(path, "later", user_version=1)        # a later open deletes nothing
    db = sqlite3.connect(str(path))
    Store(path)
    assert db.execute("SELECT kind FROM actions WHERE id = 'later'").fetchone() == ("aio_update",)
    db.close()


def test_the_planner_works_in_batches_and_retries(tmp_path: Path) -> None:
    asker = FakeAsker("not json", '{"fixes": []}', '{"fixes": []}')
    host = Target(id="host", kind=TargetKind.HOST, name="host", method=ScanMethod.ROOTFS)
    findings = [Finding("host", f"CVE-{i}", p, "ubuntu", "1", "2", "HIGH")
                for i, p in enumerate(["openssl", "linux-image-generic", "containerd.io"])]
    cands = build([host], findings, settings(), {})
    plan = Planner(asker).plan("r", cands * 2, [host], findings, tmp_path)
    assert len(asker.texts) == 3 and plan.ok  # 6 candidates: 2 batches; the first batch needs a retry
    assert (tmp_path / "plan-reply-1-2.txt").is_file() and (tmp_path / "plan-request-2.txt").is_file()


def test_an_invalid_risk_or_impact_keeps_the_entry_with_the_values_of_the_rules() -> None:
    host = Target(id="host", kind=TargetKind.HOST, name="host", method=ScanMethod.ROOTFS)
    cands = build([host], [Finding("host", "CVE-1", "openssl", "ubuntu", "1", "2", "HIGH")], settings(), {})
    plan = parse_plan(json.dumps({"fixes": [{"candidate": cands[0].key, "risk": "medium", "impact": "huge",
                                             "effect": "Fixes ssl.", "remark": "exposed"}]}), cands)
    [fix] = plan.fixes
    assert fix.reviewed and fix.effect == "Fixes ssl." and fix.remark == "exposed"
    assert fix.risk is cands[0].risk and fix.impact is cands[0].impact
    assert any("invalid risk" in n and "medium" in n for n in plan.notes)
    assert any("invalid impact" in n and "huge" in n for n in plan.notes)
