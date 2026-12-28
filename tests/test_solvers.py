"""The solvers: which finding each one takes, and the fix that it describes."""
from __future__ import annotations

from dataclasses import replace

from fakes import candidates, settings

from maya_cve_scanner.models import (Candidate, ComposeRef, Finding, Impact, Risk, ScanMethod, Target, TargetKind)
from maya_cve_scanner.registry import parse_reference
from maya_cve_scanner.solvers import SOLVERS, Facts, ManualSolver, solve
from maya_cve_scanner.upstream import ImageUpdate

HOST = Target(id="host", kind=TargetKind.HOST, name="host", method=ScanMethod.ROOTFS)
COMPOSE = (ComposeRef("ollama", "ollama", "/home/u/containers/ollama", ("/home/u/containers/ollama/compose.yaml",)),)


def f(target: str, package: str, severity: str, fixed: str = "2", package_type: str = "ubuntu") -> Finding:
    return Finding(target, f"CVE-{package}-{severity}", package, package_type, "1", fixed, severity)


def image(tid: str, ref: str, digest: str = "r@sha256:1", compose: tuple[ComposeRef, ...] = COMPOSE) -> Target:
    return Target(id=tid, kind=TargetKind.IMAGE, name=ref, method=ScanMethod.REMOTE, image_ref=ref,
                  image_id=f"sha256:{tid}", digest_ref=digest, containers=(tid,), compose=compose)


def update(tid: str, ref: str, rebuilt: str = "", rebuilt_fixes: frozenset[tuple[str, str]] = frozenset(),
           patch: str = "", patch_fixes: frozenset[tuple[str, str]] = frozenset(), other: str = "") -> ImageUpdate:
    return ImageUpdate(tid, parse_reference(ref), rebuilt, rebuilt_fixes, patch, patch_fixes, other)


def test_candidates_follow_the_impact_rules() -> None:
    caddy_compose = (ComposeRef("caddy", "caddy", "/home/u/containers/caddy", ("/home/u/containers/caddy/compose.yaml",)),)
    targets = [HOST, image("ollama", "ollama/ollama"), image("mm", "mattermost/x:11.7.15"),
               image("caddy", "caddy:2.11.9-alpine", compose=caddy_compose), image("ddns", "ghcr.io/n/ddns:3.3.0"),
               image("broker", "example_broker:latest", digest=""), image("scanner", "maya_cve_scanner:latest", digest=""),
               image("aio1", "ghcr.io/nextcloud-releases/aio-apache:latest"),
               image("aio2", "ghcr.io/nextcloud-releases/aio-redis:latest")]
    findings = [f("host", "openssl", "HIGH"), f("host", "linux-image-6.8.0-1-generic", "CRITICAL"),
                f("host", "linux-headers-6.8.0-1", "HIGH"),
                f("host", "containerd.io", "LOW"), f("host", "requests", "HIGH", package_type="python-pkg"),
                f("host", "zlib", "LOW", fixed=""),
                f("ollama", "glibc", "HIGH"), f("mm", "x", "LOW"), f("caddy", "musl", "HIGH", package_type="alpine"),
                f("ddns", "ssl", "CRITICAL", package_type="debian"),
                f("broker", "libc", "CRITICAL"), f("broker", "cryptography", "HIGH", package_type="python-pkg"),
                f("scanner", "libc", "HIGH"),
                f("aio1", "a", "HIGH"), f("aio2", "b", "LOW")]
    updates = {
        "ollama": update("ollama", "ollama/ollama", rebuilt="sha256:" + "2" * 64,
                         rebuilt_fixes=frozenset({("glibc", "CVE-glibc-HIGH")})),
        "mm": update("mm", "mattermost/x:11.7.15", other="11.11.4"),
        "caddy": update("caddy", "caddy:2.11.9-alpine", patch="2.11.10-alpine",
                        patch_fixes=frozenset({("musl", "CVE-musl-HIGH")})),
        "ddns": update("ddns", "ghcr.io/n/ddns:3.3.0"),
        # Only aio1 has a newer image in the registry that fixes its finding.
        "aio1": update("aio1", "ghcr.io/nextcloud-releases/aio-apache:latest", rebuilt="sha256:" + "3" * 64,
                       rebuilt_fixes=frozenset({("a", "CVE-a-HIGH")})),
        "aio2": update("aio2", "ghcr.io/nextcloud-releases/aio-redis:latest"),
    }
    cands = candidates(targets, findings, settings(), updates)
    by_target = {(c.target_ids[0], c.solver): c for c in cands}
    packages = by_target[("host", "host_packages")]
    assert packages.values == ("openssl",) and packages.risk is Risk.HIGH
    # A package of one kernel version never gets a newer version: the fix upgrades the kernel meta packages.
    reboot = [c for c in cands if "linux-image-generic" in c.values][0]
    assert reboot.values == ("linux-generic", "linux-headers-generic", "linux-image-generic", "linux-tools-generic")
    assert len(reboot.findings) == 2
    assert reboot.impact is Impact.HIGH and reboot.risk is Risk.CRITICAL and reboot.reboot
    assert [c for c in cands if c.values == ("containerd.io",)][0].impact is Impact.MEDIUM
    assert by_target[("ollama", "rebuilt_image")].impact is Impact.MEDIUM
    tag = by_target[("caddy", "newer_tag")]
    assert "`image: caddy:2.11.9-alpine` to `image: caddy:2.11.10-alpine`" in " ".join(tag.steps)
    assert "projects/deployment_h/caddy/compose.yaml" in " ".join(tag.steps)
    assert "/home/u/repos/deployment_h/caddy/deploy.sh" in " ".join(tag.steps)
    upgrade = by_target[("mm", "newer_tag")]
    assert upgrade.steps[0].startswith("This is a minor upgrade (11.7 → 11.11). Read the release notes of ")
    assert "11.11.4" in upgrade.steps[1]
    facts = Facts(targets=targets, settings=settings(), updates=updates)
    assert solve(facts=facts, findings=findings).waiting == ["aio2", "ddns"]
    rebuild = by_target[("broker", "own_packages")]
    assert rebuild.impact is Impact.HIGH and rebuild.summary.startswith("Release ")
    assert rebuild.steps[0].startswith("Make a new release of `projects/example/example_broker`: ")
    assert "to the new release in `projects/deployment_h/example_broker`" in rebuild.steps[1]
    assert "deploy.sh" in rebuild.steps[2] and rebuild.steps[3].startswith("Check: ")
    libraries = by_target[("broker", "own_libraries")]
    assert "`cryptography` 1 → 2" in " ".join(libraries.steps) and "projects/example/example_broker" in " ".join(
        libraries.steps)
    assert ("scanner", "own_packages") in by_target
    aio = by_target[("aio1", "aio_update")]                  # the Nextcloud AIO update is manual
    assert aio.target_ids == ("aio1",) and aio.key.startswith("aio_update:") and aio.impact is Impact.HIGH
    assert "`nextcloud-aio-mastercontainer`" in aio.steps[0] and "Start and update containers" in aio.steps[1]
    assert not any("zlib" in c.values for c in cands)


def test_an_image_without_an_upstream_fix_waits() -> None:
    target = image("ollama", "ollama/ollama")
    solution = solve(facts=Facts(targets=[target], settings=settings(),
                                 updates={"ollama": update("ollama", "ollama/ollama")}),
                     findings=[f("ollama", "glibc", "HIGH")])
    assert solution.candidates == [] and solution.waiting == ["ollama"]


def test_an_own_image_of_a_registry_gets_a_new_release_and_no_newer_tag() -> None:
    target = image("scanner", "ghcr.io/x/maya_cve_scanner:0.0.1")
    [fix] = candidates([target], [f("scanner", "libc", "HIGH")], settings(),
                       {"scanner": update("scanner", "ghcr.io/x/maya_cve_scanner:0.0.1", other="0.1.0")})
    assert fix.solver == "own_packages" and "`ghcr.io/x/maya_cve_scanner:0.0.1`" in fix.steps[1]


def test_a_new_solver_needs_only_its_entry_in_the_list() -> None:
    class Zlib(ManualSolver):
        name = "zlib"

        def candidates(self, facts: Facts, findings: list[Finding]) -> list[Candidate]:
            return [Candidate(solver=self.name, key="zlib:host", target_ids=("host",), findings=(finding,),
                              impact=Impact.HIGH, summary="s", effect="e")
                    for finding in findings if finding.package == "zlib"]

    findings = [f("host", "zlib", "HIGH"), f("host", "openssl", "HIGH")]
    solution = solve(facts=Facts(targets=[HOST], settings=settings()), findings=findings, solvers=(Zlib(), *SOLVERS))
    assert [(c.solver, len(c.findings)) for c in solution.candidates] == [("zlib", 1), ("host_packages", 1)]


def test_the_solvers_with_commands_come_before_the_manual_solvers() -> None:
    manual = [solver.manual for solver in SOLVERS]
    assert manual == sorted(manual) and len({solver.name for solver in SOLVERS}) == len(SOLVERS)


def test_a_local_image_with_a_moving_tag_is_never_pulled() -> None:
    local = Target(id="claude", kind=TargetKind.IMAGE, name="example_server:latest", method=ScanMethod.ARCHIVE,
                   image_ref="example_server:latest", image_id="sha256:c", digest_ref="", containers=("c",),
                   compose=COMPOSE)
    [candidate] = candidates([local], [f("claude", "y", "HIGH")], settings(), {})
    assert candidate.solver == "own_libraries" or candidate.solver == "own_packages"


def test_a_kernel_older_than_the_running_one_gets_only_a_removal() -> None:
    findings = [f("host", "linux-headers-7.0.0-43-generic", "HIGH"), f("host", "linux-image-7.0.0-44-generic", "HIGH"),
                f("host", "linux-tools-7.0.0-45", "CRITICAL")]
    cands = candidates([HOST], findings, settings(), {}, "7.0.0-44-generic")
    [remove] = [c for c in cands if c.solver == "old_kernels"]
    assert remove.impact is Impact.LOW and remove.values == () and len(remove.findings) == 1
    assert remove.summary == "Remove the old kernels and the other removable packages of the host: 7.0.0-43"
    assert not remove.steps and "apt-get autoremove --purge" in remove.effect
    [upgrade] = [c for c in cands if c.solver == "kernel"]
    assert upgrade.impact is Impact.HIGH and len(upgrade.findings) == 2  # the running and the newer kernel
    assert [c.solver for c in candidates([HOST], findings, settings(), {})] == ["kernel"]  # unknown: no removal


# -- the library fixes of a local image, by Trivy type ------------------------------------------

BROKER = Target(id="broker", kind=TargetKind.IMAGE, name="example_broker:latest", method=ScanMethod.ARCHIVE,
                image_ref="example_broker:latest", image_id="sha256:b", containers=("broker",), compose=COMPOSE)
SCANNER = Target(id="scanner", kind=TargetKind.IMAGE, name="maya_cve_scanner:latest", method=ScanMethod.ARCHIVE,
                 image_ref="maya_cve_scanner:latest", image_id="sha256:s", containers=("scanner",), compose=COMPOSE)


def lib(target: str, package: str, package_type: str, *locations: str, fixed: str = "2") -> Finding:
    return Finding(target, f"CVE-{package}", package, package_type, "1", fixed, "HIGH", locations=locations)


def library_fixes(target: Target, findings: list[Finding]) -> dict[str, Candidate]:
    """The manual library fixes by the group part of their key, e.g. python or go."""
    cands = candidates([target], findings, settings(), {})
    assert all(c.solver == "own_libraries" and c.target_ids == (target.id,) for c in cands)
    return {c.key.split(":")[2]: c for c in cands}


def test_a_python_only_image_gets_the_pin_steps() -> None:
    fixes = library_fixes(SCANNER, [lib("scanner", "requests", "python-pkg", "Python"),
                                    lib("scanner", "urllib3", "python-pkg", fixed="2.5.0")])
    assert set(fixes) == {"python"}
    fix = fixes["python"]
    assert fix.key.startswith("own_libraries:scanner:python:")
    assert fix.summary == "Raise requests to 2 and urllib3 to 2.5.0 in the maya_cve_scanner image"
    assert fix.steps[0] == ("In the workspace, in `projects/maya/maya_cve_scanner`: raise the pins in "
                            "`requirements.txt` or `pyproject.toml`: `requests` 1 → 2, `urllib3` 1 → 2.5.0. A package "
                            "that is not pinned comes from another package: raise that one.")
    assert fix.steps[1] == "Run `./run.sh test` in `projects/maya/maya_cve_scanner`."
    assert "component" not in " ".join(fix.steps)
    assert fix.steps[2].startswith("Make a new release of `projects/maya/maya_cve_scanner`: ")
    assert "/home/u/repos/deployment_h/maya_cve_scanner/deploy.sh" in fix.steps[4]


def test_the_python_steps_name_the_component_that_builds_the_image() -> None:
    conf = settings()
    local = replace(conf.deployment.local_images["example_broker"], dockerfile="components/broker_service/Dockerfile")
    conf = replace(conf, deployment=replace(conf.deployment, local_images={"example_broker": local}))
    [fix] = candidates([BROKER], [lib("broker", "cryptography", "python-pkg")], conf, {})
    assert fix.steps[0].startswith("In the workspace, in `projects/example/example_broker/components/"
                                   "broker_service`: raise the pins in `requirements.txt` or `pyproject.toml`: "
                                   "`cryptography` 1 → 2.")
    assert fix.steps[1] == "Run `./run.sh test` in `projects/example/example_broker/components/broker_service`."
    assert "each component" not in " ".join(fix.steps)
    assert fix.steps[2].startswith("Make a new release of `projects/example/example_broker`: ")
    [plain] = candidates([BROKER], [lib("broker", "cryptography", "python-pkg")], settings(), {})
    assert "component" not in " ".join(plain.steps)


def test_a_go_only_image_gets_the_steps_of_the_image_build() -> None:
    fixes = library_fixes(SCANNER, [
        lib("scanner", "golang.org/x/net", "gobinary", "usr/local/bin/hostops", "usr/bin/tool", fixed="0.38.0"),
        lib("scanner", "stdlib", "gobinary", "usr/local/bin/hostops", fixed="1.24.4")])
    assert set(fixes) == {"go"}
    fix = fixes["go"]
    assert fix.key.startswith("own_libraries:scanner:go:")
    assert fix.summary == ("Raise Go golang.org/x/net to 0.38.0 and Go stdlib to 1.24.4 in the "
                                   "maya_cve_scanner image")
    first = fix.steps[0]
    assert first.startswith("The Go binaries `/usr/bin/tool`, `/usr/local/bin/hostops` come from the image build, "
                            "e.g. a `COPY --from` of another image or a download.")
    assert "in `projects/maya/maya_cve_scanner/Dockerfile`: raise their source" in first
    assert "`golang.org/x/net` 1 → 0.38.0, `stdlib` 1 → 1.24.4" in first and "Go version" in first
    assert "requirements.txt" not in " ".join(fix.steps) and "base image" not in first
    assert fix.steps[1] == "Run `./run.sh test` in `projects/maya/maya_cve_scanner`."
    assert fix.steps[2].startswith("Make a new release of `projects/maya/maya_cve_scanner`: ")
    assert "deploy.sh" in fix.steps[4] and fix.steps[5].startswith("Check: ")


def test_a_mixed_image_gets_one_fix_for_each_group() -> None:
    findings = [lib("scanner", "requests", "python-pkg"), lib("scanner", "golang.org/x/net", "gobinary", "usr/bin/a"),
                lib("scanner", "lodash", "node-pkg", "app/node_modules/lodash/package.json"),
                f("scanner", "libc", "HIGH")]
    cands = candidates([SCANNER], findings, settings(), {})
    assert cands[0].solver == "own_packages"
    parts = [c.key.split(":")[2] for c in cands[1:]]
    assert parts == ["go", "node-pkg", "python"]
    by_part = {c.key.split(":")[2]: c for c in cands}
    assert by_part["python"].findings[0].package == "requests"
    assert by_part["go"].findings[0].package == "golang.org/x/net"
    assert "`lodash`" in by_part["node-pkg"].steps[0] and "`lodash`" not in by_part["python"].steps[0]
    # The key of a group depends only on its own findings: the next run gives the same keys.
    again = candidates([SCANNER], findings + [lib("scanner", "lodash", "node-pkg", fixed="3")], settings(), {})
    assert {c.key for c in again if ":python:" in c.key or ":go:" in c.key} == {
        by_part["python"].key, by_part["go"].key}


def test_an_unknown_type_gets_the_generic_step() -> None:
    fixes = library_fixes(SCANNER, [lib("scanner", "log4j-core", "jar", "opt/app/lib/log4j-core.jar", "Java",
                                        fixed="2.25.3"),
                                    lib("scanner", "thing", "", fixed="5")])
    assert set(fixes) == {"jar", "unknown"}
    jar = fixes["jar"]
    assert jar.steps[0] == ("The files `/opt/app/lib/log4j-core.jar` come from the image build. In the workspace, "
                            "raise their source in `projects/maya/maya_cve_scanner/Dockerfile`. The fixed "
                            "versions: `log4j-core` 1 → 2.25.3.")
    assert jar.summary == "Raise log4j-core to 2.25.3 in the maya_cve_scanner image"
    unknown = fixes["unknown"]
    assert "(the Trivy report gives the paths)" in unknown.steps[0] and "`thing` 1 → 5" in unknown.steps[0]
    assert unknown.steps[1].startswith("Run `./run.sh test` in ") and unknown.steps[2].startswith("Make a new release of ")


def test_a_library_fix_of_an_image_without_a_project_has_no_steps() -> None:
    other = replace(SCANNER, id="x", image_ref="unknown_local:latest", name="unknown_local:latest")
    cands = candidates([other], [lib("x", "a", "python-pkg"), lib("x", "b", "gobinary", "usr/bin/b")], settings(), {})
    assert len(cands) == 2 and all(c.steps == () and "deployment.local_images" in c.effect for c in cands)


def upgrade_steps(tid: str, ref: str, other: str) -> tuple[str, ...]:
    """The steps of the upgrade fix of one image with a newer minor or major tag."""
    [cand] = candidates([image(tid, ref)], [f(tid, "x", "HIGH")], settings(), {tid: update(tid, ref, other=other)})
    assert cand.key == f"newer_tag:{tid}:{other}"
    return cand.steps


def test_an_upgrade_states_its_kind() -> None:
    steps = upgrade_steps("mattermost", "mattermost/mattermost-team-edition:11.7.15", "11.11.5")
    assert steps[0] == ("This is a minor upgrade (11.7 → 11.11). Read the release notes of "
                        "mattermost/mattermost-team-edition. It can change the data, e.g. a database migration. Back "
                        "up the data folders that `projects/deployment_h/ollama/README.md` lists.")
    assert "pg_dumpall" not in " ".join(steps)
    neutral = upgrade_steps("n", "n/n:latest", "stable")
    assert neutral[0].startswith("Read the release notes of n/n before the upgrade (latest → stable). It can change")


def test_a_major_upgrade_of_postgres_dumps_and_restores_the_databases() -> None:
    steps = upgrade_steps("mattermost-postgres", "postgres:18.7-alpine", "19.0-alpine")
    assert steps[0].startswith("This is a major upgrade (18 → 19). Read the release notes of postgres.")
    assert steps[1] == ("On h, before the upgrade: stop each other container of the compose project, so that no "
                        "write comes after the dump. Dump each database with `docker exec mattermost-postgres "
                        "pg_dumpall -U <user> > mattermost-postgres-dump.sql`. `<user>` is the database user of the "
                        "compose file. The new major version cannot read the old data folder. Stop "
                        "`mattermost-postgres`, then move its data folder away: the new version then starts with an "
                        "empty data folder.")
    assert steps[2].startswith("In the workspace, in ") and steps[4].startswith("On h: `git -C ")
    assert steps[5] == ("On h, after the upgrade: restore the dump into the new version with `docker exec -i "
                        "mattermost-postgres psql -U <user> -d postgres < mattermost-postgres-dump.sql`. Keep the old "
                        "data folder until the service works.")
    assert steps[6].startswith("Check: ")
    # A minor upgrade of postgres, or a major upgrade of another image, needs no dump.
    assert "pg_dumpall" not in " ".join(upgrade_steps("p", "postgres:18.7-alpine", "18.8-alpine"))
    assert "pg_dumpall" not in " ".join(upgrade_steps("r", "redis:7.4", "8.0"))
    assert "pg_dumpall" in " ".join(upgrade_steps("g", "ghcr.io/x/postgres:18", "19"))
