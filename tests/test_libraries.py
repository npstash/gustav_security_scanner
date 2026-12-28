"""The library fixes of a local image: versions, base image layer, venv seed, summary and the base image check."""
from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path

from fakes import FakeHost, FakeRegistry, candidates, make_pipeline, settings

from maya_cve_scanner.config import LocalImage, Settings
from maya_cve_scanner.host import ContainerRun, ImageInfo
from maya_cve_scanner.models import ActionStatus, Candidate, ComposeRef, Finding, ScanMethod, Target, TargetKind
from maya_cve_scanner.registry import ImageName, Registry, RegistryError
from maya_cve_scanner.runner import CommandResult
from maya_cve_scanner.solvers.libraries import bumps
from maya_cve_scanner.trivy import parse_report
from maya_cve_scanner.upstream import BaseImageCheck, BaseImageChecker
from maya_cve_scanner.versions import compare, fix_version, highest, release, upgrade_kind

PINNED = "sha256:d66b366dac61b575bee2aef07e9c26e8070096fbe84a3d4d3eb0da069b5d76db"
NEWER = "sha256:" + "e" * 64
BASE = f"ubuntu:26.04@{PINNED}"
BASE_LAYER = "sha256:" + "a" * 64
COMPOSE = (ComposeRef("x", "x", "/home/u/containers/x", ("/home/u/containers/x/compose.yaml",)),)


def local_target(repository: str) -> Target:
    return Target(id=f"image-{repository}-latest", kind=TargetKind.IMAGE, name=f"{repository}:latest",
                  method=ScanMethod.ARCHIVE, image_ref=f"{repository}:latest", image_id=f"sha256:{repository}",
                  containers=(repository,), compose=COMPOSE, base_image=BASE)


CLAUDE = local_target("example_server")
BROKER = local_target("example_broker")
SCANNER = local_target("maya_cve_scanner")


def conf() -> Settings:
    """The settings of the tests, with the three local images of the review."""
    base = settings()
    images = dict(base.deployment.local_images)
    images["example_server"] = LocalImage("projects/example/example_server", "example_server")
    images["example_broker"] = replace(images["example_broker"], dockerfile="components/broker_service/Dockerfile")
    return replace(base, deployment=replace(base.deployment, local_images=images))


def pebble(target: Target) -> Finding:
    return Finding(target.id, "CVE-2026-1", "stdlib", "gobinary", "v1.27.3", "1.26.11, 1.27.4", "HIGH",
                   locations=("usr/bin/pebble",), in_base_image=True)


def pip(target: Target) -> list[Finding]:
    return [Finding(target.id, "CVE-2026-2", "pip", "python-pkg", "25.1.1", "25.3", "MEDIUM",
                    locations=("opt/venv/lib/python3.14/site-packages/pip-25.1.1.dist-info/METADATA",)),
            Finding(target.id, "CVE-2026-3", "pip", "python-pkg", "25.1.1", "26.1.2, 26.2.0", "HIGH",
                    locations=("opt/venv/lib/python3.14/site-packages/pip-25.1.1.dist-info/METADATA",))]


def aiohttp(target: Target) -> Finding:
    return Finding(target.id, "CVE-2026-4", "aiohttp", "python-pkg", "3.14.3", "3.14.4", "HIGH",
                   locations=("opt/venv/lib/python3.14/site-packages/aiohttp-3.14.3.dist-info/METADATA",))


def by_part(target: Target, findings: list[Finding], check: BaseImageCheck | None = None) -> dict[str, Candidate]:
    bases = {target.id: check} if check is not None else {}
    return {c.key.split(":")[2]: c for c in candidates([target], findings, conf(), {}, "", bases)}


def same(reference: str = BASE) -> BaseImageCheck:
    return BaseImageChecker(FakeRegistry(PINNED)).check(reference)


# Versions


def test_versions_compare_as_numbers_not_as_text() -> None:
    assert compare("1.10.0", "1.9.0") == 1 and compare("26.2.0", "26.10") == -1
    assert compare("v1.27.3", "1.27.3") == 0 and compare("2.0.0rc1", "2.0.0") == -1
    # A Go pseudo-version falls back to its numbers, then to the text.
    assert compare("0.0.0-20260101-abc", "0.1.0") == -1 and compare("x", "y") == -1
    assert release("v1.27.3") == (1, 27, 3) and release("abc") == ()
    assert highest(["1.9", "1.10", "1.2"]) == "1.10" and highest([]) == ""


def test_the_fixed_version_is_on_the_release_line_of_the_installed_version() -> None:
    assert fix_version("v1.27.3", "1.26.11, 1.27.4") == "1.27.4"
    assert fix_version("1.26.2", "1.26.11, 1.27.4") == "1.26.11"
    assert fix_version("1.25.9", "1.26.11, 1.27.4") == "1.27.4"   # no fix on the line 1.25: the highest
    assert fix_version("1.27.5", "1.27.4, 1.28.1") == "1.28.1"    # the line has only a lower version
    # A Go pseudo-version with the prefix "v" compares with a fixed version without it.
    assert fix_version("v0.0.0-20260101000000-abcdef123456", "0.0.0-20260601000000-abc, 0.31.0") == \
        "0.0.0-20260601000000-abc"
    assert fix_version("1", "2") == "2" and fix_version("25.1.1", "26.1.2, 26.2.0") == "26.2.0"
    # A final release comes before a pre-release.
    assert fix_version("1.2.3", "1.2.4rc1, 1.2.5") == "1.2.5"
    assert fix_version("1.2.3", "1.2.4rc1") == "1.2.4rc1"
    assert fix_version("1.1.0", "1.3.0rc1, 1.2.0") == "1.2.0"


def test_the_target_of_a_package_is_the_highest_of_its_findings() -> None:
    [bump] = bumps(pip(CLAUDE))
    assert (bump.package, bump.installed, bump.fixed) == ("pip", "25.1.1", "26.2.0")
    tens = [Finding("t", f"CVE-{v}", "x", "python-pkg", "1.0", v, "LOW") for v in ("1.9", "1.10", "1.2")]
    assert bumps(tens)[0].fixed == "1.10"   # not the text order


# Trivy layers


def test_a_finding_in_the_first_layer_belongs_to_the_base_image() -> None:
    def vuln(vid: str, package: str, layer: str) -> dict[str, object]:
        return {"VulnerabilityID": vid, "PkgName": package, "InstalledVersion": "1", "FixedVersion": "2",
                "Severity": "HIGH", "Layer": {"DiffID": layer}}

    report = {"Metadata": {"DiffIDs": [BASE_LAYER, "sha256:" + "b" * 64]}, "Results": [
        {"Target": "usr/bin/pebble", "Type": "gobinary", "Vulnerabilities": [vuln("CVE-1", "stdlib", BASE_LAYER)]},
        {"Target": "Python", "Type": "python-pkg", "Vulnerabilities": [vuln("CVE-2", "pip", "sha256:" + "b" * 64)]}]}
    findings = {f.package: f for f in parse_report("t", json.dumps(report))}
    assert findings["stdlib"].in_base_image and not findings["pip"].in_base_image
    del report["Metadata"]
    assert not any(f.in_base_image for f in parse_report("t", json.dumps(report)))


# Steps and summaries of the three images of the review


def test_pip_of_the_venv_seed_gets_a_pin_in_the_requirements() -> None:
    fix = by_part(SCANNER, pip(SCANNER))["python"]
    assert fix.steps[0] == ("In the workspace, in `projects/maya/maya_cve_scanner`: add `pip==26.2.0` to "
                            "`requirements.txt`. The venv seed (`python3 -m venv`) installs these packages, not a "
                            "pin: pip upgrades itself during the build.")
    assert "raise that one" not in " ".join(fix.steps)
    assert fix.steps[1] == "Run `./run.sh test` in `projects/maya/maya_cve_scanner`."
    assert fix.summary == "Raise pip to 26.2.0 in the maya_cve_scanner image"


def test_aiohttp_and_pip_get_the_pin_and_the_seed_steps() -> None:
    fix = by_part(CLAUDE, [aiohttp(CLAUDE), *pip(CLAUDE)])["python"]
    assert fix.summary == "Raise aiohttp to 3.14.4 and pip to 26.2.0 in the example_server image"
    assert fix.steps[0].startswith("In the workspace, in `projects/example/example_server`: raise the pins in "
                                   "`requirements.txt` or `pyproject.toml`: `aiohttp` 3.14.3 → 3.14.4.")
    assert "`pip==26.2.0`" in fix.steps[1] and "pip" not in fix.steps[0]


def test_the_broker_steps_name_the_component_that_builds_the_image() -> None:
    fix = by_part(BROKER, pip(BROKER))["python"]
    folder = "projects/example/example_broker/components/broker_service"
    assert fix.steps[0].startswith(f"In the workspace, in `{folder}`: add `pip==26.2.0` to `requirements.txt`.")
    assert fix.steps[1] == f"Run `./run.sh test` in `{folder}`."
    assert "each component" not in " ".join(fix.steps)


def test_a_go_file_of_the_base_image_with_the_same_digest() -> None:
    fix = by_part(CLAUDE, [pebble(CLAUDE)], same())["go"]
    assert fix.summary == ("Remove or update /usr/bin/pebble (Go stdlib v1.27.3 → 1.27.4) of the base image "
                                   "in the example_server image")
    dockerfile = "projects/example/example_server/Dockerfile"
    assert fix.steps[0] == (f"The files `/usr/bin/pebble` come from the base image: the `FROM` of `{dockerfile}`. "
                            "The fixed versions: `stdlib` v1.27.3 → 1.27.4. The module `stdlib` is the Go version "
                            "that built the binary.")
    assert fix.steps[1] == ("The registry has no newer base image yet: `ubuntu:26.04` still has the digest of the "
                            "image.")
    assert fix.steps[2] == (f"Option 1: if the service does not use these files, remove them in `{dockerfile}`, e.g. "
                            "`RUN rm -f /usr/bin/pebble`.")
    assert fix.steps[3] == "Option 2: make a new release when the publisher ships a fix of `ubuntu:26.04`."
    assert fix.steps[4] == "Run `./run.sh test` in `projects/example/example_server`."
    assert fix.steps[5] .startswith("Make a new release of `projects/example/example_server`: ")
    assert "COPY --from" not in " ".join(fix.steps)
    assert "1.26.11" not in fix.summary + " ".join(fix.steps)


def test_a_newer_base_digest_is_the_first_option() -> None:
    check = BaseImageChecker(FakeRegistry(NEWER)).check(BASE)
    assert check.newer and check.current == NEWER
    fix = by_part(CLAUDE, [pebble(CLAUDE)], check)["go"]
    assert fix.steps[1] == (f"Option 1: make a new release: its build pulls `ubuntu:26.04@{NEWER}`. Not checked: "
                            "the new image may still contain the finding.")
    assert fix.steps[2].startswith("Option 2: if the service does not use these files, remove them in ")


class FailingRegistry(Registry):
    def __init__(self) -> None:
        self.calls = 0

    def digest(self, image: ImageName, tag: str) -> str:
        self.calls += 1
        raise RegistryError("HEAD https://registry-1.docker.io/v2/library/ubuntu/manifests/26.04: HTTP 503")

    def tags(self, image: ImageName) -> list[str]:
        raise RegistryError("no tags")


def test_a_missing_label_or_a_registry_error_gives_the_steps_without_the_registry() -> None:
    plain = by_part(replace(CLAUDE, base_image=""), [pebble(CLAUDE)])["go"]
    registry = FailingRegistry()
    failed = by_part(CLAUDE, [pebble(CLAUDE)], BaseImageChecker(registry).check(BASE))["go"]
    for fix in (plain, failed):
        assert fix.steps[1].startswith("Option 1: if the service does not use these files, remove them")
        assert fix.steps[2] == "Option 2: make a new release when the publisher ships a fix of the base image."
        assert fix.steps[3].startswith("Run `./run.sh test` in ")
    assert plain.key == failed.key   # the key depends only on the findings
    assert BaseImageChecker(registry).check("ubuntu:26.04").error == "the label has no digest"
    incomplete = by_part(CLAUDE, [pebble(CLAUDE)], BaseImageChecker(registry).check("ubuntu:26.04"))["go"]
    assert incomplete.steps == failed.steps
    assert BaseImageChecker(registry).check(f"ubuntu@{PINNED}").error == "the label has no tag"
    assert registry.calls == 1   # only the check of BASE asks the registry


def test_the_registry_check_of_a_base_reference_runs_once_in_a_run() -> None:
    registry = FailingRegistry()
    checker = BaseImageChecker(registry)
    first, second = checker.check(BASE), checker.check(BASE)
    assert first is second and registry.calls == 1 and first.error.endswith("HTTP 503")


def test_a_group_with_base_files_and_build_files_gets_both_steps() -> None:
    hostops = Finding(SCANNER.id, "CVE-2026-5", "golang.org/x/net", "gobinary", "v0.37.0", "0.38.0", "HIGH",
                      locations=("usr/local/bin/hostops",))
    fix = by_part(SCANNER, [pebble(SCANNER), hostops], same())["go"]
    assert fix.summary == ("Raise Go golang.org/x/net to 0.38.0, and remove or update /usr/bin/pebble (Go "
                                   "stdlib v1.27.3 → 1.27.4) of the base image, in the maya_cve_scanner image")
    assert fix.steps[0].startswith("The Go binaries `/usr/local/bin/hostops` come from the image build")
    assert "`stdlib`" not in fix.steps[0] and fix.steps[1].startswith("The files `/usr/bin/pebble` come from the base")


def test_the_summary_names_four_packages_and_counts_the_others() -> None:
    findings = [Finding(target_id=SCANNER.id, vuln_id=f"CVE-2026-1{i}", package=f"lib{i}", package_type="python-pkg",
                        installed="1.0.0", fixed="1.0.1", severity="HIGH") for i in range(1, 6)]
    fix = by_part(target=SCANNER, findings=findings)["python"]
    assert fix.summary == ("Raise lib1 to 1.0.1, lib2 to 1.0.1, lib3 to 1.0.1, lib4 to 1.0.1 and 1 more "
                                   "in the maya_cve_scanner image")


def test_the_key_of_a_library_fix_stays() -> None:
    """The key depends on the group and on package=fixed of the findings, not on the layer or the base check."""
    old = by_part(CLAUDE, [replace(pebble(CLAUDE), in_base_image=False)])["go"]
    new = by_part(CLAUDE, [pebble(CLAUDE)], same())["go"]
    assert old.key == new.key and old.key.startswith("own_libraries:image-example_server-latest:go:")


# Pipeline


class CountingRegistry(FakeRegistry):
    def __init__(self, default: str) -> None:
        super().__init__(default)
        self.calls = 0

    def digest(self, image: ImageName, tag: str) -> str:
        self.calls += 1
        return super().digest(image, tag)


def test_a_run_checks_the_base_image_of_each_local_image_once(tmp_path: Path) -> None:
    access = FakeHost()
    for name in ("maya_cve_scanner", "example_broker"):
        access.image_info[f"sha256:{name}"] = ImageInfo(f"sha256:{name}", (f"{name}:latest",), (),
                                                        {"org.opencontainers.image.base.name": "ubuntu:26.04",
                                                         "org.opencontainers.image.base.digest": PINNED})
        access.add(name, f"sha256:{name}", f"{name}:latest", name, name)
    report = json.dumps({"Metadata": {"DiffIDs": [BASE_LAYER]}, "Results": [{
        "Target": "usr/bin/pebble", "Type": "gobinary", "Vulnerabilities": [{
            "VulnerabilityID": "CVE-2026-1", "PkgName": "stdlib", "InstalledVersion": "v1.27.3",
            "FixedVersion": "1.26.11, 1.27.4", "Severity": "HIGH", "Layer": {"DiffID": BASE_LAYER}}]}]})

    def trivy(run: ContainerRun) -> CommandResult:
        out = json.dumps({"Results": []}) if "rootfs" in run.args else report
        return CommandResult(("hostops", "run-container", "trivy"), 0, out, "")

    access.scan = trivy
    registry = CountingRegistry(NEWER)
    pipeline, store, _ = make_pipeline(tmp_path=tmp_path, host=access, settings=conf(), registry=registry)
    pipeline.run()
    manual = store.by_status(ActionStatus.MANUAL)
    assert len(manual) == 2 and registry.calls == 1
    for action in manual:
        assert f"`ubuntu:26.04@{NEWER}`" in action.manual_steps[1]
        assert action.summary.startswith("Remove or update /usr/bin/pebble (Go stdlib v1.27.3 → 1.27.4)")


# Host libraries

HOST = Target(id="host", kind=TargetKind.HOST, name="host", method=ScanMethod.ROOTFS)
VAULTKEEPER_PIP = "opt/example/.venv/lib/python3.14/site-packages/pip-25.1.1.dist-info/METADATA"


def host_fix(findings: list[Finding]) -> Candidate:
    [fix] = candidates([HOST], findings, conf(), {})
    return fix


def host_pip() -> list[Finding]:
    """pip in the venv of a host project: one finding for each fixed version."""
    return [Finding("host", f"CVE-2026-{i}", "pip", "python-pkg", "25.1.1", fixed, "HIGH",
                    locations=(VAULTKEEPER_PIP,))
            for i, fixed in enumerate(("25.3", "26.0", "26.1", "26.1.2", "26.2.0"))]


def test_pip_in_a_host_venv_gets_a_pin_in_the_project_of_the_venv() -> None:
    fix = host_fix(host_pip())
    assert fix.steps == ("Add `pip==26.2.0` to the `requirements.txt` of the project that makes the venv "
                         "`/opt/example/.venv` on h. Then run the script of the project that makes the venv, e.g. `install.sh` or `run.sh`: it upgrades the venv when `requirements.txt` changes.",)
    assert fix.summary == "Raise pip to 26.2.0 on h"
    assert fix.key.startswith("host_libraries:host:")


def test_another_host_library_gets_its_versions_and_its_paths() -> None:
    lodash = Finding("host", "CVE-2026-7", "lodash", "node-pkg", "4.17.20", "4.17.21", "HIGH",
                     locations=("usr/lib/node_modules/lodash/package.json",))
    system_pip = Finding("host", "CVE-2026-8", "pip", "python-pkg", "24.0", "25.3", "HIGH",
                         locations=("usr/lib/python3/dist-packages/pip-24.0.dist-info/METADATA",))
    fix = host_fix([*host_pip(), lodash, system_pip])
    assert fix.steps[0].startswith("Add `pip==26.2.0` to the `requirements.txt` of the project that makes the venv "
                                   "`/opt/example/.venv` on h.")
    assert fix.steps[1] == ("On h: update these packages with the tool that installed them (pip, npm, …): `lodash` "
                            "4.17.20 → 4.17.21, `pip` 24.0 → 25.3. The paths: "
                            "`/usr/lib/node_modules/lodash/package.json`, "
                            "`/usr/lib/python3/dist-packages/pip-24.0.dist-info/METADATA`.")
    assert fix.summary == "Raise lodash to 4.17.21 and pip to 26.2.0 on h"
    no_path = host_fix([replace(lodash, locations=())])
    assert no_path.steps[0].endswith("`lodash` 4.17.20 → 4.17.21. The Trivy report of the host gives the paths.")


def test_the_key_of_a_host_library_fix_stays() -> None:
    """The key depends on package=fixed of the findings, not on the paths."""
    moved = [replace(f, locations=()) for f in host_pip()]
    assert host_fix(host_pip()).key == host_fix(moved).key


# Vendored packages: copies inside another package that an SBOM lists, e.g. pip/_vendor/bom.cdx.json of pip

VENDORED = (("certifi", "2026.6.17", "2026.10.18", "CRITICAL"), ("msgpack", "1.1.2", "1.2.3", "HIGH"),
            ("setuptools", "70.3.0", "84.1.0", "HIGH"), ("urllib3", "2.7.0", "2.8.0", "MEDIUM"))


def vendored(target: Target) -> list[Finding]:
    return [Finding(target.id, f"CVE-2026-{20 + i}", name, "python-pkg", installed, fixed, severity,
                    locations=("Python",), vendored=True)
            for i, (name, installed, fixed, severity) in enumerate(VENDORED)]


def sbom_report() -> str:
    """A Trivy report with the vendored copies of pip (AnalyzedBy sbom, no FilePath) and a normal urllib3 2.7.0."""
    def package(name: str, version: str, uid: str, analyzer: str) -> dict[str, object]:
        entry: dict[str, object] = {
            "ID": f"{name}@{version}", "Name": name, "Version": version, "AnalyzedBy": analyzer,
            "Identifier": {"PURL": f"pkg:pypi/{name}@{version}", "UID": uid, "BOMRef": f"pkg:pypi/{name}@{version}"},
            "Layer": {"DiffID": "sha256:" + "b" * 64}}
        if analyzer != "sbom":
            entry["FilePath"] = f"opt/venv/lib/python3.14/site-packages/{name}-{version}.dist-info/METADATA"
        return entry

    def vuln(vid: str, name: str, version: str, uid: str) -> dict[str, object]:
        return {"VulnerabilityID": vid, "PkgID": f"{name}@{version}", "PkgName": name, "InstalledVersion": version,
                "FixedVersion": "9.0", "Severity": "HIGH", "Status": "fixed",
                "PkgIdentifier": {"PURL": f"pkg:pypi/{name}@{version}", "UID": uid}}

    return json.dumps({"Results": [{"Target": "Python", "Type": "python-pkg", "Packages": [
        package("certifi", "2026.6.17", "97d56ec27d90ea88", "sbom"),
        package("urllib3", "2.7.0", "u-sbom", "sbom"),
        package("urllib3", "2.7.0", "u-pip", "python-pkg"),
        package("requests", "2.31.0", "r-pip", "python-pkg")], "Vulnerabilities": [
        vuln("CVE-1", "certifi", "2026.6.17", "97d56ec27d90ea88"),
        vuln("CVE-2", "urllib3", "2.7.0", "u-pip"),
        vuln("CVE-3", "requests", "2.31.0", "r-pip"),
        {**vuln("CVE-4", "certifi", "2026.6.17", ""), "PkgIdentifier": {}}]}]})


def test_a_package_of_an_sbom_is_vendored_by_its_uid() -> None:
    by_id = {f.vuln_id: f for f in parse_report("t", sbom_report())}
    assert by_id["CVE-1"].vendored and by_id["CVE-1"].locations == ("Python",)
    # The UID tells the copy of pip from the installed urllib3 with the same ID.
    assert not by_id["CVE-2"].vendored and not by_id["CVE-3"].vendored
    assert by_id["CVE-4"].vendored   # no UID: the PkgID decides
    report = json.loads(sbom_report())
    for result in report["Results"]:
        del result["Packages"]
    assert not any(f.vendored for f in parse_report("t", json.dumps(report)))


def test_vendored_packages_get_their_own_step_in_a_local_image() -> None:
    fix = by_part(SCANNER, vendored(SCANNER))["python"]
    assert fix.steps[0] == ("The packages `certifi` 2026.6.17 → 2026.10.18, `msgpack` 1.1.2 → 1.2.3, `setuptools` "
                            "70.3.0 → 84.1.0, `urllib3` 2.7.0 → 2.8.0 are copies inside another package: an SBOM in "
                            "the image lists them, e.g. `pip/_vendor/bom.cdx.json` of pip. A pin does not change them. "
                            "Only a new release of that package fixes them. If the service does not need that "
                            "package, remove it from the image.")
    assert fix.steps[1] == "Run `./run.sh test` in `projects/maya/maya_cve_scanner`."
    assert fix.steps[2] .startswith("Make a new release of `projects/maya/maya_cve_scanner`: ") and len(fix.steps) == 6
    text = " ".join(fix.steps)
    assert "raise the pins" not in text and "venv seed" not in text and "setuptools==" not in text
    assert fix.summary == ("Copies of certifi, msgpack, setuptools and urllib3 inside another package "
                                   "(e.g. pip) in the maya_cve_scanner image")
    assert fix.risk.value == "critical"


def test_vendored_packages_with_pinned_and_seed_packages() -> None:
    fix = by_part(SCANNER, [aiohttp(SCANNER), *pip(SCANNER), *vendored(SCANNER)])["python"]
    assert fix.steps[0].endswith("`aiohttp` 3.14.3 → 3.14.4. A package that is not pinned comes from another "
                                 "package: raise that one.")
    assert fix.steps[1].startswith("In the workspace, in `projects/maya/maya_cve_scanner`: add "
                                   "`pip==26.2.0` to `requirements.txt`.")
    assert fix.steps[2].startswith("The packages `certifi` 2026.6.17 → 2026.10.18,")
    assert fix.steps[3].startswith("Run `./run.sh test` in ")
    assert fix.summary == ("Raise aiohttp to 3.14.4 and pip to 26.2.0, and copies of certifi, msgpack, "
                                   "setuptools and urllib3 inside another package (e.g. pip), in the maya_cve_scanner "
                                   "image")


def test_a_vendored_package_in_the_base_layer_is_not_a_file_of_the_base_image() -> None:
    fix = by_part(SCANNER, [replace(f, in_base_image=True) for f in vendored(SCANNER)], same())["python"]
    assert fix.steps[0].startswith("The packages `certifi`") and "base image" not in fix.steps[0]


def test_the_key_of_a_vendored_fix_stays() -> None:
    plain = by_part(SCANNER, [replace(f, vendored=False) for f in vendored(SCANNER)])["python"]
    fix = by_part(SCANNER, vendored(SCANNER))["python"]
    assert plain.key == fix.key and fix.key.startswith("own_libraries:image-maya_cve_scanner-latest:python:")


def test_vendored_packages_of_the_host_get_their_own_step() -> None:
    fix = host_fix([*host_pip(), *vendored(HOST)])
    assert fix.steps[0].startswith("Add `pip==26.2.0` to the `requirements.txt` of the project that makes the venv")
    assert "setuptools" not in fix.steps[0]
    assert fix.steps[1] == ("The packages `certifi` 2026.6.17 → 2026.10.18, `msgpack` 1.1.2 → 1.2.3, `setuptools` "
                            "70.3.0 → 84.1.0, `urllib3` 2.7.0 → 2.8.0 are copies inside another package: an SBOM on "
                            "h lists them, e.g. `pip/_vendor/bom.cdx.json` of pip. A pin does not change them. Only a "
                            "new release of that package fixes them. If the service does not need that package, "
                            "remove it from the venv.")
    assert len(fix.steps) == 2
    assert fix.summary == ("Raise pip to 26.2.0, and copies of certifi, msgpack, setuptools and urllib3 "
                                   "inside another package (e.g. pip), on h")
    only = host_fix(vendored(HOST))
    assert only.summary == ("Copies of certifi, msgpack, setuptools and urllib3 inside another package "
                                    "(e.g. pip) on h")
    assert len(only.steps) == 1
    assert only.key == host_fix([replace(f, vendored=False) for f in vendored(HOST)]).key


# Upgrade kinds


def test_the_kind_of_an_upgrade_comes_from_the_numbers() -> None:
    assert upgrade_kind("11.7.15", "11.11.5") == ("minor", "11.7", "11.11")
    assert upgrade_kind("18.7-alpine", "19.0-alpine") == ("major", "18", "19")
    assert upgrade_kind("2.11.9-alpine", "2.11.10-alpine") == ("patch", "2.11.9", "2.11.10")
    assert upgrade_kind("18", "18.1") == ("minor", "18", "18.1")
    assert upgrade_kind("latest", "19.0") == ("", "", "") and upgrade_kind("18.0", "18") == ("", "", "")
