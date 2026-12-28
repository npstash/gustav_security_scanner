# Requirement Trace (TRACE) — maya_cve_scanner

**SDD template version:** 2/Service

## Terms

None.

## 1. Requirements

| DESIGN item | Container | Component | Module |
| --- | --- | --- | --- |
| DESIGN 6.1 | Scanner service | Command line | `src/maya_cve_scanner/cli.py` |
| DESIGN 6.1 | Scanner service | Approval listener | `src/maya_cve_scanner/approvals.py` |
| DESIGN 6.1 | Scanner service | Pipeline | `src/maya_cve_scanner/lock.py` |
| DESIGN 6.1: Scanner service | Scanner service | — | — |
| DESIGN 6.1: Trivy container | Trivy container | — | — |
| DESIGN 6.1: Scheduler | Scanner service | Scheduler | `src/maya_cve_scanner/service.py` |
| DESIGN 6.1: Fix worker | Scanner service | Fix worker | `src/maya_cve_scanner/service.py` |
| DESIGN 6.1: Fix worker | Scanner service | Pipeline | `src/maya_cve_scanner/pipeline.py` |
| DESIGN 6.1: Run | Scanner service | Pipeline | `src/maya_cve_scanner/pipeline.py` |
| DESIGN 6.1: Inventory | Scanner service | Inventory | `src/maya_cve_scanner/inventory.py` |
| DESIGN 6.1: Trivy scans | Scanner service | Trivy runner | `src/maya_cve_scanner/trivy.py` |
| DESIGN 6.1: Trivy scans | Trivy container | — | — |
| DESIGN 6.1: Upstream check | Scanner service | Upstream checker | `src/maya_cve_scanner/upstream.py` |
| DESIGN 6.1: Upstream check | Scanner service | Registry client | `src/maya_cve_scanner/registry.py` |
| DESIGN 6.1: Risk and impact | Scanner service | Solvers | `src/maya_cve_scanner/solvers/base.py` |
| DESIGN 6.1: Risk and impact | Scanner service | — | `src/maya_cve_scanner/models.py` |
| DESIGN 6.1: Solvers | Scanner service | Solvers | `src/maya_cve_scanner/solvers/__init__.py` |
| DESIGN 6.1: Solvers | Scanner service | Solvers | `src/maya_cve_scanner/solvers/deployment.py` |
| DESIGN 6.1: Solvers | Scanner service | Solvers | `src/maya_cve_scanner/solvers/old_kernels.py` |
| DESIGN 6.1: Solvers | Scanner service | Solvers | `src/maya_cve_scanner/solvers/kernel.py` |
| DESIGN 6.1: Solvers | Scanner service | Solvers | `src/maya_cve_scanner/solvers/kernels.py` |
| DESIGN 6.1: Solvers | Scanner service | Solvers | `src/maya_cve_scanner/solvers/docker_engine.py` |
| DESIGN 6.1: Solvers | Scanner service | Solvers | `src/maya_cve_scanner/solvers/host_packages.py` |
| DESIGN 6.1: Solvers | Scanner service | Solvers | `src/maya_cve_scanner/solvers/apt.py` |
| DESIGN 6.1: Solvers | Scanner service | Solvers | `src/maya_cve_scanner/solvers/rebuilt_image.py` |
| DESIGN 6.1: Solvers | Scanner service | Solvers | `src/maya_cve_scanner/solvers/newer_tag.py` |
| DESIGN 6.1: Solvers | Scanner service | Solvers | `src/maya_cve_scanner/solvers/own_packages.py` |
| DESIGN 6.1: Solvers | Scanner service | Solvers | `src/maya_cve_scanner/solvers/own_libraries.py` |
| DESIGN 6.1: Solvers | Scanner service | Solvers | `src/maya_cve_scanner/solvers/host_libraries.py` |
| DESIGN 6.1: Solvers | Scanner service | Solvers | `src/maya_cve_scanner/solvers/aio_update.py` |
| DESIGN 6.1: Solvers | Scanner service | Solvers | `src/maya_cve_scanner/solvers/base.py` |
| DESIGN 6.1: Solvers | Scanner service | Solvers | `src/maya_cve_scanner/images.py` |
| DESIGN 6.1: Library fixes | Scanner service | Solvers | `src/maya_cve_scanner/solvers/own_libraries.py` |
| DESIGN 6.1: Library fixes | Scanner service | Solvers | `src/maya_cve_scanner/solvers/host_libraries.py` |
| DESIGN 6.1: Library fixes | Scanner service | Solvers | `src/maya_cve_scanner/solvers/libraries.py` |
| DESIGN 6.1: Library fixes | Scanner service | Solvers | `src/maya_cve_scanner/versions.py` |
| DESIGN 6.1: First state of a fix | Scanner service | Pipeline | `src/maya_cve_scanner/pipeline.py` |
| DESIGN 6.1: Selection of the new fixes | Scanner service | Pipeline | `src/maya_cve_scanner/pipeline.py` |
| DESIGN 6.1: Fix commands | Scanner service | Executor | `src/maya_cve_scanner/executor.py` |
| DESIGN 6.1: Fix commands | Scanner service | Host access | `src/maya_cve_scanner/hostops.py` |
| DESIGN 6.1: Fix commands | Scanner service | Solvers | `src/maya_cve_scanner/solvers/apt.py` |
| DESIGN 6.1: Reboots | Scanner service | Reboots | `src/maya_cve_scanner/reboots.py` |
| DESIGN 6.1: Mattermost posts | Scanner service | Fix posts | `src/maya_cve_scanner/fixposts.py` |
| DESIGN 6.1: Mattermost posts | Scanner service | Mattermost poster | `src/maya_cve_scanner/mattermost.py` |
| DESIGN 6.1: States of a fix | Scanner service | Fix posts | `src/maya_cve_scanner/fixposts.py` |
| DESIGN 6.1: States of a fix | Scanner service | Mattermost poster | `src/maya_cve_scanner/mattermost.py` |
| DESIGN 6.1: Approval listener | Scanner service | Approval listener | `src/maya_cve_scanner/approvals.py` |
| DESIGN 6.2: Command line | Scanner service | Command line | — |
| DESIGN 6.2: Scheduler | Scanner service | Scheduler | — |
| DESIGN 6.2: Fix worker | Scanner service | Fix worker | — |
| DESIGN 6.2: Approval listener | Scanner service | Approval listener | — |
| DESIGN 6.2: Pipeline | Scanner service | Pipeline | — |
| DESIGN 6.2: Inventory | Scanner service | Inventory | — |
| DESIGN 6.2: Trivy runner | Scanner service | Trivy runner | — |
| DESIGN 6.2: Upstream checker | Scanner service | Upstream checker | — |
| DESIGN 6.2: Registry client | Scanner service | Registry client | — |
| DESIGN 6.2: Solvers | Scanner service | Solvers | — |
| DESIGN 6.2: Reboots | Scanner service | Reboots | — |
| DESIGN 6.2: Fix posts | Scanner service | Fix posts | — |
| DESIGN 6.2: Mattermost poster | Scanner service | Mattermost poster | — |
| DESIGN 6.2: Executor | Scanner service | Executor | — |
| DESIGN 6.2: Host access | Scanner service | Host access | — |
| DESIGN 6.2: State store | Scanner service | State store | — |
| DESIGN 8.1 | Scanner service | Command line | `src/maya_cve_scanner/config.py` |
| DESIGN 8.2 | Scanner service | Command line | `src/maya_cve_scanner/cli.py` |
| DESIGN 8.2 | Scanner service | Command line | `src/maya_cve_scanner/config.py` |
| DESIGN 8.3 | Scanner service | State store | `src/maya_cve_scanner/store.py` |
| DESIGN 8.3 | Scanner service | Pipeline | `src/maya_cve_scanner/lock.py` |
| DESIGN 8.4 | Scanner service | Solvers | `src/maya_cve_scanner/solvers/base.py` |
| DESIGN 8.4 | Scanner service | — | `src/maya_cve_scanner/models.py` |
| DESIGN 8.5 | Scanner service | Pipeline | `src/maya_cve_scanner/pipeline.py` |
| DESIGN 8.6: Summary post | Scanner service | Mattermost poster | `src/maya_cve_scanner/mattermost.py` |
| DESIGN 8.6: Root post of a fix | Scanner service | Mattermost poster | `src/maya_cve_scanner/mattermost.py` |
| DESIGN 8.6: Description | Scanner service | Mattermost poster | `src/maya_cve_scanner/mattermost.py` |
| DESIGN 8.6: Replies | Scanner service | Mattermost poster | `src/maya_cve_scanner/mattermost.py` |
| DESIGN 8.6: Button request of Mattermost | Scanner service | Approval listener | `src/maya_cve_scanner/approvals.py` |
| DESIGN 8.7 | host | — | `hostops-grants.yaml` |
| DESIGN 8.7 | host | — | `maya-creds-vaultkeeper-daemon-grants.yaml` |

## 2. Open issues

None.
