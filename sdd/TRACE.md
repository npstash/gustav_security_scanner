# Requirement Trace (TRACE) — gustav_security_scanner

**SDD template version:** 2/Service

## Terms

None.

## 1. Requirements

| DESIGN item | Container | Component | Module |
| --- | --- | --- | --- |
| DESIGN 6.1 | Scanner service | Command line | `src/gustav_security_scanner/cli.py` |
| DESIGN 6.1 | Scanner service | Approval listener | `src/gustav_security_scanner/approvals.py` |
| DESIGN 6.1 | Scanner service | Pipeline | `src/gustav_security_scanner/lock.py` |
| DESIGN 6.1: Scheduler | Scanner service | Scheduler | `src/gustav_security_scanner/service.py` |
| DESIGN 6.1: Fix worker | Scanner service | Fix worker | `src/gustav_security_scanner/service.py` |
| DESIGN 6.1: Fix worker | Scanner service | Pipeline | `src/gustav_security_scanner/pipeline.py` |
| DESIGN 6.1: Run | Scanner service | Pipeline | `src/gustav_security_scanner/pipeline.py` |
| DESIGN 6.1: Inventory | Scanner service | Inventory | `src/gustav_security_scanner/inventory.py` |
| DESIGN 6.1: Trivy scans | Scanner service | Trivy runner | `src/gustav_security_scanner/trivy.py` |
| DESIGN 6.1: Trivy scans | Trivy container | — | — |
| DESIGN 6.1: Exposure | Scanner service | Exposure reader | `src/gustav_security_scanner/exposure.py` |
| DESIGN 6.1: Upstream check | Scanner service | Upstream checker | `src/gustav_security_scanner/upstream.py` |
| DESIGN 6.1: Upstream check | Scanner service | Registry client | `src/gustav_security_scanner/registry.py` |
| DESIGN 6.1: Risk and impact | Scanner service | Candidate rules | `src/gustav_security_scanner/candidates.py` |
| DESIGN 6.1: Risk and impact | Scanner service | — | `src/gustav_security_scanner/models.py` |
| DESIGN 6.1: Fix candidates | Scanner service | Candidate rules | `src/gustav_security_scanner/candidates.py` |
| DESIGN 6.1: Fix candidates | Scanner service | Candidate rules | `src/gustav_security_scanner/steps.py` |
| DESIGN 6.1: Library fixes | Scanner service | Candidate rules | `src/gustav_security_scanner/candidates.py` |
| DESIGN 6.1: Library fixes | Scanner service | Candidate rules | `src/gustav_security_scanner/steps.py` |
| DESIGN 6.1: Library fixes | Scanner service | Candidate rules | `src/gustav_security_scanner/versions.py` |
| DESIGN 6.1: Plan | Scanner service | Planner client | `src/gustav_security_scanner/planner.py` |
| DESIGN 6.1: Plan | Scanner service | Planner client | `src/gustav_security_scanner/broker.py` |
| DESIGN 6.1: First state of a fix | Scanner service | Pipeline | `src/gustav_security_scanner/pipeline.py` |
| DESIGN 6.1: Selection of the new fixes | Scanner service | Pipeline | `src/gustav_security_scanner/pipeline.py` |
| DESIGN 6.1: Fix commands | Scanner service | Executor | `src/gustav_security_scanner/executor.py` |
| DESIGN 6.1: Fix commands | Scanner service | Host access | `src/gustav_security_scanner/hostops.py` |
| DESIGN 6.1: Mattermost posts | Scanner service | Fix posts | `src/gustav_security_scanner/fixposts.py` |
| DESIGN 6.1: Mattermost posts | Scanner service | Mattermost poster | `src/gustav_security_scanner/mattermost.py` |
| DESIGN 6.1: States of a fix | Scanner service | Fix posts | `src/gustav_security_scanner/fixposts.py` |
| DESIGN 6.1: States of a fix | Scanner service | Mattermost poster | `src/gustav_security_scanner/mattermost.py` |
| DESIGN 6.1: Approval listener | Scanner service | Approval listener | `src/gustav_security_scanner/approvals.py` |
| DESIGN 6.2 | Scanner service | Command line | `src/gustav_security_scanner/cli.py` |
| DESIGN 6.2 | Scanner service | Scheduler | `src/gustav_security_scanner/service.py` |
| DESIGN 6.2 | Scanner service | Fix worker | `src/gustav_security_scanner/service.py` |
| DESIGN 6.2 | Scanner service | Approval listener | `src/gustav_security_scanner/approvals.py` |
| DESIGN 6.2 | Scanner service | Pipeline | `src/gustav_security_scanner/pipeline.py` |
| DESIGN 6.2 | Scanner service | Inventory | `src/gustav_security_scanner/inventory.py` |
| DESIGN 6.2 | Scanner service | Trivy runner | `src/gustav_security_scanner/trivy.py` |
| DESIGN 6.2 | Scanner service | Exposure reader | `src/gustav_security_scanner/exposure.py` |
| DESIGN 6.2 | Scanner service | Upstream checker | `src/gustav_security_scanner/upstream.py` |
| DESIGN 6.2 | Scanner service | Registry client | `src/gustav_security_scanner/registry.py` |
| DESIGN 6.2 | Scanner service | Candidate rules | `src/gustav_security_scanner/candidates.py` |
| DESIGN 6.2 | Scanner service | Planner client | `src/gustav_security_scanner/planner.py` |
| DESIGN 6.2 | Scanner service | Fix posts | `src/gustav_security_scanner/fixposts.py` |
| DESIGN 6.2 | Scanner service | Mattermost poster | `src/gustav_security_scanner/mattermost.py` |
| DESIGN 6.2 | Scanner service | Executor | `src/gustav_security_scanner/executor.py` |
| DESIGN 6.2 | Scanner service | Host access | `src/gustav_security_scanner/host.py` |
| DESIGN 6.2 | Scanner service | Host access | `src/gustav_security_scanner/hostops.py` |
| DESIGN 6.2 | Scanner service | State store | `src/gustav_security_scanner/store.py` |
| DESIGN 8.1 | Scanner service | Command line | `src/gustav_security_scanner/config.py` |
| DESIGN 8.2 | Scanner service | Command line | `src/gustav_security_scanner/cli.py` |
| DESIGN 8.2 | Scanner service | Command line | `src/gustav_security_scanner/config.py` |
| DESIGN 8.3 | Scanner service | State store | `src/gustav_security_scanner/store.py` |
| DESIGN 8.3 | Scanner service | Pipeline | `src/gustav_security_scanner/lock.py` |
| DESIGN 8.4 | Scanner service | Candidate rules | `src/gustav_security_scanner/candidates.py` |
| DESIGN 8.4 | Scanner service | — | `src/gustav_security_scanner/models.py` |
| DESIGN 8.5 | Scanner service | Pipeline | `src/gustav_security_scanner/pipeline.py` |
| DESIGN 8.5 | Scanner service | Planner client | `src/gustav_security_scanner/planner.py` |
| DESIGN 8.6: Request to the agent | Scanner service | Planner client | `src/gustav_security_scanner/planner.py` |
| DESIGN 8.6: Reply of the agent | Scanner service | Planner client | `src/gustav_security_scanner/planner.py` |
| DESIGN 8.6: Summary post | Scanner service | Mattermost poster | `src/gustav_security_scanner/mattermost.py` |
| DESIGN 8.6: Root post of a fix | Scanner service | Mattermost poster | `src/gustav_security_scanner/mattermost.py` |
| DESIGN 8.6: Description | Scanner service | Mattermost poster | `src/gustav_security_scanner/mattermost.py` |
| DESIGN 8.6: Replies | Scanner service | Mattermost poster | `src/gustav_security_scanner/mattermost.py` |
| DESIGN 8.6: Button request of Mattermost | Scanner service | Approval listener | `src/gustav_security_scanner/approvals.py` |
| DESIGN 8.7 | Scanner service | — | `hostops-grants.yaml` |

## 2. Open issues

None.
