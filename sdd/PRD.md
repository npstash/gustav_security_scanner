# Product Requirements Document (PRD) — maya_cve_scanner

**SDD template version:** 2/Service

## Terms

- **Automatic fix:** A fix that runs without an approval.
- **Candidate:** A possible fix that a solver makes from the findings.
- **Deployment project:** The project that deploys the service to one host. It holds the configuration of the service for that host.
- **Dry run:** A run in which each fix goes through all states and runs no command. A dry fix is a fix of a dry run.
- **Finding:** One vulnerability of one package version in one target.
- **Fix:** An action that removes findings from one target or more, e.g. an upgrade of packages. A fix has a solver, a risk and an impact.
- **Impact:** What a fix does to the services of the host: low, medium or high.
- **Manual fix:** A fix with no command. Its post gives the exact steps for a person.
- **Risk:** How likely a compromise is without the fix: low, high or critical.
- **Run:** One scan of all targets, with its reports and its automatic fixes.
- **Solver:** The part of the service that knows one type of vulnerability and its fix.
- **Target:** One thing that the service scans: the host, or one image that a container uses.

## 1. Goal and context

- **Vision:** maya_cve_scanner finds and fixes the vulnerabilities of a Docker host.

## 4. Scope

### In scope

- Scan the host and the image of each container, running and stopped.
- Report to Mattermost: a summary, and one post for each fix.
- Run the low-impact fixes. Run each other fix after an approval in Mattermost.
- Reboot the host after a fix that needs it, if the approver chose a reboot: immediately or at a configured time.
- A person can approve a fix, ignore it, unignore it, or mark a manual fix as done.
- A dry run: each fix goes through all states and runs no command.

### Out of scope (non-goals)

- The steps of a manual fix. The post gives the exact steps for a person or another agent.

## 6. Drivers

- **D-01** — Find and fix the vulnerabilities of the host and of the image of each container.
- **D-02** — Run only the low-impact fixes without a person. A person approves each other fix.
- **D-03** — A fault in the service container must not give access to the host.
- **D-04** — Each fix is traceable to the person who approved it.
- **D-05** — The scanner can learn to fix new types of vulnerabilities automatically. A new type needs only a new solver.
  The goal is as few manual actions as possible.

## 7. Constraints

- **C-01** — Scan only with Trivy. Scan the host and the images of all containers, running and stopped.
- **C-02** — Reach Docker and the host only through `hostops`. The service has no Docker socket and no Docker CLI.
- **C-07** — Get each secret only from the credential store of maya-creds. The container has no vault.
- **C-08** — Keep each value of a host out of the project. The deployment project of the host gives the configuration.

## 8. Open issues

None.
