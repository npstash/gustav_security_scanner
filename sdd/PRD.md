# Product Requirements Document (PRD) — gustav_security_scanner

**SDD template version:** 2

## Terms

- **Agent:** The AI agent that the Agent Broker runs for the service. It rates the candidates.
- **Agent Broker:** An external service that runs the agent in a session.
- **Automatic fix:** A fix that runs without an approval.
- **Candidate:** A possible fix that the rules of the service make from the findings.
- **Credential store:** The interface of maya-creds that gives a secret to the service.
- **Deployment project:** The project that deploys the service to one host. It holds the configuration of the service for that host.
- **Dry run:** A run in which each fix goes through all states and runs no command. A dry fix is a fix of a dry run.
- **Finding:** One vulnerability of one package version in one target.
- **Fix:** An action that removes findings from one target or more, e.g. an upgrade of packages. A fix has a kind, a risk and an impact.
- **hostops:** The host operation service of the target host. It does each Docker and host operation of the service.
- **Impact:** What a fix does to the services of the host: low, medium or high.
- **Kind:** The type of a fix. Each kind has a fixed command template in the service.
- **Manual fix:** A fix with no command. Its post gives the exact steps for a person.
- **Mattermost:** The chat server that shows the reports of the service.
- **Plan:** The checked reply of the agent for the candidates of a run, with one entry for each candidate.
- **Risk:** How likely a compromise is without the fix: low, high or critical.
- **Run:** One scan of all targets, with its plan, its reports and its automatic fixes.
- **Target:** One thing that the service scans: the host, or one image that a container uses.
- **Trivy:** The vulnerability scanner that the service uses.
- **Vault:** The store of the secrets of maya-creds.

## 1. Goal and context

- **Vision:** gustav_security_scanner finds and fixes the vulnerabilities of a Docker host.

## 4. Scope

### In scope

- Scan the host and the image of each container, running and stopped.
- An agent of the Agent Broker rates the fixes.
- Report to Mattermost: a summary, and one post for each fix.
- Run the low-impact fixes. Run each other fix after an approval in Mattermost.
- A person can approve a fix, ignore it, unignore it, or mark a manual fix as done.
- A dry run: each fix goes through all states and runs no command.

### Out of scope (non-goals)

- A reboot of the host. The post of the fix gives it as a manual step.
- The steps of a manual fix. The post gives the exact steps.

## 6. Drivers

- **D-01** — Find and fix the vulnerabilities of the host and of the image of each container.
- **D-02** — Run only the low-impact fixes without a person. A person approves each other fix.

## 7. Constraints

- **C-01** — Scan only with Trivy. Scan the host and the images of all containers, running and stopped.
- **C-02** — Reach Docker and the host only through `hostops`. The service has no Docker socket and no Docker CLI.
- **C-03** — The agent gives data, not commands. Each fix kind has a fixed command template in the service.
- **C-04** — The agent can raise the risk and the impact of a fix. It cannot lower them, add a fix or remove a fix.
- **C-05** — Without a valid plan of the agent, no fix runs without an approval.
- **C-06** — Use the agent only through the Agent Broker. Give the agent only web tools.
- **C-07** — Get each secret only from the credential store of maya-creds. The container has no vault.
- **C-08** — Keep each value of a host out of the project. The deployment project of the host gives the configuration.

## 8. Open issues

None.
