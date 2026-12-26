# Product Requirements Document (PRD) — gustav_security_scanner

**SDD template version:** 2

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
- The steps of a manual fix. The post gives the exact steps to a person or to a coding agent.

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
