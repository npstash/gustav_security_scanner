# Releases

## 0.0.3 — 2026-12-14 — 4dfa8c7ee238

### Functional changes
- The scanner uses the client library 0.1.0 of the Agent Broker. It names its client ID as its user.
- Each message to the planner has its own session with a new chat. The scanner deletes the session and the chat after the reply.

### Quality attributes
- After a timeout, the scanner interrupts the planner. It tries and logs each cleanup step.

## 0.0.2 — 2026-12-11 — 422b959573ff

### Functional changes
- The service needs a credential daemon of maya-auth 0.0.5.

## 0.0.1 — 2026-12-11 — 565bbb013cff

### Functional changes
- The service scans the host and the image of each container with Trivy.
- An agent of the Agent Broker plans the fixes.
- Mattermost gets a summary and one post for each fix.
- The service runs the low-impact fixes. Each other fix runs after an approval in Mattermost.
- A person can approve, ignore, unignore or mark a manual fix as done.
- `scan --dry-run` makes a dry run.
- The service gets its secrets from the credential store of maya-auth 0.0.4.
- A version tag publishes the image and a release with the deploy bundle.
