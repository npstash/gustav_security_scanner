# Releases

## 0.0.8 — 2026-12-28 — 7c799a07f11d

### Functional changes
- The project has the new name maya_cve_scanner. The image is `ghcr.io/npstash/maya_cve_scanner`. The service, its folders and its environment variables use the name.
- The service does not use the Agent Broker. The setting `planner`, the option `--model` and the secrets of the broker are removed.
- The service does not read the routes of Traefik. The setting `exposure` is removed.
- Each low-impact fix runs automatically. Each type of fix is one solver.
- A fix that needs a reboot has the buttons "Approve and reboot now" and "Approve and reboot at 03:00". The setting `reboot_time` gives the time.
- An image of `deployment.local_images` is an own image, also from a registry. Its steps start with a new release.
- The base image comes from the labels `org.opencontainers.image.base.name` and `org.opencontainers.image.base.digest`.
- The state database has a new schema. Delete the `state.db` of an earlier version.
- The service needs maya-hostops 0.0.4. It uses `/run/maya/hostops.sock` by default.
- The release holds `image-signature.json`, the attestation of the image. `prepare.sh` writes it and the grants files into `grants/maya_cve_scanner/` of the deploy folder.
- The container is not in the Docker network `gustav`.

## 0.0.7 — 2026-12-22 — 3463b2b3da8f

### Functional changes
- The service uses the wheel maya-creds 0.0.6. maya-creds replaces maya-auth.
- The service needs the credential daemon maya-creds-vaultkeeper-daemon. Set `credentials.socket` to its socket, e.g. `/run/gustav/maya-creds-vaultkeeper-daemon.sock`.
- The deploy bundle and `prepare.sh` use the grants files `maya-creds-vaultkeeper-daemon-grants.yaml` and `maya-creds-vaultkeeper-daemon-grants.override.yaml`. They do not read the grants files with the old name.

## 0.0.6 — 2026-12-22 — 5c0238836371

### Functional changes
- The exposure check reads the public host names from the dynamic configuration file of Traefik: `exposure.traefik_container` (default `traefik`) and `exposure.traefik_routes`.
- A route to a container in a Docker network makes that container public, also with no published port.
- A Traefik router with no known host name and a service with no load balancer servers give a warning in the log.

## 0.0.5 — 2026-12-21 — e6d34e76fdd0

### Functional changes
- The container is in the Docker network `gustav` of the gustav services.
- The planner reaches the Agent Broker with HTTP, by default at `http://gustav_agent_broker:38443`. `planner.url` is optional.
- The scanner uses the client library 0.1.2 of the Agent Broker.

## 0.0.4 — 2026-12-19 — 53a58a9c3dd0

### Functional changes
- The project has the new name gustav. The image is `ghcr.io/npstash/gustav_security_scanner`, and the service, its environment variables and its folders use the name `gustav_security_scanner`.

## 0.0.3 — 2026-12-14 — 34d870f4ac42

### Functional changes
- The scanner uses the client library 0.1.0 of the Agent Broker. It names its client ID as its user.
- Each message to the planner has its own session with a new chat. The scanner deletes both after the reply.
- `planner.timeout_seconds` limits the creation of the session and the wait for the reply.
- The cleanup runs after the time limit. A slow or failed cleanup does not discard a reply that came.
- After a timeout, the scanner interrupts the command of the planner before the cleanup.
- The scanner tries each cleanup step. It logs a failed step as a warning.

## 0.0.2 — 2026-12-11 — 565bbb013cff

### Functional changes
- The service needs a credential daemon of maya-auth 0.0.5.

## 0.0.1 — 2026-12-11 — 963821b96027

### Functional changes
- The service scans the host and the image of each container with Trivy.
- An agent of the Agent Broker plans the fixes.
- Mattermost gets a summary and one post for each fix.
- The service runs the low-impact fixes. Each other fix runs after an approval in Mattermost.
- A person can approve, ignore, unignore or mark a manual fix as done.
- `scan --dry-run` makes a dry run.
- The service gets its secrets from the credential store of maya-auth 0.0.4.
- A version tag publishes the image and a release with the deploy bundle.
