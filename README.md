# gustav_security_scanner

The security scanner of a Docker host. It scans the host and the image of each container with Trivy. An agent of the
Agent Broker plans the fixes. The service reports to Mattermost, runs the low-impact fixes, and runs each other fix
after an approval in Mattermost.

Each fix has one post in the Mattermost channel. An approver can click **Approve**, **Mark done** for a manual fix,
**Ignore** and **Unignore**. Risk and impact have a colour mark, because Mattermost cannot colour words.

The files of a host are in its deployment project, e.g. `projects/deployment_nuc15/gustav_security_scanner/`. The
deployment project sets the time of the daily scan. By default, there is no daily scan.

- Design, the steps of a run and the posts: [sdd/DESIGN.md](sdd/DESIGN.md)
- Risk, impact and fix kinds: [sdd/DESIGN.md, section 6.1](sdd/DESIGN.md#risk-and-impact)
- States of a fix and its posts: [sdd/DESIGN.md, section 7.3](sdd/DESIGN.md#73-states-of-a-fix)
- Configuration keys and secrets: [sdd/DESIGN.md, section 8.1](sdd/DESIGN.md#81-configuration)
- Folders, mounts and deployment: [sdd/DESIGN.md, section 9](sdd/DESIGN.md#9-deployment)

## Commands

| Task | Command |
| --- | --- |
| Deploy a release | `deploy.sh` of the deployment project |
| Check the configuration and the secrets | `docker compose run --rm gustav_security_scanner check` in the deploy folder |
| One scan now | `docker exec -d gustav_security_scanner python -m gustav_security_scanner scan`; the log shows the run |
| One scan with another listed model | `... scan --model <agent:model>` |
| One dry run: the fixes go through all states and run no command | `... scan --dry-run` |
| Delete each post of the bot in the channel | `docker exec gustav_security_scanner python -m gustav_security_scanner clear` |
| Log | `${HOST_STATE_HOME}/gustav_security_scanner/gustav_security_scanner.log` |

## Trivy version

The deployment project pins `trivy.image` with its digest. Before a change of the version, check the signature:

```
docker buildx imagetools inspect aquasec/trivy:<version> --format '{{json .Manifest.Digest}}'
docker run --rm ghcr.io/sigstore/cosign/cosign:<version> verify \
    --certificate-identity-regexp 'https://github\.com/aquasecurity/' \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com \
    ghcr.io/aquasecurity/trivy@<digest>
```

## Limitations

- The reboot after a kernel fix is manual. A manual fix only gives the steps: a person does them.
- If `/run` is not a separate mount of the host, `hostops` refuses the host scan. The summary then names the host
  as a failed target. The image scans and the fixes still work.
- The agent has web tools. A prompt injection in a CVE text could make it send the package versions and the
  exposure of the host to a web site.

## Build

The requirements pin the client wheels by URL in `requirements.txt`: `gustav-agent-broker-client` (the client of the
Agent Broker) and `gustav-hostops-client` (the client of `hostops`).

## Tests

`./run.sh test`

Test plan: [sdd/STP.md](sdd/STP.md)

## Release

A tag `gustav_security_scanner-vX.Y.Z` builds the image `ghcr.io/npstash/gustav_security_scanner:X.Y.Z` and the
release with the deploy bundle `gustav_security_scanner-deploy-X.Y.Z.tar.gz` and `SHA256SUMS`. The bundle holds
`compose.yaml` with the image of the version, `prepare.sh` and `hostops-grants.yaml`. The tag version must equal
the version in `pyproject.toml`.
