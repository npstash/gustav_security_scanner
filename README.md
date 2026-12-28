# maya_cve_scanner

The vulnerability scanner of a Docker host. It scans the host and the image of each container with Trivy. It reports to
Mattermost, runs the low-impact fixes, and runs each other fix after an approval in Mattermost.

Each fix has one post in the Mattermost channel. An approver can click **Approve**, **Mark done** for a manual fix,
**Ignore** and **Unignore**. A fix that needs a reboot also has **Approve and reboot now** and **Approve and reboot at
03:00**. The setting `reboot_time` gives the time.

Each type of fix is one solver: a module in `src/maya_cve_scanner/solvers/`. For a new type, add a module and its entry in
`SOLVERS` of `solvers/__init__.py`.

The files of a host are in its deployment project, e.g. `projects/deployment_<host>/maya_cve_scanner/`. The
deployment project sets the time of the daily scan. By default, there is no daily scan.

- Design, the steps of a run and the posts: [sdd/DESIGN.md](sdd/DESIGN.md)
- Risk and impact: [sdd/DESIGN.md, section 6.1](sdd/DESIGN.md#risk-and-impact)
- Solvers: [sdd/DESIGN.md, section 6.1](sdd/DESIGN.md#solvers)
- Reboots: [sdd/DESIGN.md, section 6.1](sdd/DESIGN.md#reboots)
- States of a fix and its posts: [sdd/DESIGN.md, section 6.1](sdd/DESIGN.md#states-of-a-fix)
- Configuration keys and secrets: [sdd/DESIGN.md, section 8.1](sdd/DESIGN.md#81-configuration)
- Folders, mounts and deployment: [sdd/DESIGN.md, section 9](sdd/DESIGN.md#9-deployment)

## Commands

| Task | Command |
| --- | --- |
| Deploy a release | `deploy.sh` of the deployment project |
| Check the configuration and the secrets | `docker compose run --rm maya_cve_scanner check` in the deploy folder |
| One scan now | `docker exec -d maya_cve_scanner python -m maya_cve_scanner scan`; the log shows the run |
| One dry run: the fixes go through all states and run no command | `... scan --dry-run` |
| Delete each post of the bot in the channel | `docker exec maya_cve_scanner python -m maya_cve_scanner clear` |
| Log | `${HOST_STATE_HOME}/maya_cve_scanner/maya_cve_scanner.log` |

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

- A manual fix only gives the steps: a person does them.
- If `/run` is not a separate mount of the host, `hostops` refuses the host scan. The summary then names the host
  as a failed target. The image scans and the fixes still work.

## Build

`requirements.txt` pins the wheels of maya-creds and of `maya-hostops-client` by URL.

## Tests

`./run.sh test`

Test plan: [sdd/STP.md](sdd/STP.md)

## Release

A tag `maya_cve_scanner-vX.Y.Z` builds the image `ghcr.io/npstash/maya_cve_scanner:X.Y.Z` and the
release with the deploy bundle `maya_cve_scanner-deploy-X.Y.Z.tar.gz` and `SHA256SUMS`. The bundle holds
`compose.yaml` with the image of the version, `prepare.sh`, the grants files and `image-signature.json`. This file is the
GitHub attestation of the image: `hostops` and the credential daemon accept the container only with it. `SHA256SUMS` and
`image-signature.json` are also files of the release. The tag version must equal the version in `pyproject.toml`.
