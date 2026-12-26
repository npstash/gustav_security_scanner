# Design — gustav_security_scanner

**SDD template version:** 2

## Terms

- **Agent:** The AI agent that the Agent Broker runs for the service. It rates the candidates.
- **Agent Broker:** An external service that runs the agent in a session.
- **Approver:** A Mattermost user of the setting `approvers`. An approver approves, ignores, unignores or marks a fix as done.
- **Automatic fix:** A fix that runs without an approval.
- **Candidate:** A possible fix that the rules of the service make from the findings.
- **Credential daemon:** The service of maya-creds on the target host. It gives the secrets of the service from its vault.
- **Credential store:** The interface of maya-creds that gives a secret to the service.
- **Deployment project:** The project that deploys the service to one host. It holds the configuration of the service for that host.
- **Dry run:** A run in which each fix goes through all states and runs no command. A dry fix is a fix of a dry run.
- **Exposure:** How a target is reachable: the public host names of the reverse proxy and the published ports.
- **Finding:** One vulnerability of one package version in one target.
- **Fix:** An action that removes findings from one target or more, e.g. an upgrade of packages. A fix has a kind, a risk and an impact.
- **hostops:** The host operation service of the target host. It does each Docker and host operation of the service.
- **Impact:** What a fix does to the services of the host: low, medium or high.
- **Key:** The identifier of a fix. The same fix in two runs has the same key.
- **Kind:** The type of a fix. Each kind has a fixed command template in the service.
- **Local image:** A target without a digest reference of its repository.
- **Manual fix:** A fix with no command. Its post gives the exact steps for a person.
- **Mattermost:** The chat server that shows the reports of the service.
- **Nextcloud AIO image:** An image whose reference starts with the setting `docker.aio_image_prefix`.
- **Operator:** A person or an agent that deploys the service and runs its commands.
- **Patch tag:** The newest tag of the same form as the tag of an image that changes only the last number.
- **Plan:** The checked reply of the agent for the candidates of a run, with one entry for each candidate.
- **Rebuilt tag:** The tag of an image, when the registry has another digest for it.
- **Registry image:** A target with a digest reference of its repository.
- **Risk:** How likely a compromise is without the fix: low, high or critical.
- **Run:** One scan of all targets, with its plan, its reports and its automatic fixes.
- **Target:** One thing that the service scans: the host, or one image that a container uses.
- **Trivy:** The vulnerability scanner that the service uses.
- **Vault:** The store of the secrets of maya-creds.
- **Vendored package:** A copy of a package inside another package.
- **Venv seed package:** One of the packages `pip`, `setuptools` and `wheel`.

## 1. Constraints

### 1.1 Design constraints

- **DC-01** — Run the service in one container with a read-only root file system and `no-new-privileges`.
- **DC-02** — `containers.run` of `hostops` refuses a mount source that a container can write. Thus the service
  container does not mount the Trivy cache.

### 1.2 Constraint map

| Constraint | DESIGN items |
| --- | --- |
| C-01 | 4, 6.1, KF-05 |
| C-02 | 3, 4, 6.1, 8.7, 9.2 |
| C-03 | 6.1, 8.6 |
| C-04 | 6.1, 8.6 |
| C-05 | 6.1 |
| C-06 | 3, 6.1, KF-04 |
| C-07 | 8.2, KF-06 |
| C-08 | 8.1, 9.3 |
| DC-01 | 9.2 |
| DC-02 | 9.2 |

## 2. Architecture choices

None.

## 3. System context (C4 level 1)

System boundary: inside are the scanner service, its Trivy containers and its stored data. Near but outside are
`hostops`, the Docker Engine, the credential daemon of maya-creds and the deployment project of the host.

```mermaid
flowchart TD
    A[Approver<br/><i>person, Mattermost user</i>]:::external -->|reads posts, clicks buttons| M[Mattermost<br/><i>external system</i>]:::external
    O[Operator<br/><i>person or agent</i>] -->|deploys, runs commands| S[gustav_security_scanner<br/><i>this system</i>]
    M -->|button actions, HTTP| S
    S -->|posts, edits and deletes posts, REST API| M
    S -->|plan requests, HTTP| B[Agent Broker<br/><i>external system</i>]
    S -->|host and Docker operations, JSON-RPC, Unix socket| H[hostops<br/><i>external system</i>]
    S -->|reads secrets, Unix socket| C[Credential daemon of maya-creds<br/><i>external system</i>]
    S -->|reads manifests, tags and images, HTTPS| R[Image registries<br/><i>external system</i>]
    S -->|loads the vulnerability database, HTTPS| V[Trivy database<br/><i>external system</i>]
```

- **Approver:** a Mattermost user of the setting `approvers`. Approves, ignores, unignores or marks a fix as done.
- **Operator:** deploys the service with the deployment project, and runs the commands of section 6.1.
- **Mattermost:** shows the summary and the posts of the fixes. Sends each button click to the service.
- **Agent Broker:** runs the planner agent in a session with only web tools. The service reaches it in the Docker
  network `gustav`.
- **hostops:** the host operation service of the target host. It does each Docker and host operation of the service.
- **Credential daemon of maya-creds:** gives the secrets of the service from its vault.
- **Image registries:** give the digests and the tags of the images, and the images for the upstream scans.
- **Trivy database:** the vulnerability database that Trivy loads.

## 4. Containers (C4 level 2)

```mermaid
flowchart TD
    M[Mattermost] -->|button actions, HTTP POST| SV
    subgraph S[gustav_security_scanner]
        SV[Scanner service<br/><i>Python, image gustav_security_scanner</i>]
        T[Trivy container<br/><i>aquasec/trivy, one for each scan</i>]
        D[(State database<br/><i>SQLite, state.db</i>)]
        F[(Run results<br/><i>files, results/</i>)]
        L[(Log file)]
        K[(Trivy cache<br/><i>host folder</i>)]
    end
    SV -->|runs and fixes, SQL| D
    SV -->|writes reports and plan files| F
    SV -->|writes| L
    SV -->|containers.run and other methods, JSON-RPC| H[hostops]:::external
    H -->|creates and starts containers, Engine API| E[Docker Engine]:::external
    E -->|runs| T
    T -->|reads and writes| K
    T -->|reads, read-only mount| HF[(Root file system of the host)]
    T -->|reads images by digest, HTTPS| R[Image registries]
    T -->|loads the database, HTTPS| V[Trivy database]
    SV -->|reads manifests and tags, HTTPS| R
    SV -->|posts, REST API| M
    SV -->|sessions, HTTP| B[Agent Broker]
    SV -->|preload of the secrets, Unix socket| C[Credential daemon of maya-creds]
```

- **Scanner service:** runs the scans, the approval listener and the fix worker. It holds no secret on disk. Its
  code is the Python package `src/gustav_security_scanner/`.
- **Trivy container:** scans one target and writes its JSON report to stdout. `hostops` creates it for each scan
  and gives the output to the scanner service. See "Trivy scans" in section 6.1.
- **State database:** the runs and the fixes. See section 8.3.
- **Run results:** the Trivy reports, the list of the targets and the plan files of the last run. See section 8.5.
- **Log file:** the log of the service.
- **Trivy cache:** the vulnerability database and the cache of Trivy. Only the Trivy container mounts it.

## 5. Components (C4 level 3)

### 5.1 Scanner service

```mermaid
flowchart TD
    subgraph SV[Scanner service]
        CLI[Command line] --> SCH[Scheduler]
        CLI --> PL[Pipeline]
        CLI --> MP[Mattermost poster]
        SCH --> PL
        FW[Fix worker] --> PL
        AL[Approval listener] --> ST[State store]
        AL --> FP[Fix posts]
        AL -->|wakes| FW
        PL --> INV[Inventory]
        PL --> TR[Trivy runner]
        PL --> EXP[Exposure reader]
        PL --> UP[Upstream checker]
        PL --> CR[Candidate rules]
        PL --> PN[Planner client]
        PL --> FP
        PL --> EX[Executor]
        PL --> ST
        UP --> TR
        UP --> RC[Registry client]
        INV --> HA[Host access]
        TR --> HA
        EXP --> HA
        EX --> INV
        EX --> HA
        FP --> MP
        FP --> ST
    end
    M[Mattermost] -->|HTTP POST| AL
    CLI -->|preload, secrets.get| C[Credential daemon]
    HA -->|JSON-RPC| H[hostops]
    RC -->|HTTPS| R[Image registries]
    PN -->|HTTP| B[Agent Broker]
    MP -->|REST API| M
    ST -->|SQL| D[(State database)]
```

- **Command line:** reads the configuration, preloads the secrets and runs a command of section 6.1.
- **Scheduler:** starts the daily run at the time of the setting `schedule`.
- **Fix worker:** runs the approved fixes, one after the other.
- **Approval listener:** the HTTP server of the Mattermost buttons. See "Approval listener" in section 6.1.
- **Pipeline:** does one run (KF-01 and KF-02) and runs one fix (KF-03). It holds the run lock.
- **Inventory:** gives the targets. See "Inventory" in section 6.1.
- **Trivy runner:** runs a Trivy container for one target and reads its report into findings.
- **Exposure reader:** describes how each target is reachable: the published ports and the reverse proxy.
- **Upstream checker:** checks the registry for a rebuilt tag, a newer tag and the digest of a base image.
- **Registry client:** reads the digest of a tag and the tags of a repository.
- **Candidate rules:** make the fix candidates from the findings, with their risk, impact, key and manual steps.
- **Planner client:** sends the candidates to the agent and checks its reply. See KF-04.
- **Fix posts:** the root post and the thread of each fix, and the summary.
- **Mattermost poster:** posts, edits and deletes the posts of the bot through the REST API of Mattermost.
- **Executor:** makes the commands of a fix from its kind and runs them.
- **Host access:** the calls to `hostops`.
- **State store:** the runs and the fixes in the state database.

## 6. Interfaces

### 6.1 Container interfaces

| Container | Operation | Description |
| --- | --- | --- |
| Scanner service | `serve` | The default command. Fail each fix that was running: see "Fix worker". Start the approval listener, the fix worker and the scheduler. Stop at `SIGTERM` or `SIGINT`. |
| Scanner service | `scan [--model <agent:model>] [--dry-run]` | Do one run now, with the reports and the automatic fixes, then stop. See KF-01 and KF-02. `--model` selects another model of `planner.models` for this run. `--dry-run` makes a dry run. The approvals of the run go to the listener of the `serve` process. |
| Scanner service | `check` | Load the configuration and the secrets. Check the access token of the bot and the channel. Post nothing. Log the user name of the bot. |
| Scanner service | `clear` | Delete each post of the bot in the channel: the root posts, then the replies of the bot to other posts. Log the number. Do not change the state database. |
| Scanner service | `POST /mattermost/action` | Do the operation of a button. See "Approval listener". |
| Scanner service | `GET /health` | Return `{"status": "ok"}`. |
| Trivy container | Scan of one target | Scan the vulnerabilities of the OS packages and the language libraries of one target. Write the JSON report to stdout. See "Trivy scans". |

These rules apply to each command:

- A command starts only with a valid configuration and each secret of `credentials.secrets`. Else it exits with
  code 1. See sections 8.1 and 8.2.
- `--model` and `--dry-run` work only with `scan`. With another command, they are a configuration error.
- `check` and `clear` exit with code 1 if Mattermost refuses the request.
- The run lock lets only one scan step or fix run at a time. It applies across the `serve` and `scan` processes.
- A time in a message is the local time of the target host, with the zone, e.g. `2026-11-23 22:04 CET`.

#### Scheduler

- Start a run each day at `SCHEDULE` (off), in the local time of the target host. With `off`, start no daily run.
- After a failed run, the next run starts on the next day.

#### Fix worker

- Run each approved fix, in the order of its last change. See KF-03.
- Look for approved fixes each `WORKER_POLL_S` (60 s), and immediately after an approval.
- At the start of `serve`, set each running fix to failed. Its output is `interrupted by a restart of the service`.
  Do not run it again.

#### Run

KF-01 and KF-02 show a run.

1. Make the run ID `yyyymmdd-HHMMSS-xxxx` from the local start time. A normal run first deletes the dry fixes,
   their posts, and the dry runs with their summaries.
2. Delete the run results of the earlier runs. Write the report of each target and the list of the targets.
3. Add the exposure, check the registries, and make the candidates. A `waiting` candidate counts in the summary only.
4. Select the new fixes. Plan them, set their first state, apply the limits, and store them.

The run closes each earlier fix of the same type that waits and that this run does not find again:

- If this run has another fix of the same kind for the same target, the fix is "Superseded". Else it is "Resolved".
- A fix of a target that this run could not scan stays.
- A fix of a target that is gone, e.g. the image of an earlier tag, closes.
- If the inventory failed, each fix stays.
- A fix of an earlier run with another key, e.g. of a changed library group, becomes "Superseded".

Then the run posts the summary and the new fixes: first the automatic fixes, then the fixes that wait for an
approval, then the manual fixes. Each group is in the order of the severity. The run is "failed" if a target failed,
else "done".

#### Inventory

- The targets are the host, then one target for each image that a container uses, running or stopped.
- The containers of one image share one target.
- The reference of a target is the reference of its first container. If Docker gives only the image ID, use the first
  tag of the image, else its first digest reference, else the image ID.
- A target with a digest reference of its repository is a registry image. A target without it is a local image.
- If `hostops` cannot give the containers or the images, the run scans only the host. The run then marks the
  inventory as failed.

#### Trivy scans

Each scan is one `containers.run` request to `hostops`:

- The image is `trivy.image`. It must have a digest.
- The network is `bridge`: Trivy loads its database and reads the registries.
- The user is the default of `hostops`: the UID and the GID of the scanner service.
- `HOME` and `/tmp` are tmpfs mounts. The Trivy cache is mounted read-write.
- The time limit is `TRIVY_RUN_TIMEOUT_S` (3600 s). Trivy itself has the time limit `TRIVY_TIMEOUT` (30m).

The target gives the mounts and the source of the scan:

| Target | Source of the scan |
| --- | --- |
| Host | The root file system of the host, mounted read-only at `/host`, without the mounts below it. An empty tmpfs hides each path of `trivy.hidden_paths` below `/host`. |
| Registry image | The image from its registry, by its digest. |
| Local image | The image as a tar file at `/images/<target>.tar`. The mount source `image:<image ID>` of `hostops` gives the file. The service writes no image file. |

- If the remote scan of a registry image fails, scan it again as a local image. If this scan succeeds, the target is
  a local image. Else the target fails with both errors.
- A refusal of `hostops` or a failure of Trivy makes a failed target. It does not stop the run.
- A finding is one vulnerability of one package version in one target. The same finding in two results counts one
  time. Its locations are the files of each result.
- A finding is in the base image if its layer is the first layer of the image.
- A finding is vendored if an SBOM in the target lists its package, e.g. `pip/_vendor/bom.cdx.json` of pip. A
  vendored package is a copy inside another package.
- Only a finding with a fixed version gives a fix.

#### Exposure

- Describe each target in one line for the plan: the public host names of the reverse proxy, then each published
  port with its interface. A container in the host network has "host network".
- The public host names come from the dynamic configuration file of Traefik `exposure.traefik_routes`
  (`TRAEFIK_ROUTES`) in the container `exposure.traefik_container` (`TRAEFIK_CONTAINER`). Without a container or a
  readable file, only the ports count.
- Read the host names of each router from the `Host` matchers of its rule, in backticks or in double quotes.
  Ignore a negated `Host` matcher and the other matchers, e.g. `PathPrefix` or `HostRegexp`. A router that reaches
  a service, but has no host name, gives no host name.
- Read the target of each router from the server URLs of its service. A service name `<name>@<provider>` is the
  service `<name>`. A service without load balancer servers, e.g. a weighted service, gives no target.
- A target `host.docker.internal`, `localhost` or an IP address is a published port of the host. Another target is
  a container in a Docker network: its name gives the host names to the target with that container. The server URL
  must use the container name. The comparison ignores the case.
- A host name is public when any router for it reaches a service, also when a middleware limits a path.
- Ignore a router with no rule or no known service, and the unknown keys.
- The exposure is a fact for the agent. No rule raises a risk because of the exposure.

#### Upstream check

The check applies to each registry image with fixable findings, Nextcloud AIO included:

1. If the registry digest of the same tag differs from the local digest, Trivy scans the new digest.
   The findings that it does not have are the fixes of the rebuilt tag.
2. The newer tags of the same form have the same prefix `v`, the same suffix and the same count of numbers.
   The patch tag is the newest tag that changes only the last number. Trivy scans it.
3. The other tag is the newest tag of the same major version. Without one, it is the newest tag of a higher major
   version. Trivy does not scan it.
4. A registry error ends the check of the image. The results before the error stay.

- The registry gives an anonymous token. The service reads only manifests and tag lists.
- A failed scan of a new image gives no fixes for that image.

The base image check applies to each local image with fixable library findings in its base image:

- The label `gustav.base.image` gives `<name>:<tag>@<digest>`. The service asks the registry for the digest of
  `<name>:<tag>`.
- A label without a digest or without a tag is incomplete. The service does not ask the registry.
- Each base reference gets one request in a run.
- A registry error does not stop the run.

#### Risk and impact

| Risk | Meaning | Rule |
| --- | --- | --- |
| low | A compromise soon is unlikely | Trivy severity LOW, MEDIUM or UNKNOWN |
| high | A compromise is likely. An immediate action is not necessary | Trivy severity HIGH |
| critical | A compromise can occur at any time | Trivy severity CRITICAL |

The risk of a fix is the highest risk of its findings.

| Impact | Meaning | Fixes |
| --- | --- | --- |
| low | Automatic. No service stops | `apt_upgrade` of host packages, `remove_old_kernels` |
| medium | Automatic after an approval. A service stops for a time | `apt_upgrade` of the Docker engine, `pull_recreate` |
| high | A reboot or a manual step is necessary | `apt_upgrade` of the kernel or of a core library, each `manual` fix |

#### Fix candidates

| Kind | Commands | When |
| --- | --- | --- |
| `apt_upgrade` | `packages.upgrade` of the packages. A kernel fix then runs `packages.autoremove`. The output tells if a reboot is necessary | Host packages from apt |
| `pull_recreate` | `compose.update_services` of the Compose services of the image | The registry rebuilt the same tag, the new image fixes findings, and the containers have Compose labels |
| `remove_old_kernels` | `packages.autoremove`. It installs nothing and needs no reboot | Findings only in kernels older than the running kernel |
| `manual` | None. The post gives the exact steps | Each other fix |
| `waiting` | None. No post | The registry has no image that fixes the findings yet. The summary counts the image |

The rules give these candidates for each kind of target. The first group that matches a host finding gets it.

| Target | Group | Fix |
| --- | --- | --- |
| Host | Packages that are not from apt | One `manual` fix. See "Library fixes" |
| Host | Packages of a kernel version older than the running kernel | `remove_old_kernels`, impact low |
| Host | Kernel packages, `libc6`, `libc-bin`, `systemd`, `dbus` and its parts | `apt_upgrade`, impact high, with the manual steps of the reboot |
| Host | `docker-ce`, `docker.io`, `docker-engine`, `containerd`, `containerd.io`, `runc` | `apt_upgrade`, impact medium |
| Host | Each other apt package | `apt_upgrade`, impact low |
| Nextcloud AIO image | Findings that a rebuilt image fixes | One `manual` AIO update for all such images. The other findings wait |
| Local image | OS packages | `manual`: deploy the image again. Its build installs the fixed OS packages |
| Local image | Libraries | One `manual` fix for each group of the Trivy type. See "Library fixes" |
| Registry image | Findings that the rebuilt tag fixes | `pull_recreate` |
| Registry image | Findings that the patch tag fixes | `manual`: change the tag in the deployment project |
| Registry image | Other findings, if an other tag exists | `manual`: decide on an upgrade. The first step names its kind |
| Registry image | Other findings | `waiting` |

- An image whose reference starts with `docker.aio_image_prefix` (`AIO_IMAGE_PREFIX`) is a Nextcloud AIO image.
- A package of one kernel version never gets a newer version. A kernel fix upgrades the kernel meta packages of
  its flavour instead: `linux-<flavour>`, `linux-image-<flavour>`, `linux-headers-<flavour>`, `linux-tools-<flavour>`.
- The running kernel is the kernel that the service container sees: a container shares the kernel of the host.
  Without a known version, each kernel finding goes to the kernel upgrade.
- An apt fix covers only the findings of its packages.
- A local image is in `deployment.local_images` by the last part of its repository. Without an entry, its fix has no
  steps and says so.
- The kind of an upgrade is major if the first number of the tag changes. It is minor if the second number changes,
  else patch. A tag without numbers gets no kind.
- A major upgrade of the image `postgres`, by the last part of the repository, gets two more steps. Before the
  upgrade, dump each database with `pg_dumpall`. After the upgrade, restore the dump into the new version.
- The steps of the Nextcloud AIO update: update in the AIO interface ("Stop containers", then "Start and update
  containers"), or let AIO update the containers in its daily backup.
- The rules, not the agent, write the manual steps. The steps name the files, the commands and the deploy command of
  the deployment project, then a check of the containers.

#### Library fixes

The libraries of a local image get one manual fix for each group of their Trivy type:

| Group | Trivy types | Steps |
| --- | --- | --- |
| Python | `python-pkg`, `pip`, `pipenv`, `poetry`, `uv` | Raise the pins in `requirements.txt` or `pyproject.toml`. The venv seed packages `pip`, `setuptools` and `wheel` get a new pin in `requirements.txt` |
| Go | `gobinary` | The files in the image and the fixed module versions. Raise their source in the `Dockerfile` |
| Each other type | e.g. `node-pkg`, `jar` | The files and the fixed versions. Raise their source in the `Dockerfile` |

- A file of the base image stays in the group of its type. Its steps depend on the base image check:

  | Base image check | Steps |
  | --- | --- |
  | Another digest | Option 1: deploy the image again. Its build pulls the new digest, which is not scanned. Option 2: remove the files in the `Dockerfile` |
  | The same digest | No newer base image yet. Option 1: remove the files. Option 2: deploy again when the publisher ships a fix |
  | No label, an incomplete label or a registry error | Option 1: remove the files. Option 2: deploy again when the publisher ships a fix |

- A vendored package stays in the group of its type. It gets its own step: a pin does not change it, and only a new
  release of the owner package fixes it. If the service does not need the owner package, remove it.
- A vendored package is not a venv seed package and not a file of the base image.
- The steps name the folder of `deployment.local_images.<image>.dockerfile`: this folder builds the image. They end
  with `./run.sh test` in this folder, the commit, the deploy command and a check.
- Each library fix covers one image.

The libraries of the host get one manual fix:

- The steps name the paths of the findings. A path inside a `.venv` folder becomes the path of the venv.
- A venv seed package of a Python type in a `.venv` folder gets a new pin. The pin goes into `requirements.txt` of
  the project that makes the venv. Then run the script of that project that makes the venv.
- Each other package: update it with the tool that installed it. The step names the installed version, the fixed
  version and the paths.
- A vendored package gets its own step.

The fixed version and the summary of a library fix come from these rules:

- The fixed version of a finding is the lowest fixed version on the major.minor line of the installed version that
  is not lower than the installed version.
- If the line has no such version, the fixed version is the highest fixed version.
- A final release comes before a pre-release. A pre-release is the fixed version only if no final release fixes
  the finding.
- The fixed version of a package is the highest fixed version of its findings.
- Versions compare as versions, not as text. A version of another form compares by its leading numbers, then as text.
- The rules write the summary from the fixed versions, e.g. "Raise aiohttp to 3.14.4 in the x image". The agent
  cannot change it.

#### Plan

KF-04 gives the session of each request. The agent gets the candidates and the facts, and returns one entry for
each candidate. Section 8.6 gives the request and the reply.

- Send the new candidates in batches of `planner.batch` (`PLANNER_BATCH`, 5 candidates). Send each batch up to
  `PLAN_ATTEMPTS` (2) times.
- Accept an entry only if it names a candidate of the batch. Ignore an unknown candidate. The first entry of a
  candidate applies.
- Accept packages only for `apt_upgrade`, and only packages of the candidate. Else ignore the entry.
- The risk is the higher value of the rules and of the agent. The impact is the higher value too.
- An invalid risk or impact gets the value of the rules. The other fields of the entry stay.
- The agent cannot remove a fix. A skip becomes a remark, and the fix stays listed.
- Make each text of the agent one line. Remove the Mattermost mentions and the links from it. Cut the summary to
  `SUMMARY_TEXT_MAX` (200 characters), the effect to `EFFECT_TEXT_MAX` (300 characters) and the remark to
  `REMARK_TEXT_MAX` (200 characters).
- A candidate without a valid entry keeps the values of the rules. Its fix waits for an approval.
- A batch without a valid reply makes the plan of the run not valid. Then no fix of the run runs automatically.
- Keep each request and each reply in the run results, for an audit.
- Each request has its own session with a new chat. The user of the session is the client ID
  `gustav_security_scanner`.
- The session has the model, the effort and only the tools of the selected model. The chat is in the workspace
  `planner.workspace` (`PLANNER_WORKSPACE`, gustav_security_scanner).
- The client reaches the broker with HTTP in the Docker network `gustav`, with the login of the broker.
- `planner.timeout_seconds` (`PLANNER_TIMEOUT_S`, 1800 s) limits the creation of the session and the wait for the
  reply.
- The cleanup runs after this limit. A reply that came is kept.
- The service tries each step of the cleanup. A failed step is not an error of the plan.
- A notice of the command, or no reply in the time limit, is a failed attempt.
- The instructions allow web searches only with CVE IDs, package names, image names and versions.

#### First state of a fix

- A `manual` fix waits for a person.
- A fix with the impact low runs automatically if two conditions are true: the plan of the run is valid, and the
  agent gave an entry for the fix.
- Each other fix waits for an approval.

#### Selection of the new fixes

For each candidate, the latest fix with the same key and of the same type (normal or dry) decides:

| Latest fix with the same key | Result |
| --- | --- |
| Ignored | No new fix. The summary counts it as ignored |
| Approved or running | No new fix |
| Done, of the kind `pull_recreate` or `remove_old_kernels` | No new fix. apt can keep a kernel that the scan found |
| Waits for an approval or a person, with a post | No new fix. The waiting fix keeps its post and counts in the summary |
| Each other case | A new fix |

- A manual fix that a person marked done gets a new fix if a later scan finds it again.
- `limits.approve` (`LIMIT_APPROVE`, 20 fixes) and `limits.manual` (`LIMIT_MANUAL`, 20 fixes) limit the fixes that
  wait at a time. The fixes that still wait count.
- A run keeps the most severe new fixes up to the limit. The other new fixes get no record and no post. A later
  scan proposes them again.
- The order of the severity is the risk, then the impact, then the target name, then the summary.

#### Fix commands

The executor makes the commands from the kind of the fix and checked values only:

- `apt_upgrade`: each package name must be a valid Debian package name. A fix with the package
  `linux-image-<flavour>` is a kernel fix. See "Fix candidates".
- `pull_recreate`: read the current containers of the target. Group their Compose services by project. Each project
  and each service name must be valid. A target without a Compose container makes the fix fail before a command.
- The commands run one after the other. The first failed command ends the fix.
- The output of a fix is one line `ok: <command>` for each command. The last apt command adds "A reboot is
  necessary." or "No reboot is necessary.".
- The output of a failed command is `failed (<code>): <command>` and its last `FAILED_OUTPUT_LINES` (15 lines).
- A refusal of `hostops`, or a request that it cannot do, has the code `HOSTOPS_ERROR_CODE` (125).
- A dry fix runs no command. Its output is `none - dry run`.

The service uses these methods of `hostops`. The `hostops` design defines their behaviour.

| Use | Method of `hostops` |
| --- | --- |
| Inventory | `containers.list`, `images.list` |
| Trivy scans | `containers.run` |
| Exposure | `containers.read_file` |
| `apt_upgrade` | `packages.upgrade`, for a kernel fix also `packages.autoremove` |
| `remove_old_kernels` | `packages.autoremove` |
| `pull_recreate` | `compose.update_services` |

#### Mattermost posts

The service posts as a bot through the REST API of Mattermost, into the channel `mattermost.channel`. Section 8.6
gives the format of each post.

- Each new fix gets one root post. Each state change edits the root post. "States of a fix" gives the states.
- The thread of a fix has only three replies: the description when the fix leaves its first state, the commands
  when it starts, and the output when it ends.
- A run deletes the summaries of the earlier runs of the same type (normal or dry).
- A new critical fix that is not automatic adds a mention of `mattermost.mention_on_critical`
  (`MENTION_ON_CRITICAL`, all) to the summary.
- The summary links each listed fix to its post. Without a site URL of Mattermost, the summary has no links.
- The service deletes posts only for Unignore, for the dry fixes before a normal run, for the summaries of earlier
  runs, and for `clear`.
- A refused post does not change the state of the fix.
- The access token of the bot never goes into a log or a message.

#### States of a fix

| State | Status line of the root post | Header mark | Buttons |
| --- | --- | --- | --- |
| Automatic | none | none | none |
| Waits for an approval | none | none | Approve, Ignore |
| Waits for a person | none | none | Mark done, Ignore |
| Approved | `Approved at <time> by <user>.` or `Approved automatically at <time> (impact low).`, then `Queued at <time>.` | none | none |
| Running | `Started at <time>.` | none | none |
| Done | `Done at <time>.` | ✅ | none |
| Failed | `Failed at <time>.` | ❗ | none |
| Done by a person | `Marked done at <time> by <user>.` | ✅ | none |
| Ignored | `Marked to ignore at <time> by <user>.` | ✅ | Unignore |
| Resolved | `Resolved at <time> (not found by the scan).` | ✅ | none |
| Superseded | `Superseded at <time>.` | none, grey colour | none |

The first four states are the first states. A root post in a first state shows the description and no status line.

- An automatic fix gets the lines "Approved automatically" and "Queued" when the run starts it.
- If the executor cannot make the commands, the fix fails with the output `not started: <error>`.
- A second click changes nothing. See "State store" in section 6.2.

#### Approval listener

The listener serves `POST /mattermost/action` on `listen.host` (`LISTEN_HOST`, 0.0.0.0) and `listen.port`
(`LISTEN_PORT`, 8080). The body is the button request of Mattermost: section 8.6.

| Condition | HTTP status | Reply text |
| --- | --- | --- |
| Another path | 404 | `Not found.` |
| No body, or a body larger than `ACTION_BODY_MAX` (65536 bytes), or a body that is not valid | 400 | `The request is not valid.` |
| An unknown operation | 400 | `Unknown operation.` |
| The user is not in `approvers` | 200 | `<user> cannot approve fixes.` |
| No fix with this ID, or a wrong token | 403 | `The request is not valid.` |
| The fix is not in a state for the operation | 200 | `Not changed: the fix is <state>.` |
| The operation changed the fix | 200 | `Approved.`, `Done.`, `Ignored.` or `Unignored.` |

| Operation | Button | From state | To state |
| --- | --- | --- | --- |
| `approve` | Approve | Waits for an approval | Approved. The worker starts the fix |
| `mark_done` | Mark done | Waits for a person | Done |
| `ignore` | Ignore | Waits for an approval or for a person | Ignored. A later scan does not post its key again |
| `unignore` | Unignore | Ignored | The first state of the fix, with its description and its buttons. The description reply is deleted |

- The reply goes to Mattermost first. Then the service changes the post. A fix starts only after its post says
  "Queued".
- Ignore applies to one key. A changed fix of the same target, e.g. a newer version, has another key.

#### Dry run

Only `scan --dry-run` makes a dry run. The configuration has no setting for it.

- A dry fix goes through all states, with its posts and its buttons. It runs no command.
- Normal fixes and dry fixes do not see each other. A dry run does not close, count or post a normal fix. Dry runs
  see each other.
- A normal fix runs its commands also when a dry run approves or starts it.
- A normal run first deletes the dry fixes and the dry runs. See KF-01.
- A dry run posts to the main channel and mentions like a normal run.

#### Known limits

- `hostops` refuses the mount source `/` if `/run` is not a separate mount of the host. Then the host scan fails
  with "not granted", and the summary names the host as a failed target. The image scans and the fixes still work.
- The agent has web tools. A prompt injection in a CVE text could make it send data of the request to a web site:
  the package versions and the exposure of the host.

### 6.2 Component interfaces

| Component | Interface | Used by |
| --- | --- | --- |
| Command line | Run a command of section 6.1 | Operator |
| Scheduler | Wait for the time of the daily run, then start it | Command line |
| Fix worker | Run the approved fixes. Wake up now | Command line, approval listener |
| Approval listener | Serve the button requests | Mattermost |
| Pipeline | Do one run. Run the approved fixes. Fail the fixes that a restart interrupted | Command line, scheduler, fix worker |
| Inventory | Give the targets of the host | Pipeline, executor |
| Trivy runner | Scan one target and give its findings and its raw report | Pipeline, upstream checker |
| Exposure reader | Add the exposure to each target | Pipeline |
| Upstream checker | Give the rebuilt tag, the patch tag and the other tag of an image, with the findings that they fix. Give the current digest of a base image | Pipeline |
| Registry client | Give the digest of a tag and the tags of a repository | Upstream checker |
| Candidate rules | Give the candidates of the targets and findings | Pipeline |
| Planner client | Give the plan of a list of candidates | Pipeline |
| Fix posts | Post a fix, change its state on its post, delete a post, post and edit the summary | Pipeline, approval listener |
| Mattermost poster | Post, edit and delete a post of the bot. Give the link of a post. Check the token. Delete each post of the bot | Fix posts, command line |
| Executor | Give the commands of a fix, and run them | Pipeline |
| Host access | List the containers and the images. Run a container. Read a file of a container. Give the steps of the apt and Compose operations | Inventory, Trivy runner, exposure reader, executor |
| State store | Store and query the runs and the fixes. Change the state of a fix only from an expected state | Pipeline, approval listener, fix posts |

## 7. Key flows

### KF-01 — Run, part 1: scan and plan

- **Story, requirements or operations:** `scan`, `serve`

```mermaid
sequenceDiagram
    participant P as Scanner service
    participant S as State database
    participant H as hostops
    participant R as Image registries
    participant B as Agent Broker
    P->>P: take the run lock
    P->>S: normal run: delete the dry fixes and the dry runs
    P->>S: start the run
    P->>H: containers.list, images.list
    loop each target
        P->>H: containers.run of Trivy
        H-->>P: JSON report
    end
    P->>H: containers.read_file of the route file of Traefik
    loop each registry image with fixable findings
        P->>R: digest of the tag, tags
        P->>H: containers.run of Trivy for the new image
    end
    P->>R: digest of each base image
    P->>P: release the run lock
    P->>P: make the candidates, select the new fixes
    P->>B: plan of each batch (KF-04)
    P->>P: first states, limits
    P->>S: store the new fixes
```

### KF-02 — Run, part 2: close, report and automatic fixes

- **Story, requirements or operations:** `scan`, `serve`

```mermaid
sequenceDiagram
    participant P as Scanner service
    participant S as State database
    participant M as Mattermost
    participant H as hostops
    P->>S: close the earlier open fixes
    P->>M: change the posts of the closed fixes
    P->>M: delete the summaries of the earlier runs of the same type
    P->>M: post the summary
    P->>M: post each new fix
    P->>M: edit the summary with the links
    loop each automatic fix
        P->>P: run the fix (KF-03)
        P->>H: commands of the fix
    end
    P->>S: finish the run
```

### KF-03 — Approval and run of a fix

- **Story, requirements or operations:** `POST /mattermost/action`, `serve`

```mermaid
sequenceDiagram
    participant A as Approver
    participant M as Mattermost
    participant L as Scanner service
    participant S as State database
    participant H as hostops
    A->>M: click Approve
    M->>L: POST /mattermost/action
    L->>S: waits for an approval to approved
    L-->>M: Approved.
    L->>M: approval line, description reply, Queued
    L->>L: wake the fix worker
    L->>S: approved to running
    L->>M: Started, commands reply
    L->>H: commands of the fix
    H-->>L: exit code, output
    L->>S: running to done or failed
    L->>M: Done or Failed, output reply
```

### KF-04 — Plan session

- **Story, requirements or operations:** `scan`, `serve`

```mermaid
sequenceDiagram
    participant P as Planner client
    participant B as Agent Broker
    P->>B: create a session with a new chat
    B-->>P: session, chat ID
    P->>B: read the events of the session
    P->>B: send the request as one command
    B-->>P: reply or notice of the command
    opt timeout
        P->>B: interrupt the command
    end
    P->>B: delete the session
    P->>B: delete the chat
```

### KF-05 — Trivy scan of one target

- **Story, requirements or operations:** Scan of one target

```mermaid
sequenceDiagram
    participant P as Scanner service
    participant H as hostops
    participant E as Docker Engine
    participant T as Trivy container
    participant K as Trivy cache
    participant V as Trivy database
    participant HF as Root file system of the host
    participant R as Image registries
    participant F as Run results
    P->>H: containers.run of Trivy for the target
    H->>E: create and start the container
    E->>T: run
    T->>V: load the database
    T->>K: read and write the cache
    alt host
        T->>HF: read the packages and the libraries
    else registry image
        T->>R: read the image by its digest
    else local image
        T->>T: read the tar file of the image
    end
    T-->>E: JSON report on stdout, exit code
    E-->>H: output, exit code
    H-->>P: output, exit code
    P->>F: write the report of the target
```

### KF-06 — Start of a command

- **Story, requirements or operations:** `serve`, `scan`, `check`, `clear`

```mermaid
sequenceDiagram
    participant O as Operator
    participant P as Scanner service
    participant L as Log file
    participant C as Credential daemon of maya-creds
    O->>P: command
    P->>P: read the configuration
    alt the configuration is not valid
        P-->>O: exit code 1
    else
        P->>L: open the log file
        P->>C: preload of each secret of credentials.secrets
        alt a secret is missing
            P-->>O: exit code 1
        else
            C-->>P: secrets
            P->>P: do the command
            P->>L: log lines
        end
    end
```

## 8. Data model

### 8.1 Configuration

The configuration is `config.yaml` in the configuration folder of the service. The deployment project of the host
holds it. A key that the table names `removed` is a configuration error.

| Key | Required | Default | Meaning |
| --- | --- | --- | --- |
| `schedule` | no | `SCHEDULE` | `HH:MM` or `off`: the time of the daily run |
| `approvers` | yes | none | The Mattermost user names that can click the buttons. At least one |
| `listen.host`, `listen.port` | no | `LISTEN_HOST`, `LISTEN_PORT` | The address of the approval listener |
| `log_level` | no | `LOG_LEVEL` | The level of the log |
| `limits.approve`, `limits.manual` | no | `LIMIT_APPROVE`, `LIMIT_MANUAL` | The most fixes that wait at a time. At least 1 |
| `mattermost.base_url` | yes | none | The REST API of Mattermost, as the service reaches it |
| `mattermost.callback_url` | yes | none | The URL of the approval listener, as Mattermost reaches it |
| `mattermost.channel` | yes | none | `team:channel` |
| `mattermost.token_secret` | no | `TOKEN_SECRET` | The name of the secret in `credentials.secrets` with the access token of the bot |
| `mattermost.mention_on_critical` | no | `MENTION_ON_CRITICAL` | A user name or a group without `@`. Empty: no mention |
| `trivy.image` | yes | none | The Trivy image with its digest |
| `trivy.timeout` | no | `TRIVY_TIMEOUT` | The time limit of Trivy |
| `trivy.hidden_paths` | no | none | The absolute host paths that the host scan does not see, e.g. `/home` and `/mnt` |
| `planner.url` | no | `PLANNER_URL` | The URL of the Agent Broker |
| `planner.models` | yes | none | The models that the service can use, as `agent:model` |
| `planner.model` | yes | none | The default model. It must be in `planner.models` |
| `planner.agents.<agent>.tools` | yes | none | The only tools of a session of the agent |
| `planner.agents.<agent>.effort` | no | the default of the agent | The effort of a session |
| `planner.workspace` | no | `PLANNER_WORKSPACE` | The workspace of the chats at the agent |
| `planner.batch` | no | `PLANNER_BATCH` | The candidates in one request |
| `planner.timeout_seconds` | no | `PLANNER_TIMEOUT_S` | See "Plan" in section 6.1 |
| `docker.hostops` | no | `HOSTOPS_SOCKET` | The socket of `hostops` in the container. An absolute path |
| `docker.aio_mastercontainer` | no | `AIO_MASTERCONTAINER` | The mastercontainer that the steps of the AIO update name |
| `docker.aio_image_prefix` | no | `AIO_IMAGE_PREFIX` | The prefix of the Nextcloud AIO images |
| `deployment.workspace_folder` | yes | none | The deployment project in the workspace, for the manual steps |
| `deployment.host_clone` | yes | none | The absolute path of the clone of the deployment project on the host |
| `deployment.host_name` | no | `HOST_NAME_TEXT` | The name of the host in the manual steps |
| `deployment.local_images.<repository>` | no | none | A local image: `project_folder`, `deploy_folder`, `dockerfile` (`LOCAL_DOCKERFILE`) |
| `exposure.traefik_container` | no | `TRAEFIK_CONTAINER` | The container of the reverse proxy Traefik. Empty: no reverse proxy |
| `exposure.traefik_routes` | no | `TRAEFIK_ROUTES` | The path of the dynamic configuration file of Traefik in that container |
| `credentials` | yes | none | See section 8.2 |
| `apply_fixes`, `dry_run` | removed | none | See "Dry run" in section 6.1 |

### 8.2 Secrets

The secrets come from the credential store of maya-creds. At the start, the preload reads each secret of
`credentials.secrets`. A missing secret stops the start.

| Key | Meaning |
| --- | --- |
| `credentials.vault` | The name of the vault |
| `credentials.socket` | The absolute path of the socket of the credential daemon. Empty or absent (`CREDENTIAL_SOCKET`): no credential daemon |
| `credentials.secrets.<name>` | `system` and `key` of the secret in the vault, and optionally the environment variable `env` |

- The store asks the credential daemon, then a vault folder, then the variable `env` or the file of `<env>_FILE`.
- The service needs the secrets `broker_username`, `broker_password` and the secret of `mattermost.token_secret`.
- The project names no vault entry. The configuration of the deployment project gives them.

### 8.3 State database

The state database is `state.db` in the data folder. Each change is one transaction.

```mermaid
erDiagram
    RUN ||--o{ FIX : has
    RUN {
        text id
        text started
        text finished
        text status
        text summary
        bool dry
        text post_id
    }
    FIX {
        text id
        text run_id
        text key
        text kind
        list target_ids
        list packages
        text risk
        text impact
        text summary
        text effect
        list manual_steps
        list finding_keys
        text status
        text token
        text approved_by
        text approved_at
        text result
        text remark
        text post_id
        text target_name
        text target_text
        bool dry
        text approved_line
        text status_line
        text description_post_id
    }
```

- A run has the status `running`, `done` or `failed`. Its summary is `<n> findings, <m> actions`. `post_id` is its
  summary post.
- The status of a fix is `planned`, `auto`, `awaiting`, `manual`, `approved`, `running`, `done`, `failed`,
  `superseded`, `resolved` or `ignored`.
- `token` is a random token of `ACTION_TOKEN_BYTES` (32 bytes) for a fix that waits. Else it is empty.
- `result` is the output of the fix, cut to `RESULT_TEXT_MAX` (4000 characters).
- `approved_line` is the approval line. `status_line` is the last other state change.
  `description_post_id` is the description reply.
- A database without the column `dry` has an old schema. The service then does not start.
- The schema version is 1. When the service opens a database of an older version, it deletes the fixes of the kind
  `aio_update` once, in one transaction.

The run lock is the file `host.lock` in the data folder.

### 8.4 Keys

The same fix in two runs has the same key. A finding has the key `<target>|<package>|<vulnerability>`.

| Fix | Key |
| --- | --- |
| `apt_upgrade` | `apt_upgrade:<target>:<group>:<hash>`, with the group `packages`, `docker` or `reboot` |
| `remove_old_kernels` | `remove_old_kernels:<target>:<hash of the kernel versions>` |
| `pull_recreate` | `pull_recreate:<target>:<part of the new digest>` |
| Library fix, Python group or host | `manual:<target>:libraries:<hash>` |
| Library fix, other group | `manual:<target>:libraries-<group>:<hash>`, with the group `go` for `gobinary`, else the Trivy type |
| OS packages of a local image | `manual:<target>:rebuild:<hash>` |
| Patch tag | `manual:<target>:tag:<tag>` |
| Upgrade decision | `manual:<target>:upgrade:<tag>` |
| Nextcloud AIO update | `manual:aio_update:<hash of the new digests>` |
| `waiting` | `waiting:<target>:<end of the image ID>` |

A `<hash>` is made from `<package>=<fixed version>` of each finding of the fix. The layer, the vendored mark and
the paths of a finding do not change the key.

### 8.5 Run results

The folder `results/<run>/` in the data folder holds the files of the last run.

| File | Content |
| --- | --- |
| `<target>.json` | The Trivy report of the target |
| `targets.tsv` | One line for each target: `target`, `method`, `image`, `digest`, `containers`, `status` |
| `plan-request-<batch>.txt` | The request of a batch to the agent |
| `plan-reply-<batch>-<attempt>.txt` | The reply of the agent to an attempt |

The log file `gustav_security_scanner.log` is in the state folder.

### 8.6 Messages

**Request to the agent:** the instructions, then a JSON object `{"candidates": [...]}`. Each candidate has:

- `key`, `kind`, `packages`, `rule_risk`, `rule_impact`, `impact_reason`, `facts`;
- `targets`: `id`, `name`, `containers` and `exposure` of each target;
- `summary`, only if the rules write the summary;
- `findings`: `count`, `by_severity`, and `top`: the `PLAN_TOP_FINDINGS` (12) most severe findings with `id`,
  `package`, `installed`, `fixed`, `severity` and `title`. No description text of a vulnerability.

The facts of a library fix are "file of the base image", "file of the project's build", "build tool, not run by
the service" for `pip`, `setuptools` and `wheel`, and "vendored copy listed by an SBOM".

**Reply of the agent:** one JSON object `{"fixes": [...]}`, also inside a code fence. Each entry has `candidate`,
and optionally `remark`, `packages`, `risk`, `impact`, `summary`, `effect` and `include`.

**Summary post:**

```text
#### Security scan <local start time> — <N> fixes available[ (dry run)]

Automatic (runs now): <count by risk>
Approve (service restart): <count by risk>
- <risk> [<header>](<link>)
Approve (reboot needed): <count by risk>
- <risk> [<header>](<link>)
Manual: <count by risk>
- <risk> [<header>](<link>)

Waiting for an upstream fix: <n> images · New since the last scan: <n> · Done since the last scan: <n> · Ignored: <n>
Scanned <n> targets, <n> failed.[ **Dry run:** no fix changes the system.]
[Not posted (limit approve <n>, manual <n>): <n> approve, <n> manual. A later scan posts them.]
[- Scan failed: <target>]
[@<mention>: a new critical fix needs you.]
```

- A row is present only if it has fixes. Without fixes, the text is "No fix is available.".
- The counts of a row are for the new fixes and the fixes that still wait.
- "New since the last scan" counts the fixes whose key no earlier run of the same type had.
- "Done since the last scan" counts the fixes done since the start of the earlier run of the same type.

**Root post of a fix:** one attachment.

- Title: `[mark][[dry run] ]<target name> — <summary>`. The target name is `host`, one or two containers, or a
  common prefix of the containers with `(<N> containers)`.
- Text: up to two bold status lines, then the description while the fix is in a first state.
- The colour is the colour of the risk. A superseded fix is grey.
- The buttons of the state: see "States of a fix" in section 6.1.
- A dry fix has `(dry run)` before the last full stop of each status line.

**Description:**

```text
risk: <mark> <risk>, impact: <mark> <impact>, target: <containers>
info: <effect>[ *Remark: <remark>*]
steps:
1. <step>
```

The marks are 🔴 critical, 🟠 high, 🟢 low for the risk, and 🔴 high, 🟠 medium, 🟢 low for the impact.

**Replies:** `Commands:` with one command in each line, and `Output:` with the output of the fix, each in a code
block. A reply longer than `REPLY_TEXT_MAX` (3500 characters) is cut.

**Button request of Mattermost:** a JSON object with `user_name` and `context`. `context` has `op`, `action_id` and
`token`. Mattermost does not show the context to the users.

### 8.7 Grants of hostops

`hostops-grants.yaml` of the project has the grants that do not depend on the host:

| Method | Grant |
| --- | --- |
| `containers.run` | The image `aquasec/trivy`, the network `bridge`, the mounts `${HOST_CACHE_HOME}/gustav_security_scanner-trivy` (read-write), `image:*` and `/` (read-only), and `max_timeout_s` `TRIVY_RUN_TIMEOUT_S` (3600 s) |
| `containers.list`, `images.list`, `packages.upgrade`, `packages.autoremove` | `{}` |
| `compose.update_services` | Each project |

The deployment project grants `containers.read_file` of the route file of Traefik in `hostops-grants.override.yaml`.

#### Known limits

- The grant of `containers.run` can run any code of the Trivy image with its mounts: the root file system of the
  host (read-only) and the Trivy cache.

## 9. Deployment

### 9.1 Target environment

| Item | Value |
| --- | --- |
| Hardware | DESIGN-OI-01 |
| OS | Linux with apt (Ubuntu). The apt fixes and the kernel rules need it |
| Container runtime | Docker Engine with the Compose plugin |
| Host services | `hostops` with its socket `/run/gustav/hostops.sock`, and the credential daemon of maya-creds |

### 9.2 Containers and folders

The service container runs the image `ghcr.io/npstash/gustav_security_scanner:<version>` of a release, from
`compose.yaml`:

- The container and the Compose project have the name `gustav_security_scanner`. It restarts unless it is stopped.
- It runs as `HOST_UID:HOST_GID` of `.env`, with the limits of DC-01. It has no
  Docker socket and no port on the host. It is in the Docker network `gustav` of the gustav services.
- It stops within `STOP_GRACE_S` (20 s).
- The `compose.override.yaml` of the host mounts `/run/gustav` read-only and adds the Docker network of Mattermost.

| Host folder | Container folder | Content |
| --- | --- | --- |
| tmpfs, owner `HOST_UID` | `/home/gustav_security_scanner` | `HOME` |
| tmpfs, owner `HOST_UID` | `/tmp` | Temporary files |
| `${HOST_CONFIG_HOME}/gustav_security_scanner` (read-only) | `.config/gustav_security_scanner` below `HOME` | `config.yaml` |
| `${HOST_DATA_HOME}/gustav_security_scanner` | `.local/share/gustav_security_scanner` below `HOME` | `state.db`, `host.lock`, `results/` |
| `${HOST_STATE_HOME}/gustav_security_scanner` | `.local/state/gustav_security_scanner` below `HOME` | The log file |
| `/etc/localtime` (read-only) | `/etc/localtime` | The time zone of `schedule` and of the messages |
| `/run/gustav` (read-only), from `compose.override.yaml` | `/run/gustav` | The sockets of the credential daemon and of `hostops` |

- The Trivy cache is the host folder `${HOST_CACHE_HOME}/gustav_security_scanner-trivy`. The Trivy container mounts
  it at `/home/trivy/.cache/trivy`.
- The service container does not mount the Trivy cache: see DC-02. `GUSTAV_SECURITY_SCANNER_TRIVY_CACHE_DIR` of
  `compose.yaml` gives its host path to the service.

### 9.3 Preparation of the deployment

`prepare.sh [--dry-run] [--override FILE]` of the deploy bundle prepares the deploy folder
`~/containers/gustav_security_scanner` of the user that deploys. `deploy.sh` of the deployment project runs it.

- Run it as the user that deploys, not as root. The user must be in the group `docker`.
- With `SERVICE_USER` in `config/service.env` beside `FILE`, the process runs as this user. The host folders are its
  XDG folders. `prepare.sh` makes them with `sudo -u`.
- Without a service user, the process runs as the user that deploys, with the XDG folders of this user.
- It stops if the socket of `hostops` does not exist, or if the process user cannot write to it.
- It makes the host folders and the Trivy cache as the process user. It changes no folder or file that exists.
- It copies `compose.yaml` and `FILE` as `compose.override.yaml` into the deploy folder. It writes `.env` with
  `HOST_UID`, `HOST_GID`, `HOST_CONFIG_HOME`, `HOST_DATA_HOME`, `HOST_STATE_HOME` and `HOST_CACHE_HOME`.
- It copies the grants files of `hostops` and of the credential daemon, of the project and beside `FILE`, into the
  deploy folder with mode 644. It replaces each `${NAME}` with its value in `.env`. A grants file without a source
  is removed.
- It reports a missing `config.yaml`.

### 9.4 Dependencies

| Dependency | Container | Use |
| --- | --- | --- |
| Python 3.12 or later, in a venv | Scanner service | Runtime |
| maya-creds | Scanner service | Credential store and preload |
| `gustav-agent-broker-client` | Scanner service | Sessions of the Agent Broker |
| `gustav-hostops-client` | Scanner service | Calls to `hostops` |
| `aquasec/trivy` | Trivy container | Scans |
| `hostops` | Target host | Docker and host operations |
| Credential daemon of maya-creds | Target host | Secrets |

### 9.5 Test phases

`./run.sh test` makes the venv `.venv/`, installs the test dependencies and runs `tests/`.
It measures the line coverage of `src/` and writes the detailed report into `.local_assets/coverage/`.

| Phase | Folder or tool |
| --- | --- |
| Static analysis | mypy in strict mode on `src/`, `tests/` and `conftest.py`, through `tests/test_types.py` |
| Unit and component tests | `tests/` |

## 10. Open issues

- **DESIGN-OI-01** — The hardware of the target host is not known.

## 11. Default values

| Name | Default | Unit | Configuration key | Meaning |
| --- | --- | --- | --- | --- |
| `SCHEDULE` | off | `HH:MM` | `schedule` | Time of the daily run |
| `LISTEN_HOST` | 0.0.0.0 | address | `listen.host` | Address of the approval listener |
| `LISTEN_PORT` | 8080 | port | `listen.port` | Port of the approval listener |
| `LOG_LEVEL` | INFO | level | `log_level` | Level of the log |
| `LIMIT_APPROVE` | 20 | fixes | `limits.approve` | Most fixes that wait for an approval at a time |
| `LIMIT_MANUAL` | 20 | fixes | `limits.manual` | Most manual fixes that wait for a person at a time |
| `TOKEN_SECRET` | mattermost_token | name | `mattermost.token_secret` | Secret with the access token of the bot |
| `MENTION_ON_CRITICAL` | all | user or group | `mattermost.mention_on_critical` | Mention of a new critical fix that is not automatic |
| `TRIVY_TIMEOUT` | 30m | Trivy duration | `trivy.timeout` | Time limit of Trivy for one scan |
| `PLANNER_URL` | http://gustav_agent_broker:38443 | URL | `planner.url` | URL of the Agent Broker in the Docker network `gustav` |
| `PLANNER_WORKSPACE` | gustav_security_scanner | name | `planner.workspace` | Workspace of the chats at the agent |
| `PLANNER_BATCH` | 5 | candidates | `planner.batch` | Candidates in one request to the agent |
| `PLANNER_TIMEOUT_S` | 1800 | s | `planner.timeout_seconds` | Time limit of the creation of a session and of the reply |
| `HOSTOPS_SOCKET` | /run/gustav/hostops.sock | path | `docker.hostops` | Socket of `hostops` in the container |
| `AIO_MASTERCONTAINER` | nextcloud-aio-mastercontainer | name | `docker.aio_mastercontainer` | Mastercontainer of Nextcloud AIO |
| `AIO_IMAGE_PREFIX` | ghcr.io/nextcloud-releases/ | prefix | `docker.aio_image_prefix` | Prefix of the Nextcloud AIO images |
| `HOST_NAME_TEXT` | the host | text | `deployment.host_name` | Name of the host in the manual steps |
| `LOCAL_DOCKERFILE` | Dockerfile | path | `deployment.local_images.<repository>.dockerfile` | Dockerfile of a local image in its project |
| `TRAEFIK_CONTAINER` | traefik | name | `exposure.traefik_container` | Container of the reverse proxy Traefik |
| `TRAEFIK_ROUTES` | /home/traefik/.config/traefik/dynamic.yaml | path | `exposure.traefik_routes` | Dynamic configuration file in the container of Traefik |
| `CREDENTIAL_SOCKET` | empty | path | `credentials.socket` | Socket of the credential daemon |
| `TRIVY_RUN_TIMEOUT_S` | 3600 | s | n/a (constant) | Time limit of a Trivy container at `hostops` |
| `PLAN_ATTEMPTS` | 2 | requests | n/a (constant) | Requests for one batch of the plan |
| `PLAN_TOP_FINDINGS` | 12 | findings | n/a (constant) | Findings of a candidate in the request to the agent |
| `SUMMARY_TEXT_MAX` | 200 | characters | n/a (constant) | Length of the summary of a fix from the agent |
| `EFFECT_TEXT_MAX` | 300 | characters | n/a (constant) | Length of the effect of a fix |
| `REMARK_TEXT_MAX` | 200 | characters | n/a (constant) | Length of the remark of the agent |
| `WORKER_POLL_S` | 60 | s | n/a (constant) | Interval of the fix worker |
| `ACTION_BODY_MAX` | 65536 | bytes | n/a (constant) | Largest body of a button request |
| `ACTION_TOKEN_BYTES` | 32 | bytes | n/a (constant) | Random bytes of the token of a fix |
| `FAILED_OUTPUT_LINES` | 15 | lines | n/a (constant) | Lines of the output of a failed command |
| `HOSTOPS_ERROR_CODE` | 125 | exit code | n/a (constant) | Code of a request that `hostops` refused or could not do |
| `REPLY_TEXT_MAX` | 3500 | characters | n/a (constant) | Length of a commands or output reply |
| `RESULT_TEXT_MAX` | 4000 | characters | n/a (constant) | Length of the stored output of a fix |
| `STOP_GRACE_S` | 20 | s | n/a (`compose.yaml`) | Time to stop the service container |
