# Design — maya_cve_scanner

**SDD template version:** 2

## Terms

- **Key:** The value that identifies a fix across the runs. The same fix in two runs has the same key.
- **Own image:** A target without a digest reference of its repository, or an image of `deployment.local_images`.
- **Nextcloud AIO image:** An image whose reference starts with the setting `docker.aio_image_prefix`.
- **Patch tag:** The newest tag of the same form as the tag of an image that changes only the last number.
- **Rebuilt tag:** The tag of an image, when the registry has another digest for it.
- **Public image:** A registry image that is not an own image and not a Nextcloud AIO image.
- **Reboot time:** The setting `reboot_time`: the local time of a scheduled reboot of the host.
- **Registry image:** A target with a digest reference of its repository.
- **Vendored package:** A copy of a package inside another package.
- **Venv seed package:** One of the packages `pip`, `setuptools` and `wheel`.

## 1. Constraints

### 1.1 Design constraints

- **DC-01** — Run the service in one container with a read-only root file system and `no-new-privileges`.
- **DC-02** — `containers.run` of `hostops` refuses a mount source that a container can write. Thus the service
  container does not mount the Trivy cache.

### 1.2 PRD map

| Entry | DESIGN items |
| --- | --- |
| D-01 | 4, 6.1, KF-01, KF-02 |
| D-02 | 6.1, KF-03, KF-07 |
| D-03 | 8.7, 9.2 |
| D-04 | 6.1, 8.3 |
| D-05 | 5.1, 6.1 |
| C-01 | 4, 6.1, KF-05 |
| C-02 | 3, 4, 6.1, 8.7, 9.2 |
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
    O[Operator<br/><i>person or agent</i>] -->|deploys, runs commands| S[maya_cve_scanner<br/><i>this system</i>]
    M -->|button actions, HTTP| S
    S -->|posts, edits and deletes posts, REST API| M
    S -->|host and Docker operations, JSON-RPC, Unix socket| H[hostops<br/><i>external system</i>]
    S -->|reads secrets, Unix socket| C[Credential daemon of maya-creds<br/><i>external system</i>]
    S -->|reads manifests, tags and images, HTTPS| R[Image registries<br/><i>external system</i>]
    S -->|loads the vulnerability database, HTTPS| V[Trivy database<br/><i>external system</i>]
```

- **Approver:** a Mattermost user of the setting `approvers`. Approves, ignores, unignores or marks a fix as done.
- **Operator:** deploys the service with the deployment project, and runs the commands of section 6.1.
- **Mattermost:** shows the summary and the posts of the fixes. Sends each button click to the service.
- **hostops:** the host operation service of the target host. It does each Docker and host operation of the service.
- **Credential daemon of maya-creds:** gives the secrets of the service from its vault.
- **Image registries:** give the digests and the tags of the images, and the images for the upstream scans.
- **Trivy database:** the vulnerability database that Trivy loads.

## 4. Containers (C4 level 2)

```mermaid
flowchart TD
    M[Mattermost] -->|button actions, HTTP POST| SV
    subgraph S[maya_cve_scanner]
        SV[Scanner service<br/><i>Python, image maya_cve_scanner</i>]
        T[Trivy container<br/><i>aquasec/trivy, one for each scan</i>]
        D[(State database<br/><i>SQLite, state.db</i>)]
        F[(Run results<br/><i>files, results/</i>)]
        L[(Log file)]
        K[(Trivy cache<br/><i>host folder</i>)]
    end
    SV -->|runs and fixes, SQL| D
    SV -->|writes reports| F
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
    SV -->|preload of the secrets, Unix socket| C[Credential daemon of maya-creds]
```

- **Scanner service:** runs the scans, the approval listener and the fix worker. It holds no secret on disk. Its
  code is the Python package `src/maya_cve_scanner/`.
- **Trivy container:** scans one target and writes its JSON report to stdout. `hostops` creates it for each scan
  and gives the output to the scanner service. See "Trivy scans" in section 6.1.
- **State database:** the runs and the fixes. See section 8.3.
- **Run results:** the Trivy reports, the list of the targets of the last run. See section 8.5.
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
        PL --> UP[Upstream checker]
        PL --> SO[Solvers]
        PL --> FP
        PL --> EX[Executor]
        PL --> ST
        UP --> TR
        UP --> RC[Registry client]
        INV --> HA[Host access]
        TR --> HA
        EX --> SO
        PL --> RB[Reboots]
        FW --> RB
        SO --> INV
        SO --> HA
        RB --> HA
        RB --> FP
        RB --> ST
        EX --> HA
        FP --> MP
        FP --> ST
    end
    M[Mattermost] -->|HTTP POST| AL
    CLI -->|preload, secrets.get| C[Credential daemon]
    HA -->|JSON-RPC| H[hostops]
    RC -->|HTTPS| R[Image registries]
    MP -->|REST API| M
    ST -->|SQL| D[(State database)]
```

- **Command line:** reads the configuration, preloads the secrets and runs a command of section 6.1.
- **Scheduler:** starts the daily run at the time of the setting `schedule`.
- **Fix worker:** runs the approved fixes, one after the other. Then it checks the reboots.
- **Approval listener:** the HTTP server of the Mattermost buttons. See "Approval listener" in section 6.1.
- **Pipeline:** does one run (KF-01 and KF-02) and runs one fix (KF-03). It holds the run lock.
- **Inventory:** gives the targets. See "Inventory" in section 6.1.
- **Trivy runner:** runs a Trivy container for one target and reads its report into findings.
- **Upstream checker:** checks the registry for a rebuilt tag, a newer tag and the digest of a base image.
- **Registry client:** reads the digest of a tag and the tags of a repository.
- **Solvers:** one module for each type of fix, in `src/maya_cve_scanner/solvers/`. A solver selects its findings,
  describes the fix, and gives its commands or its manual steps. See "Solvers" in section 6.1.
- **Reboots:** keep the fixes that wait for a reboot, ask `hostops` for the reboot and check it. See KF-07.
- **Fix posts:** the root post and the thread of each fix, and the summary.
- **Mattermost poster:** posts, edits and deletes the posts of the bot through the REST API of Mattermost.
- **Executor:** takes the commands of a fix from its solver and runs them.
- **Host access:** the calls to `hostops`.
- **State store:** the runs and the fixes in the state database.

## 6. Interfaces

### 6.1 Container interfaces

| Container | Operation | Description |
| --- | --- | --- |
| Scanner service | `serve` | The default command. Fail each fix that was running: see "Fix worker". Start the approval listener, the fix worker and the scheduler. Stop at `SIGTERM` or `SIGINT`. |
| Scanner service | `scan [--dry-run]` | Do one run now, with the reports and the automatic fixes, then stop. See KF-01 and KF-02. `--dry-run` makes a dry run. The approvals of the run go to the listener of the `serve` process. |
| Scanner service | `check` | Load the configuration and the secrets. Check the access token of the bot and the channel. Post nothing. Log the user name of the bot. |
| Scanner service | `clear` | Delete each post of the bot in the channel: the root posts, then the replies of the bot to other posts. Log the number. Do not change the state database. |
| Scanner service | `POST /mattermost/action` | Do the operation of a button. See "Approval listener". |
| Scanner service | `GET /health` | Return `{"status": "ok"}`. |
| Trivy container | Scan of one target | Scan the vulnerabilities of the OS packages and the language libraries of one target. Write the JSON report to stdout. See "Trivy scans". |

These rules apply to each command:

- A command starts only with a valid configuration and each secret of `credentials.secrets`. Else it exits with
  code 1. See sections 8.1 and 8.2.
- `--dry-run` works only with `scan`. With another command, it is a configuration error.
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
- After the approved fixes, check the reboots: see "Reboots".

#### Run

KF-01 and KF-02 show a run.

1. Make the run ID `yyyymmdd-HHMMSS-xxxx` from the local start time. A normal run first deletes the dry fixes,
   their posts, and the dry runs with their summaries.
2. Delete the run results of the earlier runs. Write the report of each target and the list of the targets.
3. Check the registries. The solvers make the candidates.
4. Select the new fixes. Set their first state, apply the limits, and store them.

The run closes each earlier fix of the same type that waits and that this run does not find again:

- If this run has another fix of the same solver for the same target, the fix is "Superseded". Else it is "Resolved".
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
- A target with a digest reference of its repository is a registry image. Another target is a local image.
- An own image is each local image, and each image of `deployment.local_images`, also from a registry.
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

The base image check applies to each own image with fixable library findings in its base image:

- The label `org.opencontainers.image.base.name` gives `<name>:<tag>`. The label
  `org.opencontainers.image.base.digest` gives its digest. The service asks the registry for the digest of
  `<name>:<tag>`.
- Labels without a digest or without a tag are incomplete. The service does not ask the registry.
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
| low | Automatic. No service stops | `old_kernels`, `host_packages` |
| medium | Automatic after an approval. A service stops for a time | `docker_engine`, `rebuilt_image` |
| high | A reboot or a manual step is necessary | `kernel`, each manual solver |

#### Solvers

Each solver knows one type of fix. It is one module in `src/maya_cve_scanner/solvers/`. The other components have no
rule for one type of vulnerability.

- `SOLVERS` in `solvers/__init__.py` is the fixed list of the solvers. A new type of fix needs only a new module and
  its entry in this list.
- The solvers get the fixable findings in the order of the list. The first solver that takes a finding gets it.
- The solvers with commands come before the manual solvers.
- A solver gives for each fix: its key, its targets, its findings, the summary, the effect, the impact, and if a
  reboot is necessary. A manual solver also gives the steps for a person.
- The name of a solver is in the state database and in the keys. Do not change it.
- A finding that no solver takes waits for an upstream fix. The summary counts its targets.

| Solver | Findings | Fix | Impact |
| --- | --- | --- | --- |
| `old_kernels` | Host packages of a kernel version older than the running kernel | `packages.autoremove`. It installs nothing and needs no reboot | low |
| `kernel` | Kernel packages, `libc6`, `libc-bin`, `systemd`, `dbus` and its parts | `packages.upgrade`. A kernel fix then runs `packages.autoremove`. A reboot is necessary | high |
| `docker_engine` | `docker-ce`, `docker.io`, `docker-engine`, `containerd`, `containerd.io`, `runc` | `packages.upgrade` | medium |
| `host_packages` | Each other apt package of the host | `packages.upgrade` | low |
| `rebuilt_image` | Findings of a public image that the rebuilt tag fixes, if the containers have Compose labels | `compose.update_services` of the Compose services of the image | medium |
| `newer_tag` | Findings of a public image that the patch tag fixes. Else all, if an other tag exists | Manual: change the tag in the deployment project, or decide on an upgrade | high |
| `own_packages` | OS packages of an own image | Manual: make a new release. Its build installs the fixed OS packages | high |
| `own_libraries` | Libraries of an own image | Manual: one fix for each group of the Trivy type. See "Library fixes" | high |
| `host_libraries` | Packages of the host that are not from apt | Manual. See "Library fixes" | high |
| `aio_update` | Findings of the Nextcloud AIO images that a rebuilt image fixes | Manual: one AIO update for all such images | high |

- An image whose reference starts with `docker.aio_image_prefix` (`AIO_IMAGE_PREFIX`) is a Nextcloud AIO image.
- A package of one kernel version never gets a newer version. A kernel fix upgrades the kernel meta packages of
  its flavour instead: `linux-<flavour>`, `linux-image-<flavour>`, `linux-headers-<flavour>`, `linux-tools-<flavour>`.
- The running kernel is the kernel that the service container sees: a container shares the kernel of the host.
  Without a known version, each kernel finding goes to the kernel upgrade.
- An apt fix covers only the findings of its packages.
- The last part of the repository of an image selects its entry in `deployment.local_images`. Without an entry, the fix
  of an own image has no steps and says so.
- The steps of an own image: make a new release of its project, raise its version in the deployment project, then
  deploy. The entry must name both folders.
- The kind of an upgrade is major if the first number of the tag changes. It is minor if the second number changes,
  else patch. A tag without numbers gets no kind.
- A major upgrade of the image `postgres`, by the last part of the repository, gets two more steps. Before the
  upgrade, dump each database with `pg_dumpall`. After the upgrade, restore the dump into the new version.
- The steps of the Nextcloud AIO update: update in the AIO interface ("Stop containers", then "Start and update
  containers"), or let AIO update the containers in its daily backup.
- The manual steps name the files, the commands and the deploy command of
  the deployment project, then a check of the containers.

#### Library fixes

The libraries of an own image get one manual fix for each group of their Trivy type:

| Group | Trivy types | Steps |
| --- | --- | --- |
| Python | `python-pkg`, `pip`, `pipenv`, `poetry`, `uv` | Raise the pins in `requirements.txt` or `pyproject.toml`. The venv seed packages `pip`, `setuptools` and `wheel` get a new pin in `requirements.txt` |
| Go | `gobinary` | The files in the image and the fixed module versions. Raise their source in the `Dockerfile` |
| Each other type | e.g. `node-pkg`, `jar` | The files and the fixed versions. Raise their source in the `Dockerfile` |

- A file of the base image stays in the group of its type. Its steps depend on the base image check:

  | Base image check | Steps |
  | --- | --- |
  | Another digest | Option 1: make a new release. Its build pulls the new digest, which is not scanned. Option 2: remove the files in the `Dockerfile` |
  | The same digest | No newer base image yet. Option 1: remove the files. Option 2: make a new release when the publisher ships a fix |
  | No label, an incomplete label or a registry error | Option 1: remove the files. Option 2: make a new release when the publisher ships a fix |

- A vendored package stays in the group of its type. It gets its own step: a pin does not change it, and only a new
  release of the owner package fixes it. If the service does not need the owner package, remove it.
- A vendored package is not a venv seed package and not a file of the base image.
- The steps name the folder of `deployment.local_images.<image>.dockerfile`: this folder builds the image. They end
  with `./run.sh test` in this folder, the new release, the deployment and a check.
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
- The summary comes from the fixed versions, e.g. "Raise aiohttp to 3.14.4 in the x image".

#### First state of a fix

- A fix of a manual solver waits for a person.
- A fix with the impact low runs automatically.
- Each other fix waits for an approval.

#### Selection of the new fixes

For each candidate, the latest fix with the same key and of the same type (normal or dry) decides:

| Latest fix with the same key | Result |
| --- | --- |
| Ignored | No new fix. The summary counts it as ignored |
| Approved, running, or in a state of a reboot | No new fix |
| Done, of the solver `rebuilt_image` or `old_kernels` | No new fix. apt can keep a kernel that the scan found |
| Waits for an approval or a person, with a post | No new fix. The waiting fix keeps its post and counts in the summary |
| Each other case | A new fix |

- A manual fix that a person marked done gets a new fix if a later scan finds it again.
- `limits.approve` (`LIMIT_APPROVE`, 20 fixes) and `limits.manual` (`LIMIT_MANUAL`, 20 fixes) limit the fixes that
  wait at a time. The fixes that still wait count.
- A run keeps the most severe new fixes up to the limit. The other new fixes get no record and no post. A later
  scan proposes them again.
- The order of the severity is the risk, then the impact, then the target name, then the summary.

#### Fix commands

The solver makes the commands from checked values only:

- The solvers of apt packages: each package name must be a valid Debian package name. A fix with the package
  `linux-image-<flavour>` is a kernel fix. See "Solvers".
- `rebuilt_image`: read the current containers of the target. Group their Compose services by project. Each project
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
| `kernel`, `docker_engine`, `host_packages` | `packages.upgrade`, for a kernel fix also `packages.autoremove` |
| `old_kernels` | `packages.autoremove` |
| `rebuilt_image` | `compose.update_services` |
| Reboots | `host.reboot` |

#### Reboots

Only a fix that needs a reboot has the two buttons with a reboot. KF-07 shows the flow.

- The commands of the fix run immediately after the approval, also for a scheduled reboot. Only the reboot waits.
- The host reboots only if the commands succeeded and apt reports that a reboot is necessary. Else the fix is done or
  failed, and no reboot starts.
- "Approve" never reboots. The output of the fix tells if a reboot is necessary.
- A scheduled reboot starts at the next `REBOOT_TIME` (03:00), in the local time of the target host.
- All fixes that wait share one reboot. A reboot from another source also ends the wait.
- The boot ID of the kernel shows that the host restarted. After the restart, each waiting fix is done.
- The service holds the run lock for `REBOOT_HOLD_S` (60 s) after the request. No scan and no fix starts in this time.
- If the host did not restart after `REBOOT_TIMEOUT_MIN` (15 min), the fix fails. A refused request fails it at once.
- A reboot that is more than `REBOOT_LATE_MIN` (30 min) late, e.g. because the service was stopped, does not start. It
  moves to the next reboot time.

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
| Waits for an approval | none | none | Approve, Ignore. With a necessary reboot also Approve and reboot now, Approve and reboot at `<reboot time>` |
| Waits for a person | none | none | Mark done, Ignore |
| Approved | `Approved at <time> by <user>[, with a reboot now\|, with a reboot at <reboot time>].` or `Approved automatically at <time> (impact low).`, then `Queued at <time>.` | none | none |
| Running | `Started at <time>.` | none | none |
| Waits for a reboot | `Installed at <time>. The host reboots at <time>.` | none | none |
| Rebooting | `The host reboots now, at <time>.` | none | none |
| Done | `Done at <time>.` After a reboot also `The host restarted.` | ✅ | none |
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
| `approve_reboot_now` | Approve and reboot now | Waits for an approval, with a necessary reboot | Approved. The host reboots after the commands |
| `approve_reboot_scheduled` | Approve and reboot at `<reboot time>` | Waits for an approval, with a necessary reboot | Approved. The host reboots at the next reboot time |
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
- The approval listener takes the user name from the request body and does not prove the person: the token of
  the fix and the list `approvers` are its only checks. `hostops` does not check an approval, so the grants of the
  service allow a fix without an approval if the service itself is at fault.

### 6.2 Component interfaces

| Component | Interface | Used by |
| --- | --- | --- |
| Command line | Run a command of section 6.1 | Operator |
| Scheduler | Wait for the time of the daily run, then start it | Command line |
| Fix worker | Run the approved fixes and check the reboots. Wake up now | Command line, approval listener |
| Approval listener | Serve the button requests | Mattermost |
| Pipeline | Do one run. Run the approved fixes. Fail the fixes that a restart interrupted | Command line, scheduler, fix worker |
| Inventory | Give the targets of the host | Pipeline, solvers |
| Trivy runner | Scan one target and give its findings and its raw report | Pipeline, upstream checker |
| Upstream checker | Give the rebuilt tag, the patch tag and the other tag of an image, with the findings that they fix. Give the current digest of a base image | Pipeline |
| Registry client | Give the digest of a tag and the tags of a repository | Upstream checker |
| Solvers | Give the candidates of the findings, and the targets that wait. Give the commands of a fix | Pipeline, executor |
| Reboots | Add a fix that needs a reboot. End the fixes whose reboot is over. Start the reboot that is due | Pipeline, fix worker |
| Fix posts | Post a fix, change its state on its post, delete a post, post and edit the summary | Pipeline, approval listener |
| Mattermost poster | Post, edit and delete a post of the bot. Give the link of a post. Check the token. Delete each post of the bot | Fix posts, command line |
| Executor | Give the commands of a fix, and run them | Pipeline |
| Host access | List the containers and the images. Run a container. Give the steps of the apt and Compose operations. Reboot the host | Inventory, Trivy runner, solvers, reboots |
| State store | Store and query the runs and the fixes. Change the state of a fix only from an expected state | Pipeline, approval listener, fix posts, reboots |

## 7. Key flows

### KF-01 — Run, part 1: scan and solve

- **Story, requirements or operations:** `scan`, `serve`

```mermaid
sequenceDiagram
    participant P as Scanner service
    participant S as State database
    participant H as hostops
    participant R as Image registries
    P->>P: take the run lock
    P->>S: normal run: delete the dry fixes and the dry runs
    P->>S: start the run
    P->>H: containers.list, images.list
    loop each target
        P->>H: containers.run of Trivy
        H-->>P: JSON report
    end
    loop each registry image with fixable findings
        P->>R: digest of the tag, tags
        P->>H: containers.run of Trivy for the new image
    end
    P->>R: digest of each base image
    P->>P: release the run lock
    P->>P: the solvers make the candidates, select the new fixes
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

### KF-07 — Reboot after a fix

- **Story, requirements or operations:** `POST /mattermost/action`, `serve`

```mermaid
sequenceDiagram
    participant A as Approver
    participant M as Mattermost
    participant P as Scanner service
    participant S as State database
    participant H as hostops
    A->>M: click a button with a reboot
    M->>P: POST /mattermost/action
    P->>H: commands of the fix (KF-03)
    H-->>P: success, a reboot is necessary
    P->>S: store the time of the reboot and the boot ID, running to waiting for a reboot
    P->>M: Installed, time of the reboot
    P->>P: wait for the time of the reboot
    P->>S: each fix that is due to rebooting
    P->>M: The host reboots now
    P->>H: host.reboot
    H-->>P: accepted
    Note over P,H: the host restarts, the service starts again
    P->>P: compare the boot ID
    P->>S: rebooting to done
    P->>M: Done. The host restarted.
```

## 8. Data model

### 8.1 Configuration

The configuration is `config.yaml` in the configuration folder of the service. The deployment project of the host
holds it.

| Key | Required | Default | Meaning |
| --- | --- | --- | --- |
| `schedule` | no | `SCHEDULE` | `HH:MM` or `off`: the time of the daily run |
| `reboot_time` | no | `REBOOT_TIME` | `HH:MM`: the time of a scheduled reboot |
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
| `docker.hostops` | no | `HOSTOPS_SOCKET` | The socket of `hostops` in the container. An absolute path |
| `docker.aio_mastercontainer` | no | `AIO_MASTERCONTAINER` | The mastercontainer that the steps of the AIO update name |
| `docker.aio_image_prefix` | no | `AIO_IMAGE_PREFIX` | The prefix of the Nextcloud AIO images |
| `deployment.workspace_folder` | yes | none | The deployment project in the workspace, for the manual steps |
| `deployment.host_clone` | yes | none | The absolute path of the clone of the deployment project on the host |
| `deployment.host_name` | no | `HOST_NAME_TEXT` | The name of the host in the manual steps |
| `deployment.local_images.<repository>` | no | none | An own image: `project_folder`, `deploy_folder`, `dockerfile` (`LOCAL_DOCKERFILE`). `<repository>` is the last part of the repository |
| `credentials` | yes | none | See section 8.2 |

### 8.2 Secrets

The secrets come from the credential store of maya-creds. At the start, the preload reads each secret of
`credentials.secrets`. A missing secret stops the start.

| Key | Meaning |
| --- | --- |
| `credentials.vault` | The name of the vault |
| `credentials.socket` | The absolute path of the socket of the credential daemon. Empty or absent (`CREDENTIAL_SOCKET`): no credential daemon |
| `credentials.secrets.<name>` | `system` and `key` of the secret in the vault, and optionally the environment variable `env` |

- The store asks the credential daemon, then a vault folder, then the variable `env` or the file of `<env>_FILE`.
- The service needs the secret of `mattermost.token_secret`.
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
        text solver
        list target_ids
        list solver_values
        bool manual
        bool reboot
        text reboot_choice
        text reboot_at
        text boot_id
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
- The status of a fix is `planned`, `auto`, `awaiting`, `manual`, `approved`, `running`, `waiting for a reboot`,
  `rebooting`, `done`, `failed`, `superseded`, `resolved` or `ignored`.
- `solver` is the name of the solver. `solver_values` are the values of its commands, e.g. the package names.
- `reboot` is true if the fix needs a reboot. `reboot_choice` is empty, `now` or `scheduled`. `reboot_at` is the time of
  the reboot. `boot_id` is the boot ID of the host at the end of the commands.
- `token` is a random token of `ACTION_TOKEN_BYTES` (32 bytes) for a fix that waits. Else it is empty.
- `result` is the output of the fix, cut to `RESULT_TEXT_MAX` (4000 characters).
- `approved_line` is the approval line. `status_line` is the last other state change.
  `description_post_id` is the description reply.
- The schema version is 1. The service does not start with a database of another version.

The run lock is the file `host.lock` in the data folder.

### 8.4 Keys

The same fix in two runs has the same key. A finding has the key `<target>|<package>|<vulnerability>`.

| Solver | Key |
| --- | --- |
| `kernel`, `docker_engine`, `host_packages`, `own_packages`, `host_libraries` | `<solver>:<target>:<hash>` |
| `old_kernels` | `old_kernels:<target>:<hash of the kernel versions>` |
| `rebuilt_image` | `rebuilt_image:<target>:<part of the new digest>` |
| `newer_tag` | `newer_tag:<target>:<tag>` |
| `own_libraries` | `own_libraries:<target>:<group>:<hash>`, with the group `python`, `go` or the Trivy type |
| `aio_update` | `aio_update:<hash of the new digests>` |

A `<hash>` is made from `<package>=<fixed version>` of each finding of the fix. The layer, the vendored mark and
the paths of a finding do not change the key.

### 8.5 Run results

The folder `results/<run>/` in the data folder holds the files of the last run.

| File | Content |
| --- | --- |
| `<target>.json` | The Trivy report of the target |
| `targets.tsv` | One line for each target: `target`, `method`, `image`, `digest`, `containers`, `status` |

The log file `maya_cve_scanner.log` is in the state folder.

### 8.6 Messages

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
info: <effect>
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
| `containers.run` | The image `aquasec/trivy`, the network `bridge`, the mounts `${HOST_CACHE_HOME}/maya_cve_scanner-trivy` (read-write), `image:*` and `/` (read-only), and `max_timeout_s` `TRIVY_RUN_TIMEOUT_S` (3600 s) |
| `containers.list`, `images.list`, `packages.upgrade`, `packages.autoremove`, `host.reboot` | `{}` |
| `compose.update_services` | Each project |

The key `image.repository` of each grants file names the repository that signs the image. The deployment project grants
the vault of the service in `maya-creds-vaultkeeper-daemon-grants.override.yaml`.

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
| Host services | `hostops` with its socket `/run/maya/hostops.sock`, and the credential daemon of maya-creds |

### 9.2 Containers and folders

The service container runs the image `ghcr.io/npstash/maya_cve_scanner:<version>` of a release, from
`compose.yaml`:

- The container and the Compose project have the name `maya_cve_scanner`. It restarts unless it is stopped.
- It runs as `HOST_UID:HOST_GID` of `.env`, with the limits of DC-01. It has no
  Docker socket and no port on the host.
- Its image has no Docker CLI.
- It stops within `STOP_GRACE_S` (20 s).
- The `compose.override.yaml` of the host mounts `/run/maya` read-only and adds the Docker network of Mattermost.
  Mattermost reaches the approval listener in that network with plain HTTP.

| Host folder | Container folder | Content |
| --- | --- | --- |
| tmpfs, owner `HOST_UID` | `/home/maya_cve_scanner` | `HOME` |
| tmpfs, owner `HOST_UID` | `/tmp` | Temporary files |
| `${HOST_CONFIG_HOME}/maya_cve_scanner` (read-only) | `.config/maya_cve_scanner` below `HOME` | `config.yaml` |
| `${HOST_DATA_HOME}/maya_cve_scanner` | `.local/share/maya_cve_scanner` below `HOME` | `state.db`, `host.lock`, `results/` |
| `${HOST_STATE_HOME}/maya_cve_scanner` | `.local/state/maya_cve_scanner` below `HOME` | The log file |
| `/etc/localtime` (read-only) | `/etc/localtime` | The time zone of `schedule` and of the messages |
| `/run/maya` (read-only), from `compose.override.yaml` | `/run/maya` | The sockets of the credential daemon and of `hostops` |

- The Trivy cache is the host folder `${HOST_CACHE_HOME}/maya_cve_scanner-trivy`. The Trivy container mounts
  it at `/home/trivy/.cache/trivy`.
- The service container does not mount the Trivy cache: see DC-02. `MAYA_CVE_SCANNER_TRIVY_CACHE_DIR` of
  `compose.yaml` gives its host path to the service.

### 9.3 Preparation of the deployment

`prepare.sh [--dry-run] [--override FILE]` of the deploy bundle prepares the deploy folder
`~/containers/maya_cve_scanner` of the user that deploys. `deploy.sh` of the deployment project runs it.

- Run it as the user that deploys, not as root. The user must be in the group `docker`.
- With `SERVICE_USER` in `config/service.env` beside `FILE`, the process runs as this user. The host folders are its
  XDG folders. `prepare.sh` makes them with `sudo -u`.
- Without a service user, the process runs as the user that deploys, with the XDG folders of this user.
- The grants folder is `grants/maya_cve_scanner/` in the deploy folder. The grants folder pattern of the daemons of
  the host must be `{deploy_folder}/grants/{service}`.
- It stops if the socket of `hostops` does not exist, or if the process user cannot write to it.
- It makes the host folders and the Trivy cache as the process user. It changes no folder or file that exists.
- It copies `compose.yaml` and `FILE` as `compose.override.yaml` into the deploy folder. It writes `.env` with
  `HOST_UID`, `HOST_GID`, `HOST_CONFIG_HOME`, `HOST_DATA_HOME`, `HOST_STATE_HOME` and `HOST_CACHE_HOME`.
- It copies the grants files of `hostops` and of the credential daemon, of the project and beside `FILE`, into the
  grants folder with mode 644. It replaces each `${NAME}` with its value in `.env`. A grants file without a source
  is removed.
- It copies `image-signature.json` of the bundle into the grants folder. This file is the attestation of the image. The
  daemons of the host accept the container only with it.
- It reports a missing `config.yaml`.

### 9.4 Dependencies

| Dependency | Container | Use |
| --- | --- | --- |
| Python 3.12 or later, in a venv | Scanner service | Runtime |
| maya-creds | Scanner service | Credential store and preload |
| `maya-hostops-client` | Scanner service | Calls to `hostops` |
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
- **DESIGN-OI-02** — [#14](https://github.com/npstash/maya_cve_scanner/issues/14): the design of the scan
  container needs an update. It lacks a digest of the Trivy image in the grant of `containers.run`. It lacks a
  default of `trivy.hidden_paths` that hides the home folders and the runtime folders of the host.

## 11. Default values

| Name | Default | Unit | Configuration key | Meaning |
| --- | --- | --- | --- | --- |
| `SCHEDULE` | off | `HH:MM` | `schedule` | Time of the daily run |
| `REBOOT_TIME` | 03:00 | `HH:MM` | `reboot_time` | Time of a scheduled reboot of the host |
| `LISTEN_HOST` | 0.0.0.0 | address | `listen.host` | Address of the approval listener |
| `LISTEN_PORT` | 8080 | port | `listen.port` | Port of the approval listener |
| `LOG_LEVEL` | INFO | level | `log_level` | Level of the log |
| `LIMIT_APPROVE` | 20 | fixes | `limits.approve` | Most fixes that wait for an approval at a time |
| `LIMIT_MANUAL` | 20 | fixes | `limits.manual` | Most manual fixes that wait for a person at a time |
| `TOKEN_SECRET` | mattermost_token | name | `mattermost.token_secret` | Secret with the access token of the bot |
| `MENTION_ON_CRITICAL` | all | user or group | `mattermost.mention_on_critical` | Mention of a new critical fix that is not automatic |
| `TRIVY_TIMEOUT` | 30m | Trivy duration | `trivy.timeout` | Time limit of Trivy for one scan |
| `HOSTOPS_SOCKET` | /run/maya/hostops.sock | path | `docker.hostops` | Socket of `hostops` in the container |
| `AIO_MASTERCONTAINER` | nextcloud-aio-mastercontainer | name | `docker.aio_mastercontainer` | Mastercontainer of Nextcloud AIO |
| `AIO_IMAGE_PREFIX` | ghcr.io/nextcloud-releases/ | prefix | `docker.aio_image_prefix` | Prefix of the Nextcloud AIO images |
| `HOST_NAME_TEXT` | the host | text | `deployment.host_name` | Name of the host in the manual steps |
| `LOCAL_DOCKERFILE` | Dockerfile | path | `deployment.local_images.<repository>.dockerfile` | Dockerfile of a local image in its project |
| `CREDENTIAL_SOCKET` | empty | path | `credentials.socket` | Socket of the credential daemon |
| `TRIVY_RUN_TIMEOUT_S` | 3600 | s | n/a (constant) | Time limit of a Trivy container at `hostops` |
| `WORKER_POLL_S` | 60 | s | n/a (constant) | Interval of the fix worker |
| `REBOOT_LATE_MIN` | 30 | min | n/a (constant) | A reboot that is later than this moves to the next reboot time |
| `REBOOT_TIMEOUT_MIN` | 15 | min | n/a (constant) | Time from the reboot request to the restart of the host |
| `REBOOT_HOLD_S` | 60 | s | n/a (constant) | Time after the reboot request without a scan and a fix |
| `ACTION_BODY_MAX` | 65536 | bytes | n/a (constant) | Largest body of a button request |
| `ACTION_TOKEN_BYTES` | 32 | bytes | n/a (constant) | Random bytes of the token of a fix |
| `FAILED_OUTPUT_LINES` | 15 | lines | n/a (constant) | Lines of the output of a failed command |
| `HOSTOPS_ERROR_CODE` | 125 | exit code | n/a (constant) | Code of a request that `hostops` refused or could not do |
| `REPLY_TEXT_MAX` | 3500 | characters | n/a (constant) | Length of a commands or output reply |
| `RESULT_TEXT_MAX` | 4000 | characters | n/a (constant) | Length of the stored output of a fix |
| `STOP_GRACE_S` | 20 | s | n/a (`compose.yaml`) | Time to stop the service container |
