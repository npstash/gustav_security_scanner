# Software Test Plan (STP) — gustav_security_scanner

**SDD template version:** 2

## Terms

- **Agent:** The AI agent that the Agent Broker runs for the service. It rates the candidates.
- **Agent Broker:** An external service that runs the agent in a session.
- **Approver:** A Mattermost user of the setting `approvers`. An approver approves, ignores, unignores or marks a fix as done.
- **Automatic fix:** A fix that runs without an approval.
- **Candidate:** A possible fix that the rules of the service make from the findings.
- **Credential daemon:** The service of maya-creds on the target host. It gives the secrets of the service from its vault.
- **Credential store:** The interface of maya-creds that gives a secret to the service.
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
- **Verified fake:** A fake of an API that the owner of the API supplies and tests against the contract of the API.

## Test environment

### Test doubles

The automatic tests use the test doubles of `tests/fakes.py`:

| Test double | Stands for |
| --- | --- |
| `FakeHost` | The host access in memory: `hostops`, with the containers, the images and the files of the host. It gives the result of each Trivy container and keeps each operation of a fix. No Trivy container runs |
| `FakePoster` | The Mattermost poster in memory: the channel of Mattermost, with the posts, the replies and the deletions |
| `FakeRegistry` | The image registries, with fixed digests and tags |
| `FakeAsker` | The agent of the Agent Broker, with fixed replies |

Some tests use a fake that another project supplies:

| Fake | Stands for | Tests |
| --- | --- | --- |
| The verified fake of the client library of `hostops` | `hostops`. It holds the state of a host in memory, checks the parameters and records each call | `tests/test_hostops.py` |
| The verified fake of the Agent Broker | The Agent Broker. It is an HTTP server on `127.0.0.1`. The client library of the Agent Broker sends the requests to it | `tests/test_broker.py` |
| The fake credential store of maya-creds | The credential daemon and the vault. The fixture `credentials_store` of `conftest.py` makes it one time and preloads each secret of the test configuration | `tests/test_credentials.py` |

### Marks

None. No test needs an item of the target environment.

### Test data

The tests make their data: the configuration, the Trivy reports, the route files of Traefik and the replies of the
agent. The names of the vault, of the systems and of the secrets are invented. The tests of the project files read
`compose.yaml`, `Dockerfile`, `hostops-grants.yaml` and `mypy.ini` of the project. The tests use no data of an
external source.

### Isolation

- Each test writes only into `.local_assets/` of the project: the temporary folders of pytest, the caches of pytest
  and of mypy, and the coverage report.
- The tests use the network only on `127.0.0.1`: the verified fake of the Agent Broker.
- The tests run in one process. `tests/test_types.py` starts mypy as a second process.

### Run

`./run.sh test` runs all tests. `DESIGN 9.5` gives the test phases.

## 1. Unit tests

| Test | Description | Verifies |
| --- | --- | --- |
| `tests/test_credentials.py::test_the_configuration_gives_the_vault_the_socket_and_each_secret` | Parses the test configuration. Expects the vault, the socket of the credential daemon and each secret reference of the configuration. | `DESIGN 8.2` |
| `tests/test_credentials.py::test_the_socket_is_optional_and_absolute` | Removes `credentials.socket`. Expects an empty socket. Sets a relative socket path. Expects a configuration error that names `credentials.socket`. | `DESIGN 8.2` |
| `tests/test_credentials.py::test_the_env_of_a_secret_is_optional` | Removes `env` of one secret. Expects no environment variable for that secret. | `DESIGN 8.2` |
| `tests/test_credentials.py::test_each_secret_of_the_service_must_be_configured` | Removes one of `mattermost_token`, `broker_username` and `broker_password`, one in each case. Expects a configuration error that names the secret. | `DESIGN 8.2` |
| `tests/test_credentials.py::test_the_store_gives_the_preloaded_value_of_each_secret` | Preloads the secrets into the fake store as the start of the service does. Reads each secret by its name. Expects its value. | Command line |
| `tests/test_credentials.py::test_a_missing_secret_raises` | Reads a secret with a key that the store does not have. Expects the error "secret not found" of maya-creds. | Command line |
| `tests/test_scan.py::test_inventory_groups_containers_by_image` | Lists four containers of three images with the fake host. Expects the host target, one target for each image, the containers of a shared image in one target, a registry image with its digest reference, a local image without it, and the Compose service of a container. | Inventory |
| `tests/test_scan.py::test_a_container_without_a_reference_gets_a_name_of_its_image` | Gives a container without a reference and an image with a tag, with only a digest, and no image. Expects the tag, then the digest reference, then the image ID. Expects the reference of a container that has one. | Inventory |
| `tests/test_scan.py::test_host_scan_hides_paths_and_mounts_root_read_only` | Makes the Trivy container of the host. Expects the Trivy cache read-write, `/` read-only at `/host`, an empty tmpfs for each hidden path below `/host`, the network `bridge` and the `rootfs` scan of `/host`. | Trivy runner |
| `tests/test_scan.py::test_remote_scan_uses_the_digest` | Makes the Trivy container of a registry image. Expects a remote image scan of the digest reference and no mount of the host root. | Trivy runner |
| `tests/test_scan.py::test_parse_report_counts_each_package_and_vulnerability_once` | Reads a report with one finding two times and a finding without a fixed version. Expects two findings, one fixable and one not. | Trivy runner |
| `tests/test_scan.py::test_parse_report_keeps_the_file_of_each_finding` | Reads a report with one Go finding in two binaries, a jar finding with a package path, and a Python finding. Expects both binaries as locations of one finding, the package path of the jar, and the result target and type of the Python finding. | Trivy runner |
| `tests/test_scan.py::test_an_image_that_the_registry_does_not_have_is_local` | Lets the remote scan fail and the archive scan succeed. Expects a successful scan, the target changed to a local image without a digest reference, and the mount source `image:<id>`. | Trivy runner |
| `tests/test_upstream.py::test_parse_reference` | Parses a Docker Hub reference, a GHCR reference and a reference without a tag. Expects the registry, the repository, the tag (`latest` without one), the name and a digest reference. | Registry client |
| `tests/test_upstream.py::test_newer_tags_keep_the_form` | Gives a list of tags with other suffixes, other forms and `latest`. Expects the patch tag, the other tag and the major tag of the same form. Expects the prefix `v` to stay, and no newer tag for `latest`. | Upstream checker |
| `tests/test_upstream.py::test_traefik_routes_give_the_host_names_of_each_target` | Reads a route file of Traefik with one host, two hosts, an OR of hosts, path routers with middlewares, a router with a missing service and a router with no rule. Expects the host names of each published port and of each container, with no name of the broken routers. | Exposure reader |
| `tests/test_upstream.py::test_traefik_routes_of_a_file_that_is_not_valid_are_empty` | Reads a file that is not valid YAML, a file with only `tcp` and an empty file. Expects no host names. | Exposure reader |
| `tests/test_upstream.py::test_traefik_routes_read_the_variants_of_rules_and_services` | Reads a route file with a host name in double quotes, a service name with `@file`, a negated `Host`, a `HostRegexp`, IPv4 and IPv6 server URLs, `host.docker.internal.` with a dot, a container name in capitals and a weighted service. Expects the host names of each port and container, and a WARNING for each router with no known host name and for the weighted service. | Exposure reader |
| `tests/test_upstream.py::test_a_url_with_no_port_gives_the_port_of_its_scheme` | Reads server URLs of the host with no port, with `https` and with `http`. Expects the ports 443 and 80. | Exposure reader |
| `tests/test_upstream.py::test_a_container_name_matches_without_case` | Describes a target with a container name in capitals. Expects the public host name of the route. | Exposure reader |
| `tests/test_upstream.py::test_a_route_file_that_is_not_valid_yaml_gives_a_warning` | Reads a file that is not valid YAML. Expects no host names and a WARNING. | Exposure reader |
| `tests/test_upstream.py::test_exposure_of_a_target` | Describes a target with a port of a route, a port on each interface and a port on localhost. Expects the public host name first, then the ports. | Exposure reader |
| `tests/test_upstream.py::test_upstream_finds_a_rebuilt_tag_and_a_patch_tag` | Gives a registry with a rebuilt digest and a patch tag, and Trivy results for both. Expects the findings that the rebuilt image fixes and the finding that the patch tag fixes. Expects no rebuilt tag when the registry digest equals the local digest. | Upstream checker |
| `tests/test_upstream.py::test_the_planner_keeps_its_request_and_reply` | Plans one candidate with a fake agent. Expects the request file with the exposure of the target, and the reply file with the reply. | Planner client |
| `tests/test_upstream.py::test_agent_changes_are_readable` | Parses a reply that raises the risk and gives a remark. Expects one log line for the risk change and one for the remark. | Pipeline |
| `tests/test_upstream.py::test_agent_changes_name_the_impact_the_packages_and_a_plan_that_is_not_valid` | Parses a reply that raises the impact and selects one of two packages. Expects one log line for the impact change and one for the packages. Makes the plan of a failed request. Expects the log line of a plan that is not valid. | Pipeline |
| `tests/test_pipeline.py::test_the_run_lock_is_free_after_a_lock_file_that_does_not_open` | Takes the run lock with a folder in the place of the lock file. Expects an OS error. Removes the folder and takes the lock in another thread. Expects that the thread gets the lock. | Pipeline |
| `tests/test_upstream.py::test_store_keeps_the_remark_and_counts_done_fixes` | Stores an automatic fix with a remark and sets it to done. Expects the remark, one done fix of the normal type and none of the dry type. | State store |
| `tests/test_upstream.py::test_old_aio_update_fixes_are_deleted_once` | Writes a fix of the old kind `aio_update` into a database of schema version 0 and opens it. Expects the old fix deleted and the other data kept. Writes such a fix into a database of version 1 and opens it. Expects the fix kept. | State store |
| `tests/test_upstream.py::test_the_planner_works_in_batches_and_retries` | Plans six candidates with an agent whose first reply is not JSON. Expects three requests: two batches and one retry. Expects a valid plan and the files of the retry and of the second batch. | Planner client |
| `tests/test_upstream.py::test_an_invalid_risk_or_impact_keeps_the_entry_with_the_values_of_the_rules` | Parses an entry with an invalid risk and an invalid impact. Expects the entry with its effect and remark, the risk and the impact of the rules, and one note for each invalid value. | Planner client |
| `tests/test_plan.py::test_candidates_follow_the_impact_rules` | Makes the candidates of a host, registry images, local images and Nextcloud AIO images. Expects the impact of each kind of fix, the kernel meta packages for a kernel of one version, the steps of a patch tag and of a minor upgrade, a waiting image, the rebuild of a local image without an apt snapshot, the pins of a local library, a manual AIO update for the image with a rebuilt fix only, and no candidate for a finding without a fixed version. | Candidate rules |
| `tests/test_plan.py::test_an_image_without_an_upstream_fix_waits` | Makes the candidate of a registry image with no upstream update. Expects the kind `waiting`. | Candidate rules |
| `tests/test_plan.py::test_parse_plan_accepts_only_data_that_fits_a_candidate` | Parses a reply in a code fence with a lower risk, a higher impact, a mention, a link and an unknown candidate. Expects the rule risk, the higher impact, no mention, no link and a note about the unknown candidate. | Planner client |
| `tests/test_plan.py::test_parse_plan_refuses_packages_outside_the_candidate` | Parses an entry with a package that is not in the candidate. Expects the packages of the candidate, an entry that the agent did not review, and a note. | Planner client |
| `tests/test_plan.py::test_planner_falls_back_when_the_agent_fails` | Lets the agent fail two times. Expects a plan that is not valid, one default fix, one retry, and a request with the candidate key and the web search instructions. | Planner client |
| `tests/test_plan.py::test_clean_text_makes_one_line` | Cleans a text with a line break and a control character. Expects one line with spaces. | Planner client |
| `tests/test_plan.py::test_a_local_image_with_a_moving_tag_is_never_pulled` | Makes the candidate of a local image with the tag `latest`. Expects a manual fix, not a pull. | Candidate rules |
| `tests/test_plan.py::test_a_skip_of_the_agent_becomes_a_remark` | Parses an entry that excludes the candidate. Expects a reviewed fix with a remark. | Planner client |
| `tests/test_plan.py::test_a_kernel_older_than_the_running_one_gets_only_a_removal` | Makes the candidates of three kernel versions with a known running kernel. Expects one `remove_old_kernels` fix with impact low for the older kernel, and one kernel upgrade with impact high for the running and the newer kernel. Without a running kernel, expects only the upgrade. | Candidate rules |
| `tests/test_plan.py::test_nextcloud_aio_without_a_newer_image_waits` | Makes the candidate of an AIO image without an upstream update. Expects only a waiting candidate. | Candidate rules |
| `tests/test_plan.py::test_a_python_only_image_gets_the_pin_steps` | Makes the library fix of a local image with two Python findings. Expects the key of the Python group, the summary from the fixed versions, the fact "file of the project's build", the pin step, the test step, the commit step and the deploy command. | Candidate rules |
| `tests/test_plan.py::test_the_python_steps_name_the_component_that_builds_the_image` | Sets the Dockerfile of a local image below a component folder. Expects the pin and test steps in the component folder and the commit of the project. Without that Dockerfile, expects no component in the steps. | Candidate rules |
| `tests/test_plan.py::test_a_go_only_image_gets_the_steps_of_the_image_build` | Makes the library fix of a local image with two Go findings. Expects the key of the Go group, the summary, a step with the binaries, the Dockerfile and the fixed module versions, no pin step and no base image step, then the test, commit, deploy and check steps. | Candidate rules |
| `tests/test_plan.py::test_a_mixed_image_gets_one_fix_for_each_group` | Makes the fixes of a local image with Python, Go, Node and OS findings. Expects one rebuild fix and one fix for each library group, each with only its own findings. Adds a finding to one group. Expects the same keys for the other groups. | Candidate rules |
| `tests/test_plan.py::test_an_unknown_type_gets_the_generic_step` | Makes the library fixes of a jar finding and a finding without a type. Expects the generic step with the files and the fixed version, the group `unknown`, and a step that refers to the Trivy report for the paths. | Candidate rules |
| `tests/test_plan.py::test_a_library_fix_of_an_image_without_a_project_has_no_steps` | Makes the library fixes of a local image that the configuration does not list. Expects two fixes without steps, with a reason that names `deployment.local_images`. | Candidate rules |
| `tests/test_plan.py::test_an_upgrade_states_its_kind` | Makes the upgrade fix of a minor upgrade and of tags without numbers. Expects "This is a minor upgrade (11.7 → 11.11)" and no dump step. Expects the neutral text for tags without numbers. | Candidate rules |
| `tests/test_plan.py::test_a_major_upgrade_of_postgres_dumps_and_restores_the_databases` | Makes the upgrade fix of a major upgrade of `postgres`. Expects the dump step before the change of the tag and the restore step after the deploy. Expects no dump for a minor upgrade of `postgres` or a major upgrade of another image. Expects a dump for `postgres` in another registry. | Candidate rules |
| `tests/test_fix.py::test_apt_fix_runs_only_the_upgrade_of_the_packages` | Runs an apt fix with a host that needs a reboot. Expects one upgrade job of the package and the last output line "A reboot is necessary.". | Executor |
| `tests/test_fix.py::test_a_kernel_fix_runs_autoremove_and_other_apt_fixes_do_not` | Runs a kernel fix. Expects the upgrade job, then the autoremove job, and one reboot line. Expects one step for an apt fix without a kernel package. | Executor |
| `tests/test_fix.py::test_remove_old_kernels_runs_autoremove` | Runs a `remove_old_kernels` fix. Expects one autoremove job and success. | Executor |
| `tests/test_fix.py::test_a_failed_step_stops_the_fix` | Runs a kernel fix whose upgrade job fails with code 100. Expects a failed outcome with the code and no autoremove job. | Executor |
| `tests/test_fix.py::test_apt_fix_refuses_a_bad_package_name` | Makes the steps of an apt fix with shell text in a package name. Expects a fix error. | Executor |
| `tests/test_fix.py::test_apt_fix_refuses_an_empty_package_list` | Makes the steps of an apt fix without a package. Expects a fix error. | Executor |
| `tests/test_fix.py::test_a_dry_fix_runs_no_command` | Prepares and runs a dry apt fix. Expects the upgrade command in the steps, the output `none - dry run`, and no job. | Executor |
| `tests/test_fix.py::test_pull_recreate_uses_the_compose_labels_of_the_current_containers` | Runs a `pull_recreate` fix of an image with containers in two Compose projects. Expects one Compose update for each project with its services. | Executor |
| `tests/test_fix.py::test_pull_recreate_refuses_a_bad_project_name` | Prepares a `pull_recreate` fix whose container has a Compose project name with a space. Expects a fix error about the project name. | Executor |
| `tests/test_fix.py::test_pull_recreate_stops_if_the_target_is_gone` | Prepares a `pull_recreate` fix of a target without containers. Expects a fix error "no Compose container". | Executor |
| `tests/test_fix.py::test_manual_and_waiting_fixes_have_no_command` | Makes the steps of a manual fix and of a waiting fix. Expects a fix error "has no command" for each. | Executor |
| `tests/test_fix.py::test_next_run_is_today_or_tomorrow` | Computes the next run at 22:00 from 21:00 and from 22:00. Expects the same day, then the next day. | Scheduler |
| `tests/test_fix.py::test_the_exposure_has_the_defaults_of_traefik` | Parses the configuration with no section `exposure`. Expects the container `traefik` and the default route file. | `DESIGN 8.1` |
| `tests/test_fix.py::test_the_configuration_needs_a_digest` | Parses the example configuration with a Trivy image without a digest. Expects a configuration error. With a digest, expects no schedule for `off` and for no key, and the time for `22:00`. Expects the default model, an error for a model outside `planner.models`, the configured `planner.url`, and the default `planner.url` for a missing URL. | `DESIGN 8.1` |
| `tests/test_fix.py::test_planner_models_choose_agent_tools_and_effort` | Selects the default model and another listed model. Expects the agent, the model, the effort and the tools of each. Expects an error for a model that is not listed. | `DESIGN 8.1` |
| `tests/test_fix.py::test_a_dry_run_is_not_a_setting` | Parses the configuration. Expects no dry run. Adds `dry_run` or `apply_fixes`. Expects a configuration error "only scan --dry-run" for each. | `DESIGN 8.1` |
| `tests/test_fix.py::test_the_hostops_socket_has_a_default_and_is_required` | Parses the configuration with and without `docker.hostops`. Expects `/run/gustav/hostops.sock`. Sets an empty and a relative value. Expects a configuration error for each. | `DESIGN 8.1` |
| `tests/test_fix.py::test_clear_deletes_only_the_posts_of_the_bot` | Gives two pages of posts of the bot and of a user. Expects two deletions: the root post of the bot, whose reply goes with it, and the reply of the bot to a user post. | `clear` |
| `tests/test_libraries.py::test_versions_compare_as_numbers_not_as_text` | Compares versions with more digits, the prefix `v`, a pre-release, a Go pseudo-version and text. Expects the order of versions, not of text. Expects the numbers of a version and the highest version of a list. | Candidate rules |
| `tests/test_libraries.py::test_the_fixed_version_is_on_the_release_line_of_the_installed_version` | Chooses the fixed version for installed versions on, below and above the lines of the fixed versions, a Go pseudo-version and pre-releases. Expects the lowest version on the line, else the highest, and a final release before a pre-release. | Candidate rules |
| `tests/test_libraries.py::test_the_target_of_a_package_is_the_highest_of_its_findings` | Computes the fixed version of a package with two findings, and of a package with three versions. Expects the highest fixed version by number. | Candidate rules |
| `tests/test_libraries.py::test_a_finding_in_the_first_layer_belongs_to_the_base_image` | Reads a report with a finding in the first layer and one in another layer. Expects only the first in the base image. Without the layer list, expects none in the base image. | Trivy runner |
| `tests/test_libraries.py::test_pip_of_the_venv_seed_gets_a_pin_in_the_requirements` | Makes the library fix of `pip` in a local image. Expects the step that adds the pin to `requirements.txt`, the test step, the summary, and the facts "file of the project's build" and "build tool". | Candidate rules |
| `tests/test_libraries.py::test_aiohttp_and_pip_get_the_pin_and_the_seed_steps` | Makes the library fix of `aiohttp` and `pip`. Expects the summary of both, the pin step of `aiohttp` without `pip`, the seed step of `pip`, and the facts. | Candidate rules |
| `tests/test_libraries.py::test_the_broker_steps_name_the_component_that_builds_the_image` | Makes the library fix of `pip` in an image with a Dockerfile in a component. Expects the steps in the component folder. | Candidate rules |
| `tests/test_libraries.py::test_a_go_file_of_the_base_image_with_the_same_digest` | Makes the fix of a Go file of the base image when the registry has the same digest. Expects the summary, the step with the `FROM` of the Dockerfile and the fixed version on the release line, the text "no newer base image yet", the removal as option 1, a new deploy as option 2, then the test and commit steps. | Candidate rules |
| `tests/test_libraries.py::test_a_newer_base_digest_is_the_first_option` | Makes the fix of a file of the base image when the registry has another digest. Expects a new deploy with the new digest as option 1, the removal as option 2, and the fact of the newer digest. | Candidate rules, Upstream checker |
| `tests/test_libraries.py::test_a_missing_label_or_a_registry_error_gives_the_steps_without_the_registry` | Makes the fix without the label and with a registry error. Expects the removal and the new deploy without the registry result, and the same key. Expects the fact of the failed check. Expects an incomplete check without the registry for a label without a digest or without a tag. | Candidate rules, Upstream checker |
| `tests/test_libraries.py::test_the_registry_check_of_a_base_reference_runs_once_in_a_run` | Checks the same base reference two times with a failing registry. Expects one request and the same result. | Upstream checker |
| `tests/test_libraries.py::test_a_group_with_base_files_and_build_files_gets_both_steps` | Makes the Go fix of a file of the base image and a file of the build. Expects a summary of both, the build step first, then the base image step, and the facts of both. | Candidate rules |
| `tests/test_libraries.py::test_the_key_of_a_library_fix_stays` | Makes the Go fix with and without the base image mark. Expects the same key. | Candidate rules |
| `tests/test_libraries.py::test_the_summary_names_four_packages_and_counts_the_others` | Makes the library fix of five Python packages of a local image. Expects a summary with the fixed versions of four packages and the count of the other packages. | Candidate rules |
| `tests/test_libraries.py::test_the_plan_keeps_the_summary_of_a_library_fix_and_sends_the_facts` | Makes the request of a library fix and parses a reply with another summary. Expects the rule summary and the facts in the request, the rule summary and the effect of the agent in the plan. Expects no summary in the request of an apt fix. | Planner client |
| `tests/test_libraries.py::test_pip_in_a_host_venv_gets_a_pin_in_the_project_of_the_venv` | Makes the host library fix of `pip` in a venv. Expects one step with the pin and the path of the venv, the summary, the fact "build tool" and the key of the host libraries. | Candidate rules |
| `tests/test_libraries.py::test_another_host_library_gets_its_versions_and_its_paths` | Makes the host library fix of `pip` in a venv, a Node package and `pip` outside a venv. Expects the pin step, then the update step with the versions and the paths. Without a path, expects a step that refers to the Trivy report. | Candidate rules |
| `tests/test_libraries.py::test_the_key_of_a_host_library_fix_stays` | Makes the host library fix with and without paths. Expects the same key. | Candidate rules |
| `tests/test_libraries.py::test_a_package_of_an_sbom_is_vendored_by_its_uid` | Reads a report with packages of an SBOM and an installed package with the same ID. Expects only the copies as vendored. Without the package list, expects no vendored finding. | Trivy runner |
| `tests/test_libraries.py::test_vendored_packages_get_their_own_step_in_a_local_image` | Makes the library fix of four vendored packages in a local image. Expects the step about the copies, no pin step, the summary of the copies, the fact "vendored copy" and the highest risk. | Candidate rules |
| `tests/test_libraries.py::test_vendored_packages_with_pinned_and_seed_packages` | Makes the library fix of a pinned package, `pip` and vendored packages. Expects the pin step, the seed step and the step of the copies, in this order, with the summary and the facts of all three. | Candidate rules |
| `tests/test_libraries.py::test_a_vendored_package_in_the_base_layer_is_not_a_file_of_the_base_image` | Makes the fix of vendored packages in the first layer. Expects the step of the copies and no base image step or fact. | Candidate rules |
| `tests/test_libraries.py::test_the_key_of_a_vendored_fix_stays` | Makes the fix with and without the vendored mark. Expects the same key. | Candidate rules |
| `tests/test_libraries.py::test_vendored_packages_of_the_host_get_their_own_step` | Makes the host library fix of `pip` in a venv and vendored packages. Expects the pin step and the step of the copies with the removal from the venv. With only vendored packages, expects one step, no fact "build tool" and the same key as without the mark. | Candidate rules |
| `tests/test_libraries.py::test_the_planner_explains_the_vendored_fact` | Makes the request of a vendored fix. Expects the fact in the request and its explanation in the instructions. | Planner client |
| `tests/test_libraries.py::test_the_kind_of_an_upgrade_comes_from_the_numbers` | Computes the kind of a minor, a major and a patch upgrade, and of tags with a missing number or without numbers. Expects the kind and the numbers that show it, or no kind. | Candidate rules |

## 2. Component tests

| Test | Description | Verifies |
| --- | --- | --- |
| `tests/test_broker.py::test_each_message_is_a_session_of_the_client_user_with_a_new_chat_and_both_are_deleted` | Asks the planner against the verified fake of the Agent Broker. Expects the reply, one session of the client ID as user with a new chat in the workspace, the model, the effort and the allowed tools. Expects the deletion of the session, then of the chat, and nothing left. | Planner client |
| `tests/test_broker.py::test_a_failed_session_deletion_keeps_the_reply_and_still_tries_the_chat` | Lets the deletion of the session fail. Expects the reply, the deletion of the chat after it, and warnings with the session ID and the chat ID. | Planner client |
| `tests/test_broker.py::test_a_failed_chat_deletion_gives_a_warning` | Removes the chat before its deletion. Expects the reply, the deleted session, and a warning with the chat ID. | Planner client |
| `tests/test_broker.py::test_a_slow_cleanup_after_the_reply_keeps_the_reply_and_deletes_both` | Delays each answer after the reply beyond the time limit. Expects the reply and the deletion of the session and the chat. | Planner client |
| `tests/test_broker.py::test_a_timeout_interrupts_the_command_then_deletes_both` | Gives no reply within the time limit, with a working and with a failing interrupt. Expects a plan error "no reply", the interrupt, then the deletion of the session and the chat. Expects a warning only for the failing interrupt. | Planner client |
| `tests/test_broker.py::test_a_session_without_a_chat_gives_a_warning` | Lets the broker client give a session without its chat. Expects the reply, only the deletion of the session, and a warning that no chat is deleted. | Planner client |
| `tests/test_hostops.py::test_inventory_from_containers_list_and_images_list` | Gives containers and images to the verified fake of `hostops`. Expects the targets, the digest reference, the published ports, "host network", the Compose labels, the image name when Docker gives only the ID, the base image label, and only `containers.list` and `images.list`. | Host access, Inventory |
| `tests/test_hostops.py::test_trivy_runs_through_containers_run` | Scans the host through the fake with output in parts. Expects the finding, the network `bridge`, the time limit 3600 s, the default user, the pinned image, the mounts, the tmpfs paths, `HOME` and the `rootfs` arguments. | Host access, Trivy runner |
| `tests/test_hostops.py::test_a_local_image_is_an_image_mount` | Scans a local image through the fake. Expects the mount source `image:<id>` read-only at `/images/<target>.tar` and the archive arguments. | Host access, Trivy runner |
| `tests/test_hostops.py::test_a_refused_scan_is_a_failed_target` | Refuses `containers.run` in the fake. Expects a failed scan with "not granted". | Host access, Trivy runner |
| `tests/test_hostops.py::test_the_exposure_reads_the_route_file_of_traefik` | Gives a route file of Traefik in the fake. Expects the public host name of a published port, the public host name of a container in a network, and a `containers.read_file` call. Without the file, expects only the ports and a WARNING. | Host access, Exposure reader |
| `tests/test_hostops.py::test_apt_fix_runs_packages_upgrade_and_reports_the_reboot` | Runs an apt fix through the fake with a reboot required. Expects one `packages.upgrade` call with the packages and the output lines with "A reboot is necessary.". | Host access, Executor |
| `tests/test_hostops.py::test_a_kernel_fix_runs_autoremove_after_the_upgrade` | Runs a kernel fix through the fake. Expects `packages.upgrade`, then `packages.autoremove`, and one reboot line at the end. | Host access, Executor |
| `tests/test_hostops.py::test_remove_old_kernels_runs_packages_autoremove` | Runs a `remove_old_kernels` fix through the fake, then with exit code 100. Expects one `packages.autoremove` call, then a failed outcome with the code and the output. | Host access, Executor |
| `tests/test_hostops.py::test_pull_recreate_runs_compose_update_services` | Runs a `pull_recreate` fix through the fake. Expects the display of the command and a `compose.update_services` call with the project and the service. | Host access, Executor |
| `tests/test_hostops.py::test_a_refused_fix_fails` | Refuses `packages.upgrade` in the fake. Expects a failed fix with "not granted". | Host access, Executor |
| `tests/test_hostops.py::test_the_project_grants_cover_each_request` | Runs each scan and each fix kind through the fake. Matches each `containers.run` request against `hostops-grants.yaml` as `hostops` does. Expects each request covered, each other method granted, each project for `compose.update_services`, and no grant of `containers.read_file`, `containers.control` or `deploy.run_script`. | Host access, `DESIGN 8.7` |
| `tests/test_fix.py::test_approve_with_the_right_token` | Clicks Approve with the right token. Expects status 200, a wake of the worker, the description reply, the approval line and "Queued" on the root post, no buttons, and the approver in the store. Clicks again. Expects "Not changed" and no new reply. | `POST /mattermost/action` |
| `tests/test_fix.py::test_approve_refuses_a_wrong_token_and_other_users` | Clicks with a wrong token, as a user who is not an approver, and with an unknown operation. Expects status 403, no change, no wake and no reply, then status 400. | `POST /mattermost/action` |
| `tests/test_fix.py::test_mark_done_ticks_a_manual_fix` | Clicks Approve on a manual fix, then Mark done. Expects "Not changed" for Approve. Expects the description reply, a tick in the header, no buttons, the line "Marked done", the state done and no wake. | `POST /mattermost/action` |
| `tests/test_fix.py::test_a_store_error_of_a_click_does_not_block_the_next_click` | Clicks Approve with a state store that cannot change a fix. Expects the store error, a free lock of the fix posts, the fix still in the state that waits for an approval, and no reply in the thread. | `POST /mattermost/action` |
| `tests/test_pipeline.py::test_a_run_posts_the_summary_and_one_post_for_each_fix` | Runs a dry run with one host and one registry image. Expects a summary with three fixes and "Dry run", the automatic apt fix done, the kernel fix and the pull fix waiting with a token and a post, four posts, the dry header, the description without a status line, and `targets.tsv`. | `scan` |
| `tests/test_pipeline.py::test_the_summary_has_only_counts` | Runs a dry run. Expects one row for the automatic fix, the restart approval and the reboot approval, no manual row, no table, no CVE and no mention for an automatic critical fix. | `scan` |
| `tests/test_pipeline.py::test_an_automatic_dry_fix_has_the_description_commands_and_output_as_replies` | Runs a dry run. Expects for the automatic fix the replies description, commands and output `none - dry run`, no job, a tick in the header, and the lines "Approved automatically" and "Done" with "(dry run)". | `scan` |
| `tests/test_pipeline.py::test_an_approved_fix_has_the_description_commands_and_output_as_replies` | Approves a waiting fix and runs the approved fixes. Expects "Queued" after the click, no new root post, the three replies, the lines "Approved" and "Done", and a tick. | `POST /mattermost/action`, Fix worker |
| `tests/test_pipeline.py::test_a_second_run_keeps_the_waiting_requests` | Runs two times. Expects the same waiting fixes, only the summary and the automatic fix as new posts, the count of the waiting fix, "New since the last scan: 0", and the buttons of the waiting fixes. | `scan` |
| `tests/test_pipeline.py::test_a_request_with_another_fix_of_the_same_kind_says_superseded` | Runs, then runs with another apt finding of the host. Expects the kernel fix superseded, without description and buttons, with one description reply. Expects that a click on it changes nothing. | `scan` |
| `tests/test_pipeline.py::test_a_request_whose_problem_is_gone_says_resolved` | Runs, then runs with no findings. Expects each waiting fix resolved with a tick, no buttons, the line "Resolved … (not found by the scan) (dry run)" and one description reply. | `scan` |
| `tests/test_pipeline.py::test_unignore_puts_the_fix_back_into_its_first_state` | Ignores the kernel fix, runs, unignores it and runs again. Expects the Unignore button, a tick and the ignore line. Expects no new post and "Ignored: 1". After Unignore, expects the first root post, no description reply, the waiting state, and no new post in the next run. | `POST /mattermost/action`, `scan` |
| `tests/test_pipeline.py::test_a_new_critical_fix_that_needs_a_person_mentions` | Runs with a critical kernel finding, then runs again. Expects the mention in the first summary and none in the second. | `scan` |
| `tests/test_pipeline.py::test_a_fix_that_a_restart_interrupted_says_failed` | Sets a fix to running and fails the interrupted fixes. Expects the replies description and output "interrupted by a restart", the line "Failed" and the failure mark. | `serve` |
| `tests/test_pipeline.py::test_a_run_deletes_the_reports_of_the_earlier_runs` | Runs two times. Expects no results of the first run and `targets.tsv` of the second. | `scan`, `DESIGN 8.5` |
| `tests/test_pipeline.py::test_a_normal_run_deletes_the_dry_fixes_and_ignores_them` | Runs a dry run, then a normal run with the same state. Expects each dry post deleted, no dry record, a normal summary with three new fixes, the automatic fix done with a real job and an `ok:` output, and no dry mark. | `scan` |
| `tests/test_pipeline.py::test_a_dry_run_does_not_touch_the_normal_fixes` | Runs a normal run, then a dry run without findings. Expects the normal posts and fixes unchanged. Approves a normal fix in the dry service. Expects its real Compose job and the state done. | `scan` |
| `tests/test_pipeline.py::test_the_summary_lists_the_waiting_fixes_with_a_link_to_each_post` | Runs a dry run. Expects the edited summary with each waiting fix as a link to its post with its risk, and no list of the automatic fixes. | `scan` |
| `tests/test_pipeline.py::test_the_limit_keeps_the_most_severe_new_fixes` | Sets each limit to 1 and runs. Expects only the kernel fix waiting and the line "Not posted (limit approve 1)". Ignores the kernel fix and runs. Expects the pull fix waiting. | `scan` |
| `tests/test_pipeline.py::test_the_old_kernels_are_removed_automatically_without_a_reboot` | Runs a normal run with findings in an older kernel. Expects one done `remove_old_kernels` fix with both findings, no waiting fix, one autoremove job and the automatic row. | `scan` |
| `tests/test_pipeline.py::test_a_run_replaces_the_summary_of_the_earlier_run_of_the_same_type` | Runs two dry runs, then two normal runs with the same poster. Expects one dry summary and one normal summary at each time, and the earlier summaries deleted. | `scan` |
| `tests/test_pipeline.py::test_the_grouped_library_fixes_supersede_an_old_mixed_fix` | Stores an old manual fix of a mixed library group, then runs with Python and Go findings of a local image. Expects the old fix superseded and two new manual fixes, the Go fix with the binary in its steps. | `scan` |
| `tests/test_pipeline.py::test_a_fix_of_a_gone_target_resolves_and_a_fix_of_an_unscanned_target_stays` | Closes the waiting fixes with unscanned targets, with a failed inventory, then with gone targets. Expects the fixes to stay in the first two cases and to be resolved in the third. | `scan` |
| `tests/test_libraries.py::test_a_run_checks_the_base_image_of_each_local_image_once` | Runs with two local images that share one base image with a newer digest. Expects two manual fixes, one registry request, the new digest in the steps and the summary of the base image file. | `scan` |

## 3. Functional tests

None.

## 4. Integration tests

None.

## 5. QAS tests

None.

## 6. Manual tests

None.

## 7. Other tests

| Test | Description | Verifies |
| --- | --- | --- |
| `tests/test_types.py::test_mypy_strict` | Runs mypy with `mypy.ini`: strict mode and no explicit `Any`, on `src/`, `tests/` and `conftest.py`. Expects exit code 0. | none |
| `tests/test_hostops.py::test_the_compose_file_has_no_docker_socket` | Reads `compose.yaml`. Expects a read-only root file system, `no-new-privileges`, a tmpfs `/tmp`, the Trivy cache variable, no Docker socket, no Docker group and no other Docker setting. Expects no file `compose.docker-socket.yaml`. | `DESIGN 9.2` |
| `tests/test_hostops.py::test_the_image_has_no_docker_cli` | Reads the `Dockerfile`. Expects one `FROM ${BASE_IMAGE}`, `ARG BASE_IMAGE` with an Ubuntu tag before it and again after it, the label `gustav.base.image`, no `COPY --from` and no Docker Compose. | `DESIGN 9.2` |
| `tests/test_hostops.py::test_folders_give_the_host_folder_of_the_trivy_cache` | Makes the folders from an environment with `GUSTAV_SECURITY_SCANNER_TRIVY_CACHE_DIR`. Expects that host folder for the Trivy cache, and the cache folder below `HOME`. | `DESIGN 9.2` |

## 8. Open issues

None.
