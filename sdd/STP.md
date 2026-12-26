# Software Test Plan (STP) — gustav_security_scanner

**SDD template version:** 2

## Terms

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

## 1. Automatic tests

- **Framework:** pytest
- **Command:** `./run.sh test`
- **Marks:** none
- **Needs:** none

| Item | Tests |
| --- | --- |
| DESIGN 6.1 | `tests/test_fix.py::test_clear_deletes_only_the_posts_of_the_bot`, `tests/test_pipeline.py::test_the_run_lock_is_free_after_a_lock_file_that_does_not_open` |
| DESIGN 6.1: Scheduler | `tests/test_fix.py::test_next_run_is_today_or_tomorrow` |
| DESIGN 6.1: Fix worker | `tests/test_pipeline.py::test_an_approved_fix_has_the_description_commands_and_output_as_replies`, `tests/test_pipeline.py::test_a_fix_that_a_restart_interrupted_says_failed` |
| DESIGN 6.1: Run | `tests/test_pipeline.py::test_a_run_posts_the_summary_and_one_post_for_each_fix`, `tests/test_pipeline.py::test_a_request_with_another_fix_of_the_same_kind_says_superseded`, `tests/test_pipeline.py::test_a_request_whose_problem_is_gone_says_resolved`, `tests/test_pipeline.py::test_a_run_deletes_the_reports_of_the_earlier_runs`, `tests/test_pipeline.py::test_the_grouped_library_fixes_supersede_an_old_mixed_fix`, `tests/test_pipeline.py::test_a_fix_of_a_gone_target_resolves_and_a_fix_of_an_unscanned_target_stays` |
| DESIGN 6.1: Inventory | `tests/test_scan.py::test_inventory_groups_containers_by_image`, `tests/test_scan.py::test_a_container_without_a_reference_gets_a_name_of_its_image`, `tests/test_hostops.py::test_inventory_from_containers_list_and_images_list` |
| DESIGN 6.1: Trivy scans | `tests/test_scan.py::test_host_scan_hides_paths_and_mounts_root_read_only`, `tests/test_scan.py::test_remote_scan_uses_the_digest`, `tests/test_scan.py::test_parse_report_counts_each_package_and_vulnerability_once`, `tests/test_scan.py::test_parse_report_keeps_the_file_of_each_finding`, `tests/test_scan.py::test_an_image_that_the_registry_does_not_have_is_local`, `tests/test_libraries.py::test_a_finding_in_the_first_layer_belongs_to_the_base_image`, `tests/test_libraries.py::test_a_package_of_an_sbom_is_vendored_by_its_uid`, `tests/test_hostops.py::test_trivy_runs_through_containers_run`, `tests/test_hostops.py::test_a_local_image_is_an_image_mount`, `tests/test_hostops.py::test_a_refused_scan_is_a_failed_target` |
| DESIGN 6.1: Exposure | `tests/test_upstream.py::test_traefik_routes_give_the_host_names_of_each_target`, `tests/test_upstream.py::test_traefik_routes_of_a_file_that_is_not_valid_are_empty`, `tests/test_upstream.py::test_traefik_routes_read_the_variants_of_rules_and_services`, `tests/test_upstream.py::test_a_url_with_no_port_gives_the_port_of_its_scheme`, `tests/test_upstream.py::test_a_container_name_matches_without_case`, `tests/test_upstream.py::test_a_route_file_that_is_not_valid_yaml_gives_a_warning`, `tests/test_upstream.py::test_exposure_of_a_target`, `tests/test_hostops.py::test_the_exposure_reads_the_route_file_of_traefik` |
| DESIGN 6.1: Upstream check | `tests/test_upstream.py::test_newer_tags_keep_the_form`, `tests/test_upstream.py::test_upstream_finds_a_rebuilt_tag_and_a_patch_tag`, `tests/test_libraries.py::test_a_newer_base_digest_is_the_first_option`, `tests/test_libraries.py::test_a_missing_label_or_a_registry_error_gives_the_steps_without_the_registry`, `tests/test_libraries.py::test_the_registry_check_of_a_base_reference_runs_once_in_a_run`, `tests/test_libraries.py::test_a_run_checks_the_base_image_of_each_local_image_once` |
| DESIGN 6.1: Risk and impact | `tests/test_plan.py::test_candidates_follow_the_impact_rules` |
| DESIGN 6.1: Fix candidates | `tests/test_plan.py::test_candidates_follow_the_impact_rules`, `tests/test_plan.py::test_an_image_without_an_upstream_fix_waits`, `tests/test_plan.py::test_a_local_image_with_a_moving_tag_is_never_pulled`, `tests/test_plan.py::test_a_kernel_older_than_the_running_one_gets_only_a_removal`, `tests/test_plan.py::test_nextcloud_aio_without_a_newer_image_waits`, `tests/test_plan.py::test_a_library_fix_of_an_image_without_a_project_has_no_steps`, `tests/test_plan.py::test_an_upgrade_states_its_kind`, `tests/test_plan.py::test_a_major_upgrade_of_postgres_dumps_and_restores_the_databases`, `tests/test_libraries.py::test_the_kind_of_an_upgrade_comes_from_the_numbers` |
| DESIGN 6.1: Library fixes | `tests/test_plan.py::test_a_python_only_image_gets_the_pin_steps`, `tests/test_plan.py::test_the_python_steps_name_the_component_that_builds_the_image`, `tests/test_plan.py::test_a_go_only_image_gets_the_steps_of_the_image_build`, `tests/test_plan.py::test_a_mixed_image_gets_one_fix_for_each_group`, `tests/test_plan.py::test_an_unknown_type_gets_the_generic_step`, `tests/test_libraries.py::test_versions_compare_as_numbers_not_as_text`, `tests/test_libraries.py::test_the_fixed_version_is_on_the_release_line_of_the_installed_version`, `tests/test_libraries.py::test_the_target_of_a_package_is_the_highest_of_its_findings`, `tests/test_libraries.py::test_pip_of_the_venv_seed_gets_a_pin_in_the_requirements`, `tests/test_libraries.py::test_aiohttp_and_pip_get_the_pin_and_the_seed_steps`, `tests/test_libraries.py::test_the_broker_steps_name_the_component_that_builds_the_image`, `tests/test_libraries.py::test_a_go_file_of_the_base_image_with_the_same_digest`, `tests/test_libraries.py::test_a_newer_base_digest_is_the_first_option`, `tests/test_libraries.py::test_a_missing_label_or_a_registry_error_gives_the_steps_without_the_registry`, `tests/test_libraries.py::test_a_group_with_base_files_and_build_files_gets_both_steps`, `tests/test_libraries.py::test_the_summary_names_four_packages_and_counts_the_others`, `tests/test_libraries.py::test_the_plan_keeps_the_summary_of_a_library_fix_and_sends_the_facts`, `tests/test_libraries.py::test_pip_in_a_host_venv_gets_a_pin_in_the_project_of_the_venv`, `tests/test_libraries.py::test_another_host_library_gets_its_versions_and_its_paths`, `tests/test_libraries.py::test_vendored_packages_get_their_own_step_in_a_local_image`, `tests/test_libraries.py::test_vendored_packages_with_pinned_and_seed_packages`, `tests/test_libraries.py::test_a_vendored_package_in_the_base_layer_is_not_a_file_of_the_base_image`, `tests/test_libraries.py::test_vendored_packages_of_the_host_get_their_own_step` |
| DESIGN 6.1: Plan | `tests/test_broker.py`, `tests/test_plan.py::test_parse_plan_accepts_only_data_that_fits_a_candidate`, `tests/test_plan.py::test_parse_plan_refuses_packages_outside_the_candidate`, `tests/test_plan.py::test_planner_falls_back_when_the_agent_fails`, `tests/test_plan.py::test_clean_text_makes_one_line`, `tests/test_plan.py::test_a_skip_of_the_agent_becomes_a_remark`, `tests/test_upstream.py::test_the_planner_keeps_its_request_and_reply`, `tests/test_upstream.py::test_the_planner_works_in_batches_and_retries`, `tests/test_upstream.py::test_an_invalid_risk_or_impact_keeps_the_entry_with_the_values_of_the_rules` |
| DESIGN 6.1: First state of a fix | `tests/test_pipeline.py::test_the_old_kernels_are_removed_automatically_without_a_reboot` |
| DESIGN 6.1: Selection of the new fixes | `tests/test_pipeline.py::test_a_second_run_keeps_the_waiting_requests`, `tests/test_pipeline.py::test_the_limit_keeps_the_most_severe_new_fixes` |
| DESIGN 6.1: Fix commands | `tests/test_fix.py::test_apt_fix_runs_only_the_upgrade_of_the_packages`, `tests/test_fix.py::test_a_kernel_fix_runs_autoremove_and_other_apt_fixes_do_not`, `tests/test_fix.py::test_remove_old_kernels_runs_autoremove`, `tests/test_fix.py::test_a_failed_step_stops_the_fix`, `tests/test_fix.py::test_apt_fix_refuses_a_bad_package_name`, `tests/test_fix.py::test_apt_fix_refuses_an_empty_package_list`, `tests/test_fix.py::test_a_dry_fix_runs_no_command`, `tests/test_fix.py::test_pull_recreate_uses_the_compose_labels_of_the_current_containers`, `tests/test_fix.py::test_pull_recreate_refuses_a_bad_project_name`, `tests/test_fix.py::test_pull_recreate_stops_if_the_target_is_gone`, `tests/test_fix.py::test_manual_and_waiting_fixes_have_no_command`, `tests/test_hostops.py::test_apt_fix_runs_packages_upgrade_and_reports_the_reboot`, `tests/test_hostops.py::test_a_kernel_fix_runs_autoremove_after_the_upgrade`, `tests/test_hostops.py::test_remove_old_kernels_runs_packages_autoremove`, `tests/test_hostops.py::test_pull_recreate_runs_compose_update_services`, `tests/test_hostops.py::test_a_refused_fix_fails` |
| DESIGN 6.1: Mattermost posts | `tests/test_pipeline.py::test_a_run_posts_the_summary_and_one_post_for_each_fix`, `tests/test_pipeline.py::test_an_automatic_dry_fix_has_the_description_commands_and_output_as_replies`, `tests/test_pipeline.py::test_an_approved_fix_has_the_description_commands_and_output_as_replies`, `tests/test_pipeline.py::test_a_new_critical_fix_that_needs_a_person_mentions`, `tests/test_pipeline.py::test_the_summary_lists_the_waiting_fixes_with_a_link_to_each_post`, `tests/test_pipeline.py::test_a_run_replaces_the_summary_of_the_earlier_run_of_the_same_type` |
| DESIGN 6.1: States of a fix | `tests/test_fix.py::test_approve_with_the_right_token`, `tests/test_fix.py::test_mark_done_ticks_a_manual_fix`, `tests/test_pipeline.py::test_an_automatic_dry_fix_has_the_description_commands_and_output_as_replies`, `tests/test_pipeline.py::test_an_approved_fix_has_the_description_commands_and_output_as_replies`, `tests/test_pipeline.py::test_a_request_with_another_fix_of_the_same_kind_says_superseded`, `tests/test_pipeline.py::test_a_request_whose_problem_is_gone_says_resolved`, `tests/test_pipeline.py::test_unignore_puts_the_fix_back_into_its_first_state`, `tests/test_pipeline.py::test_a_fix_that_a_restart_interrupted_says_failed` |
| DESIGN 6.1: Approval listener | `tests/test_fix.py::test_approve_with_the_right_token`, `tests/test_fix.py::test_approve_refuses_a_wrong_token_and_other_users`, `tests/test_fix.py::test_mark_done_ticks_a_manual_fix`, `tests/test_fix.py::test_a_store_error_of_a_click_does_not_block_the_next_click`, `tests/test_pipeline.py::test_an_approved_fix_has_the_description_commands_and_output_as_replies`, `tests/test_pipeline.py::test_unignore_puts_the_fix_back_into_its_first_state` |
| DESIGN 6.1: Dry run | `tests/test_pipeline.py::test_an_automatic_dry_fix_has_the_description_commands_and_output_as_replies`, `tests/test_pipeline.py::test_a_normal_run_deletes_the_dry_fixes_and_ignores_them`, `tests/test_pipeline.py::test_a_dry_run_does_not_touch_the_normal_fixes`, `tests/test_fix.py::test_a_dry_fix_runs_no_command` |
| DESIGN 6.2 | `tests/test_hostops.py::test_inventory_from_containers_list_and_images_list`, `tests/test_hostops.py::test_trivy_runs_through_containers_run`, `tests/test_hostops.py::test_a_local_image_is_an_image_mount`, `tests/test_hostops.py::test_a_refused_scan_is_a_failed_target`, `tests/test_hostops.py::test_the_exposure_reads_the_route_file_of_traefik`, `tests/test_hostops.py::test_apt_fix_runs_packages_upgrade_and_reports_the_reboot`, `tests/test_hostops.py::test_a_kernel_fix_runs_autoremove_after_the_upgrade`, `tests/test_hostops.py::test_remove_old_kernels_runs_packages_autoremove`, `tests/test_hostops.py::test_pull_recreate_runs_compose_update_services`, `tests/test_hostops.py::test_a_refused_fix_fails`, `tests/test_hostops.py::test_the_project_grants_cover_each_request` |
| DESIGN 8.1 | `tests/test_fix.py::test_the_exposure_has_the_defaults_of_traefik`, `tests/test_fix.py::test_the_configuration_needs_a_digest`, `tests/test_fix.py::test_planner_models_choose_agent_tools_and_effort`, `tests/test_fix.py::test_a_dry_run_is_not_a_setting`, `tests/test_fix.py::test_the_hostops_socket_has_a_default_and_is_required` |
| DESIGN 8.2 | `tests/test_credentials.py` |
| DESIGN 8.3 | `tests/test_upstream.py::test_store_keeps_the_remark_and_counts_done_fixes`, `tests/test_upstream.py::test_old_aio_update_fixes_are_deleted_once` |
| DESIGN 8.4 | `tests/test_libraries.py::test_the_key_of_a_library_fix_stays`, `tests/test_libraries.py::test_the_key_of_a_host_library_fix_stays`, `tests/test_libraries.py::test_the_key_of_a_vendored_fix_stays` |
| DESIGN 8.5 | `tests/test_pipeline.py::test_a_run_deletes_the_reports_of_the_earlier_runs`, `tests/test_upstream.py::test_the_planner_keeps_its_request_and_reply` |
| DESIGN 8.6: Request to the agent | `tests/test_libraries.py::test_the_plan_keeps_the_summary_of_a_library_fix_and_sends_the_facts`, `tests/test_libraries.py::test_the_planner_explains_the_vendored_fact` |
| DESIGN 8.6: Reply of the agent | `tests/test_plan.py::test_parse_plan_accepts_only_data_that_fits_a_candidate`, `tests/test_plan.py::test_a_skip_of_the_agent_becomes_a_remark` |
| DESIGN 8.6: Summary post | `tests/test_pipeline.py::test_the_summary_has_only_counts`, `tests/test_pipeline.py::test_the_summary_lists_the_waiting_fixes_with_a_link_to_each_post` |
| DESIGN 8.6: Root post of a fix | `tests/test_pipeline.py::test_a_run_posts_the_summary_and_one_post_for_each_fix`, `tests/test_pipeline.py::test_an_automatic_dry_fix_has_the_description_commands_and_output_as_replies` |
| DESIGN 8.6: Description | `tests/test_fix.py::test_approve_with_the_right_token` |
| DESIGN 8.6: Replies | `tests/test_pipeline.py::test_an_automatic_dry_fix_has_the_description_commands_and_output_as_replies` |
| DESIGN 8.6: Button request of Mattermost | `tests/test_fix.py::test_approve_with_the_right_token`, `tests/test_fix.py::test_approve_refuses_a_wrong_token_and_other_users` |
| DESIGN 8.7 | `tests/test_hostops.py::test_the_project_grants_cover_each_request` |
| DESIGN 9.2 | `tests/test_hostops.py::test_the_compose_file_has_no_docker_socket`, `tests/test_hostops.py::test_the_image_has_no_docker_cli`, `tests/test_hostops.py::test_folders_give_the_host_folder_of_the_trivy_cache` |

## Open issues

None.
