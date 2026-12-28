# System Test Report (STR) — maya_cve_scanner

**SDD template version:** 2

## 1. Test run

| Item | Value |
| --- | --- |
| Commit | 7c799a07f11d |
| Version of maya_cve_scanner | 0.0.8 |
| Date of the test run | 2026-12-28 |

## 2. Results

| Test framework | Tests passed |
| --- | --- |
| pytest | 123 |

### 2.1 Failed tests

None.

### 2.2 Expected failures

None.

### 2.3 Skipped tests

None.

## 3. Line coverage

| Scope | Line coverage |
| --- | --- |
| Project | 88 % |
| `src/maya_cve_scanner/` | 88 % |
| `src/maya_cve_scanner/solvers/` | 99 % |
| `src/main.py` | 0 % |
| `src/maya_cve_scanner/__init__.py` | 100 % |
| `src/maya_cve_scanner/__main__.py` | 0 % |
| `src/maya_cve_scanner/approvals.py` | 77 % |
| `src/maya_cve_scanner/cli.py` | 34 % |
| `src/maya_cve_scanner/config.py` | 89 % |
| `src/maya_cve_scanner/executor.py` | 100 % |
| `src/maya_cve_scanner/fixposts.py` | 85 % |
| `src/maya_cve_scanner/host.py` | 100 % |
| `src/maya_cve_scanner/hostops.py` | 94 % |
| `src/maya_cve_scanner/images.py` | 85 % |
| `src/maya_cve_scanner/inventory.py` | 94 % |
| `src/maya_cve_scanner/jsonutil.py` | 84 % |
| `src/maya_cve_scanner/lock.py` | 100 % |
| `src/maya_cve_scanner/mattermost.py` | 82 % |
| `src/maya_cve_scanner/models.py` | 100 % |
| `src/maya_cve_scanner/pipeline.py` | 96 % |
| `src/maya_cve_scanner/reboots.py` | 98 % |
| `src/maya_cve_scanner/registry.py` | 64 % |
| `src/maya_cve_scanner/runner.py` | 100 % |
| `src/maya_cve_scanner/service.py` | 30 % |
| `src/maya_cve_scanner/solvers/__init__.py` | 100 % |
| `src/maya_cve_scanner/solvers/aio_update.py` | 100 % |
| `src/maya_cve_scanner/solvers/apt.py` | 100 % |
| `src/maya_cve_scanner/solvers/base.py` | 100 % |
| `src/maya_cve_scanner/solvers/deployment.py` | 100 % |
| `src/maya_cve_scanner/solvers/docker_engine.py` | 100 % |
| `src/maya_cve_scanner/solvers/host_libraries.py` | 100 % |
| `src/maya_cve_scanner/solvers/host_packages.py` | 100 % |
| `src/maya_cve_scanner/solvers/kernel.py` | 100 % |
| `src/maya_cve_scanner/solvers/kernels.py` | 100 % |
| `src/maya_cve_scanner/solvers/libraries.py` | 98 % |
| `src/maya_cve_scanner/solvers/newer_tag.py` | 96 % |
| `src/maya_cve_scanner/solvers/old_kernels.py` | 100 % |
| `src/maya_cve_scanner/solvers/own_libraries.py` | 100 % |
| `src/maya_cve_scanner/solvers/own_packages.py` | 100 % |
| `src/maya_cve_scanner/solvers/rebuilt_image.py` | 91 % |
| `src/maya_cve_scanner/store.py` | 100 % |
| `src/maya_cve_scanner/trivy.py` | 97 % |
| `src/maya_cve_scanner/upstream.py` | 89 % |
| `src/maya_cve_scanner/versions.py` | 100 % |
