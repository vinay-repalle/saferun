# Clean-environment install, validation and CI

The **Install** section below is the supported way to get SafeRun (release **0.0.4**, alpha). The validation sections are *procedures* for you to run; their results are recorded in `STAGES.md` and `docs/history.md`, not here.

## Install

SafeRun is published as the PyPI package **`saferun-cli`** (the name `saferun` belongs to an unrelated project); it installs the command **`saferun`**. Requirements: Python 3.12+ and Docker; the package has no Python dependencies. Platforms: Linux, Windows and macOS ([platforms.md](platforms.md)).

```bash
pip install saferun-cli          # or: pipx install saferun-cli · uv tool install saferun-cli · poetry add saferun-cli
                                 # Poetry must be 2.0 or newer (see below)
saferun --version                # 0.0.4
saferun init                     # Docker check, verified cosign, signed analyzer image, OSV data (~36 MB)
saferun doctor                   # PASS / WARNING / FAIL
saferun run my_script.py         # scan, then run only inside the sandbox
```
**Poetry 2.0 or newer is required.** The package declares its license as an SPDX expression, which needs wheel metadata version 2.4 (setuptools 77+). Poetry 1.x, including 1.8.2 packaged by Ubuntu 24.04, fails with "Unable to create package with no name" (verified); pip, pipx and uv are not affected, and Poetry 2.5.1 was verified. Install a current Poetry with `pipx install poetry`.

A wheel is a supported install: everything `saferun init` needs from the package (CLI, engine, Semgrep rules) is inside it, and the analyzer comes from the signed registry image. Only `saferun init --build-local` needs the build recipe (`docker/`), which is in the sdist and the repository but not in the wheel; without it `init` says so. You do not install cosign or the OSV data yourself. Docker is the only prerequisite (Windows and macOS: see [platforms.md](platforms.md)). Setup needs internet access to the Docker registries, `ghcr.io`, `github.com` (only to fetch cosign when you have none), the Sigstore TUF root and transparency log, and `osv-vulnerabilities.storage.googleapis.com`; scans never use the network.

### Upgrade
```bash
pip install --upgrade saferun-cli        # pipx upgrade saferun-cli · uv tool upgrade saferun-cli
saferun init                             # skips what is already valid; installs a newer recorded analyzer if there is one
saferun doctor
```
Uninstall with `pip uninstall saferun-cli`. SafeRun's data (analyzer lock, OSV data, its cosign copy) stays in the per-user data directory listed in [platforms.md](platforms.md) until you delete it.

Prerequisites per platform: Linux: Docker Engine and membership of the `docker` group · macOS: Docker Desktop (or Colima/OrbStack) running · Windows: Docker Desktop, Linux containers, WSL 2 backend. `saferun doctor` diagnoses each of these.

## Install from a fresh clone (development)

```bash
git clone https://github.com/vinay-repalle/saferun.git && cd saferun
python3 -m venv .venv && .venv/bin/pip install -e '.[dev]'
.venv/bin/saferun init --all          # pulls the pinned python image, installs the signed analyzer (cosign fetched and verified, by digest), downloads the OSV data (~40 MB)
.venv/bin/saferun doctor              # exit 0 if nothing FAILED
.venv/bin/saferun scan ./some-project
```
The analyzer release `analyzer-v1.2.0` is recorded in `ANALYZER_RELEASE`, so `init` installs it after verifying its cosign signature (see `docs/release-images.md`). Add `--build-local` to build the analyzer from `docker/` instead (no cosign needed).

## Validate (run these yourself; nothing here has been run for you)

```bash
# 1. tests that do not need Docker
.venv/bin/python -m pytest -q -ra -m "not docker"

# 2. everything, including the Docker sandbox and the real analyzer (after `saferun init --all`); fails instead of skipping
SAFERUN_REQUIRE_DOCKER=1 .venv/bin/python -m pytest -q -ra
#    add SAFERUN_NETWORK_TESTS=1 to also run the one test that downloads from PyPI (`run --install-deps` with requests)

# 3. website (optional)
(cd web && npm ci --ignore-scripts && npm test && npm run build)

# 4. packaging: build, check metadata, inspect, install into a clean environment
.venv/bin/python -m build && .venv/bin/python -m twine check dist/*
python3 -m zipfile -l dist/*.whl | grep -E 'rules/python.yml|rules/gitleaks.toml|saferun/cli.py'
tar tzf dist/*.tar.gz | grep docker/analyzer/Dockerfile
python3 -m venv /tmp/clean-wheel && /tmp/clean-wheel/bin/pip install dist/*.whl && (cd /tmp && /tmp/clean-wheel/bin/saferun --version && /tmp/clean-wheel/bin/saferun doctor)
```

## Clean-machine end-to-end test (`tools/e2e/clean_machine.py`)

Checks the path a new user takes, on a machine with no SafeRun state, and writes a report. Each step has an expected exit code and expected JSON fields:
1. Build the wheel from the committed source (`git archive HEAD`, so uncommitted changes are not included) and install it into a fresh venv. `--pypi VERSION` installs the published `saferun-cli` instead.
2. `saferun status`: nothing is ready yet.
3. `saferun init --all`: cosign, the signed analyzer by digest, the python image, the OSV data.
4. `status`, `doctor` (a FAIL fails the run; warnings are recorded) and `verify-images --signature`.
5. `scan` of generated sample projects:

   | Sample | Expected |
   |---|---|
   | clean | PASS |
   | `eval` | FAIL |
   | fake npm token made at run time | FAIL, and the token never appears in any output |
   | `requests==2.19.1` | a dependency finding |
   | bidi character in a `.py` file | FAIL |
   | program named `.png` | WARNING |
   | syntax error | WARNING |

6. `run` of a clean script (it runs in the sandbox) and of the `eval` script (refused, not run).
7. `cleanup`, list only.

Linux only; needs Docker and internet access (pypi.org, Docker Hub, ghcr.io, Sigstore, github.com, the OSV data bucket). Nothing about any project is sent.

- **On GitHub (the real clean machine):** Actions → `clean-machine` → *Run workflow* ([`.github/workflows/clean-machine.yml`](../.github/workflows/clean-machine.yml)). GitHub shows that button only once the workflow file is on the default branch (`main`); you can then pick any branch to test. It runs only when started by hand, on a fresh `ubuntu-24.04` runner, with read-only permissions and no secrets. The optional input `pypi_version` tests a published version instead. The report (`report.md`, `report.json`, `logs/`) is uploaded as the artifact `clean-machine-report`. It downloads about 1 GB.
- **Locally:** `python3 tools/e2e/clean_machine.py --out-dir e2e-report`. The venv, `HOME`, `XDG_*` folders and `TMPDIR` are fresh temporary folders, so your real analyzer lock, cosign copy and OSV data are not used or changed. Docker images are shared with your Docker daemon, though. Setup tags the signed analyzer as `saferun-analyzer:local`, which your own installation also uses, so the script refuses to start when that tag exists. With `--shared-docker` it runs anyway: it records the tag's image ID first and tags it back at the end if the run changed it (a failed restore fails the run and prints the `docker tag` command to fix it). It never deletes images and never passes `--yes` to `cleanup`. `--keep` keeps the temporary folder. Without `ensurepip` (Debian/Ubuntu without `python3-venv`), `virtualenv` is used for the venvs if it is installed.
- **Exit codes:** 0 every step matched · 1 a step did not (a failed install or setup step stops the run; the rest are listed as "not run") · 64 usage, refusal, or not Linux · 70 internal error.
- **What it does not show:** Windows and macOS (GitHub's macOS runners have no Docker and its Windows runners run Windows containers only; use [platform-test-checklist.md](platform-test-checklist.md)), ARM64, and whether SafeRun's checks are good enough. A passing run means installing and using SafeRun worked on that machine; it is not a security evaluation. The expectations match the checkout the script comes from, so testing an older published version can fail steps for checks that version does not have.

## Continuous integration (`.github/workflows/ci.yml`)

Runs on every pull request and every push to `main`. Read-only token, no secrets, no registry login, nothing published; all actions pinned to commit SHAs.

| Job | Blocking | What it does |
|---|---|---|
| `python` | yes | `pip install -e '.[dev]'`, `compileall`, `sh -n` on the build script, `pytest -m "not docker"` |
| `web` | yes | `npm ci --ignore-scripts`, `npm test`, `npm run build` |
| `package` | yes | `python -m build`, checks wheel and sdist contents, installs the wheel into a clean venv and starts the CLI (a built wheel is the supported install, see above) |
| `audit` | no (advisory) | `npm audit` (website production dependencies) |
| `docker` | no (advisory) | `saferun init --only python,analyzer --build-local`, then `pytest -m docker` on the runner's Docker daemon |
| `benchmark` | no (advisory) | `pip install -e '.[bench]'`, builds the analyzer, downloads the OSV data, runs `tools/benchmark/run.py --split all` (needs network), prints the report and uploads it as an artifact; see [benchmark.md](benchmark.md) |

The `docker` job is advisory because it depends on the runner's Docker/cgroup configuration and has never been run; promote it to blocking only after you have seen it pass. There is no lint step: the repository has no linter configuration, and adding one unconfigured would only produce noise.

## Publishing the package

`0.0.4` is published on <https://pypi.org/project/saferun-cli/> (release notes: [release-notes-0.0.4.md](release-notes-0.0.4.md)). The maintainer procedure (TestPyPI first, then PyPI) is in [release-pypi.md](release-pypi.md).

## Manual GitHub settings

See "Manual GitHub configuration" in [release-images.md](release-images.md).
