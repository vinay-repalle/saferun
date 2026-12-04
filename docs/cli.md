# Command-line reference (Phase 3)

## Install and set up
```bash
pip install saferun-cli              # installs the `saferun` command (`python -m saferun` also works); pipx, uv tool and Poetry 2.0+ work too
saferun init                         # first-run setup (interactive); `saferun doctor` / `saferun status` show the result
saferun --version                    # 0.0.2
saferun doctor                       # read-only diagnosis
```
Requirements: Python 3.12+ and Docker (Linux, Windows or macOS; see [platforms.md](platforms.md)). Upgrade: `pip install --upgrade saferun-cli`, then `saferun init`. SafeRun is alpha software; see [SECURITY.md](../SECURITY.md) for its limits and how to report vulnerabilities.
From a source checkout: `pip install -e '.[dev]'`.
Semgrep, OSV-Scanner and gitleaks are **not** installed on the host and a host copy is never used. Without the analyzer image those checks are `unavailable`; without valid OSV data the dependency check is `error`
(verdict at best WARNING). Docker is required for every sandboxed check.

### `saferun init`
Prints a two-line introduction, shows the components with their state, size and purpose, and asks what to install. Components (derived from the images and data the checks use):

| # | Component | Enables | Obtained by |
|---|---|---|---|
| 1 `python` | Python sandbox image | `python-syntax` | `docker pull python@sha256:…` (pinned digest) |
| 2 `analyzer` | Analyzer image: Semgrep, OSV-Scanner, gitleaks, rules | `python-static-analysis`, `dependency-vulnerabilities`, `hardcoded-secrets` | a cosign-verified pull of the recorded release `analyzer-v1.2.0` by digest. cosign is obtained automatically (see below); with `--build-local` a local build instead (`docker/analyzer/build.py`, source checkout only), see [release-images.md](release-images.md) |
| 3 `osv-db` | Local OSV vulnerability data | `dependency-vulnerabilities` | the `saferun osv-db update` download (PyPI advisories, about 40 MB); only missing, invalid or stale ecosystems are fetched |

**Docker first.** Before pulling anything `init` diagnoses Docker: not installed, daemon not running, permission denied, or a remote endpoint. It prints platform-specific guidance (Linux: Docker Engine and the `docker` group; macOS and Windows: Docker Desktop) and installs nothing while Docker is unusable.

**cosign is provisioned automatically.** If neither SafeRun's own copy nor a `cosign` on PATH exists, `init` downloads cosign 2.4.3 for your platform (Linux/macOS amd64+arm64, Windows amd64) over HTTPS into `<user data dir>/saferun/bin/` and keeps it only if its SHA-256 equals the pin written in `saferun/sandbox/cosign_tool.py`; otherwise it is discarded and the analyzer is not pulled. The file is re-hashed on every use and a changed file is ignored. The image signature check itself (identity, issuer, digest, repository) is unchanged.

**OSV data.** `init` checks the database like every scan does (integrity manifest, age limit 30 days). A current database is skipped (its age is shown); a missing, invalid or stale one is downloaded, per ecosystem. If the network fails, `init` reports the state of the existing data (age or problem), leaves it untouched and exits 1; scans stay INCOMPLETE (never PASS) until it is current.

Answer with numbers or names (`1,2`, `all`, `all -osv-db`, `-2`); Enter = all. **Before anything is fetched** each component is verified with the existing checks (image registry digest, analyzer lock + labels + rules hash, OSV
manifest hashes and age); a valid one is skipped and never rebuilt or re-downloaded, and a tag that merely exists locally is not trusted. Missing, invalid or outdated components are offered for install/repair/update; everything
installed is verified again afterwards, and a component that does not verify is reported as failed.

Scripts and CI (no prompts): `saferun init --all`, `--only python,analyzer` (several), `--skip osv-db` (everything except), `--yes` (confirm prompts), `--build-local` (build the analyzer locally even when a signed release exists), `--repair` (allow rebuilding an analyzer image that FAILED verification:
this replaces the image and its lock, so it is never done silently). Without a flag and without a terminal the command exits 64. Exit codes: 0 every selected component is ready · 1 at least one is not · 64 usage ·
70 reserved for fatal errors · 130 interrupted. Offline: components that need a download are listed as "no internet access" with preload instructions; valid ones are still used, and nothing else is claimed ready.

**After upgrading SafeRun.** A new SafeRun version can pin newer tools or rules. The installed analyzer image is then `outdated`: it is still exactly the image in the lock (same ID, `saferun.analyzer` label) but its labels name the older pins. `init` (and `init --all`) updates it like a missing component, without `--repair` and without a "FAILED verification" question. A different image ID, missing `saferun.analyzer` label or an untrusted lock file is still `invalid` and still needs `--repair`. Scans treat an outdated image exactly as before: the analyzer checks do not run (`error`); only the fix shown is `saferun init --only analyzer`.
**The previous analyzer image is removed** after the new one is verified and locked (update or `--repair`): only the image the old lock named, only if it carries the `saferun.analyzer=1` label, is not the current image or the python image, and no container (running or stopped) uses it; the delete is `docker rmi` without `-f`. If any guard fails or Docker refuses, `init` prints a note and still succeeds; `saferun cleanup` lists what is left. The python sandbox image is never deleted automatically.
**OSV data of ecosystems SafeRun no longer supports** (npm, downloaded by versions before the JavaScript removal; about 220 MB) is removed whenever `osv-db` is among the selected components, before any download: only what SafeRun's own `manifest.json` records, the archive and interrupted-download files, the folder only if it is then empty, never through a symlink.

### `saferun doctor [--online] [--format json]`
Read-only diagnosis, one line per check, `PASS` / `WARNING` / `FAIL`, and a fix for every problem: SafeRun version, Python (3.12+), operating system, Docker state (as above), the python sandbox image (pinned digest), the analyzer image (lock, labels, rules hash), cosign (SafeRun's pinned copy or PATH), the OSV database (integrity and age; within 5 days of the age limit or stale = WARNING, missing or invalid = FAIL; an outdated analyzer image = FAIL with the fix `saferun init --only analyzer`), the data directory (writable) and `SAFERUN_*` overrides. `--online` also verifies the cosign signature of the published analyzer release. A check that cannot be carried out is never a PASS (with Docker unusable, the image checks FAIL). Exit 0 when nothing FAILED (warnings allowed), 1 otherwise. JSON: `{"schema_version": 1, "ok": bool, "checks": [{"name", "level", "detail", "fix"}]}`.

### `saferun status [--only a,b] [--format json]`
Verifies every component now and prints state (`ready`, `missing`, `invalid`, `outdated`, `unknown`), what it enables and the exact fix. OSV data within 5 days of the age limit stays `ready` (exit code unchanged) with a warning in its detail. Exit 0 only if all selected components are ready. JSON:
`{"schema_version": 1, "ok": bool, "components": [{"component", "title", "state", "detail", "enables"}]}`. The OSV data alone: `saferun osv-db status`.

### When a scan needs something that is not installed
The scan still runs what it can and the affected checks are `unavailable`/`error`/`incomplete` (verdict at best WARNING, exit codes unchanged); on stderr it adds one line per missing component naming the exact fix, e.g.
`setup: OSV vulnerability database is outdated: …  ->  fix: saferun init --only osv-db`. Nothing is skipped silently and nothing falls back to host tools.
When the dependency check used OSV data that becomes stale within 5 days (day 25 of 30 by default), stderr also gets `warning: the OSV database is 26 days old and becomes stale in 4.0 day(s) …; refresh it with: saferun osv-db update`. The report, the verdict and the exit code are unchanged.

## Usage
**`scan` executes nothing; `run` scans, then executes in the sandbox.** `saferun scan` reads the files and reports; no project code is run. `saferun run` (below) first performs the same scan on a script and executes it, inside the sandbox only, when the verdict allows it.
```bash
saferun scan ./my-project                 # human-readable report
saferun scan                              # the current folder (like `saferun scan .`); stderr names the full path
saferun scan ./my-project --format json   # the Phase 2 report schema (schema_version 1), nothing else on stdout
saferun scan . --format sarif > saferun.sarif   # SARIF 2.1.0 for code scanning tools (see below)
saferun scan ./my-project --osv-offline   # accepted for compatibility; scans are always offline
saferun scan . --no-secrets-check --timeout 60
saferun --help
```
`saferun scan [PATH]` is a thin front end over `validate_project` (without `PATH` it scans the current folder, prints `note: no folder given; scanning the current folder: <full path>` on stderr and shows that path in the text report; JSON and SARIF output are unchanged; a current folder that no longer exists is exit 64): same sanitized copy, same sandbox, same checks and verdict
rules; the CLI adds no validation logic, runs no project code and installs no dependencies. Options: `--format text|json|sarif`,
`--timeout SECONDS` (per tool/sandbox run, default 120, max 3600), `--osv-offline` (no-op: always offline), `--no-python-syntax`, `--no-python-analysis`,
`--no-dependency-scan`, `--no-secrets-check`, `--no-hidden-characters`, `--no-suspicious-files`, `--accept-file FILE` (the old `--no-javascript-check` is still accepted, hidden, and does nothing). A disabled check is reported as `skipped`, which makes the verdict at best WARNING.

### Secrets scan (`hardcoded-secrets`)
Searches the project's files for hardcoded credentials with gitleaks 8.30.1, **inside the analyzer container** (no network, project mounted read-only, same limits and image verification as Semgrep and OSV-Scanner; no host fallback). `scan` still executes nothing.
- **Output.** Each hit is a finding `secrets.<gitleaks rule id>` (for example `secrets.npm-access-token`) with severity **high** (so the verdict is FAIL), category `secret`, CWE-798, the file and the line. **The secret value is never shown, logged or put in the JSON:** gitleaks is run with `--redact` and SafeRun reads only the rule id, file and line numbers from its output; its error text is not echoed either. No new JSON keys: the check is one more entry in `checks` (schema_version stays 1). Text output adds a next step (remove, rotate, read from the environment).
- **Rules.** The default vendor-specific rules compiled into gitleaks, from the configuration `saferun/engine/rules/gitleaks.toml` baked into the image (its hash is a label verified before every use). The generic entropy rule `generic-api-key` is **disabled** because it is the main source of false alarms and every finding here is HIGH. A project cannot change any of this: its own `.gitleaks.toml` is not read, `gitleaks:allow` comments are ignored, and `.gitleaksignore` files are deleted from SafeRun's private copy before the scan.
- **Coverage.** Not scanned: `node_modules`, `.venv`, `venv`, `site-packages`; binary files (skipped by the tool, not listed); files over 1 MB (listed, and the check ends `incomplete`, verdict at best WARNING). Files that match SafeRun's own credential signatures (PEM private keys, AWS, GitHub, Slack, Google, Stripe-live, PyPI, Anthropic tokens) never reach this check: they are withheld at copy time and appear under `workspace-sensitive-files` (HIGH).
- **Limits.** It finds known token formats, not every secret: plain passwords, custom internal tokens, and encoded or split values are missed; documentation examples and test keys can be false positives; it does not check whether a secret is valid or still active (that would need the network, which scans never use); it does not read git history. A clean result means "none of these patterns found", not "no secrets".
- **Status.** `--no-secrets-check` → `skipped` (verdict at best WARNING). Analyzer image missing → `unavailable`; image or labels not matching this SafeRun (for example an image built before gitleaks was added) → `error` for **all** analyzer checks until `saferun init` installs a current image. `saferun run` also performs this check on the script it is about to run.

### Hidden characters (`hidden-characters`) and suspicious files (`suspicious-files`)
Two checks that read every file of any type. Each runs one fixed Python standard-library script with `python -I -c` **inside the pinned `python` sandbox image** (the one the syntax check uses; no analyzer change). Nothing from the project is imported, executed, unpacked or put on the command line. The script prints only file names, rule names, line numbers and code point numbers; SafeRun checks every value, and output it does not fully understand makes the check `error`, never clean. The script's file count must match SafeRun's own count of the copy.
- **`hidden-characters` rules.** `hidden-characters.bidi-control` (U+202A–U+202E, U+2066–U+2069, "Trojan Source") and `hidden-characters.tag-character` (U+E0000–U+E007F): **high** in `.py`/`.pyi` files, medium elsewhere. `hidden-characters.invisible` (U+200B–U+200D, U+2060, U+FEFF other than the first character of a file): medium; U+200C/U+200D directly between two emoji (after skipping U+FE0F and skin-tone modifiers) or between two non-ASCII letters or marks is not flagged. `hidden-characters.lookalike-identifier`: a name token in a `.py`/`.pyi` file whose NFKC form differs from how it is written (Python runs the NFKC form; strings and comments are not names): medium, **high** when the NFKC form is `eval`, `exec`, `compile`, `__import__`, `open`, `getattr`, `setattr`, `delattr`, `globals`, `locals`, `vars`, `breakpoint` or `__builtins__`.
- **`hidden-characters` output.** One finding per file, line and rule, naming up to 5 code points (`U+202E RIGHT-TO-LEFT OVERRIDE`) and "and N more"; look-alike names give one finding per file and name, with the first line, the number of lines and what Python reads (non-ASCII escaped, for example `'\u03bc'`). The raw character or name is never shown. At most 20 findings per file and rule; the rest are counted as "not listed (cap reached)". Category `hidden-character`.
- **`hidden-characters` coverage.** Python files are decoded with their declared encoding (Python 3.12 runs `# coding: utf-7` files, where U+202E is written `+IC4-`); other files as UTF-8, or UTF-16/32 when they start with a byte order mark; invalid bytes are replaced, so the rest of the file is still checked. A file with a NUL byte in its first 8 KB and no UTF-16/32 byte order mark is binary and not checked (counted in a note; Python files are always read as text). Text files over 5 MB are not checked: listed, check `incomplete`. Line numbers count line feeds. A Python file that cannot be tokenized is still checked for characters, and for names up to the error.
- **`suspicious-files` rules.** Medium: `suspicious-files.executable` (ELF, PE with a real `PE\0\0` header, Mach-O thin or fat; Java `.class` files are not Mach-O), `suspicious-files.native-library` (`.so`, `.so.N`, `.dll`, `.dylib`, `.pyd` by name, or program content under such a name), `suspicious-files.extension-mismatch` (program or archive content under an image, text, data, document or Python-source name; zip content in `.docx`, `.xlsx`, `.pptx`, `.odt`, `.ods`, `.odp`, `.epub` is normal), `suspicious-files.python-autorun` (`.pth`, `sitecustomize.py`, `usercustomize.py`). Low: `suspicious-files.archive` (zip, gzip, bzip2, xz, 7z, rar, zstd or tar content, or an archive name such as `.zip`, `.tar.gz`, `.whl`, `.egg`, `.pyz`) and `suspicious-files.pyc-without-source` (a `.pyc`/`.pyo` with no matching `.py`/`.pyw`, in `__pycache__` or next to it). A file gets at most one of executable, native-library, extension-mismatch and archive. Category `suspicious-file`.
- **`suspicious-files` coverage.** Only the name and the first 4096 bytes of each file are read (plus 4 bytes at the PE header offset), so there is no size limit. Archives are not opened, so code inside them is not checked. A `.pyc` next to its matching source is not flagged, although Python may load it instead of the source.
- **Both.** Skipped folders: `.git`, `.venv`, `venv`, `node_modules`, `site-packages` (the same as the syntax check). More than 20 000 files (the workspace copy's own limit): the rest are not checked, check `incomplete`. A file that cannot be read: listed, `incomplete`. `--no-hidden-characters` / `--no-suspicious-files` → `skipped` (verdict at best WARNING); no Docker or no python image → `unavailable`; a crash, a timeout or unusable output → `error`/`timeout`. `saferun run` performs both. Each adds one sandbox run (about 0.6 s on a warm system). No benchmark claims are made for these checks.
- **Expected false alarms.** `µ` (micro sign) is a look-alike of `μ` (Python treats them as the same name); a few flag emoji use tag characters; archives and test fixtures in honest projects (low).

### Dependency findings: what to upgrade to, and accepting a risk
Each dependency finding shows the fixed version(s) from the OSV data, its severity and a one-line description. New: next to the fix, a label says how big the jump is *by the version numbers only*: **patch** (`4.17.15` to `4.17.21`), **minor** (`1.2.3` to `1.3.0`) or **major** (`1.2.3` to `2.0.0`). It is computed for the nearest fixed release above the installed version, the **Upgrade plan** table shows it for the release that fixes every finding of a package, and `--format json` adds `fix_kind` to the finding (absent when unknown: no fixed version, or a version that is not a plain release number such as a commit hash). The label is a hint, not a promise: a patch can still break things and a `0.x` minor bump is often breaking, so read the changelog. Only data OSV already provides is used; nothing is looked up online.

**Accepting a risk** (`--accept-file FILE`, suggested name `.saferun-accept.toml`). When a vulnerability does not matter for your use, record why instead of ignoring the whole scan:
```toml
[[accept]]
id = "GHSA-35jh-r3h4-6jhm"      # the vulnerability id or any alias, e.g. CVE-2021-23337
package = "lodash"              # optional: only this package (names compare case-insensitively, "-", "_" and "." alike)
reason = "only used by a build script that never sees user input"
expires = 2026-12-31            # required: the last day the acceptance holds
```
```bash
saferun scan ./my-project --accept-file ~/saferun-accepts.toml
```
- **The file is never read from the scanned project.** A project is untrusted; a `.saferun-accept.toml` shipped inside it could hide its own vulnerable dependencies, so it is ignored (stderr says so) unless you pass it with `--accept-file` from a location you control.
- `id`, `reason` and `expires` are required; unknown keys, a missing or non-date `expires`, an unreadable or invalid file are a usage error (exit 64) and **nothing is scanned**, so a broken file never turns into "accept everything".
- Only dependency findings can be accepted (code, syntax and workspace findings never).
- An accepted finding is **not counted in the verdict** (the scan can become PASS) but is listed under **Accepted risks** with its reason and expiry, the verdict reasons say how many were accepted, and the JSON report gets `accepted` (finding, `accepted_id`, `reason`, `expires`) and `accept_notes`. Reports of scans without an accept file are unchanged.
- **After the `expires` date the entry stops applying**: the finding counts again and a note says it expired. A note also lists entries that matched nothing in this scan (they can be removed). Only dependency findings the scan actually reported can be accepted; if the report was capped (`further finding(s) not listed`) the hidden ones still count.
- `saferun run` does not take an accept file.

### SARIF output (`--format sarif`)
`saferun scan PATH --format sarif` prints the same scan as SARIF 2.1.0 (the format code scanning tools such as GitHub code scanning read), on stdout only. The verdict and exit code are the same as with `--format json`; a scan that cannot produce a report (exit 70) writes no SARIF.
- **Results:** one per finding, with rule id, message, file and line. File paths are relative to the scanned folder and URI-encoded, so scan the repository root if a tool should match them to your files. A finding without a file has no location, and file-level findings (dependencies, suspicious files, withheld files) have no line.
- **Levels:** critical and high → `error`; medium → `warning`; low and info → `note`. GitHub's `security-severity` is 9.5 / 8.0 / 5.5 / 2.0 for critical / high / medium / low; info has none.
- **Rules:** listed once each. The plain-English explanation is the help text, CWE ids become `external/cwe/cwe-N` tags, and dependency rules link to `https://osv.dev/vulnerability/<id>`. The link is only text; SafeRun opens nothing.
- **Accepted risks** (`--accept-file`) are suppressed results (`kind: external`, the reason as justification).
- **Checks that did not finish** (incomplete, error, timeout, unavailable, skipped) are tool notifications. The verdict, `complete`, the reasons and every check's status are in the run's `properties.saferun`.
- **Limits:** a viewer that lists results only (GitHub's alert list does) shows an incomplete scan as if it were clean, so the exit code and the verdict are what count. Uploading the file to GitHub code scanning has not been tried yet. GitHub's documentation marks `partialFingerprints` and `region.startLine` as required; its `upload-sarif` action can add the fingerprints, and SafeRun leaves out the line when it does not know it.

`python-syntax` answers one question: *can the scanner read this file?* It parses each file (`compile()`) and runs none of it; a file that fails to parse is reported because the other checks cannot analyse it. SafeRun is Python-only: JavaScript files are not checked, and npm lockfiles (`package.json`, `package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`) are not scanned. The dependency check adds the plain note "JavaScript/npm dependencies are not supported and were not scanned." It does not change that check's status or the verdict, and a project with only those files shows the check as `not_applicable`, never as a pass.

**Network.** Scans never use the network. Semgrep, OSV-Scanner and gitleaks run in the analyzer container (no network, read-only project, see PROJECT.md *Phase 5 security status*);
OSV-Scanner reads local OSV data. Build the image once with `docker/analyzer/build.sh` and fetch the data with `saferun osv-db update` (the only command that downloads anything, apart from the opt-in `saferun check-names --online`, which sends package names only, and the opt-in `saferun run --install-deps`, which downloads packages from PyPI:
public data from osv-vulnerabilities.storage.googleapis.com, nothing about any project; `--dir` or `SAFERUN_OSV_DB` choose the directory). Without the image the Semgrep/OSV checks are `unavailable`
(or `error` if the image fails verification, including an unsafe lock file: the lock and its directory must be owner-only, 0600 / 0700); without valid data the dependency check is `error`; data older than 30 days makes it `incomplete`; either way the verdict is at best WARNING. There is no fallback to host-installed Semgrep/OSV-Scanner.
Behaviour change in Phase 5B: the former default (online OSV queries) and the stderr notice about it no longer exist; a project with lockfiles but no local OSV data now ends in WARNING instead of findings.

| Exit code | Meaning |
|---|---|
| 0 | **PASS**: all applicable checks completed, no findings above informational |
| 1 | **FAIL**: at least one high or critical finding |
| 2 | **WARNING**: lower-severity findings, *or* the project was not fully checked (tool missing/timed out/errored, check skipped, partial copy) |
| 64 | invalid usage: bad option or value, path missing or not a directory |
| 70 | fatal: no verdict possible (e.g. the sandbox could not copy the project, internal error) |
| 130 | interrupted |

Incomplete scans never exit 0. Text output example:
```
Verdict: WARNING    Scan complete: NO - see coverage gaps
Reasons:
  - dependency-vulnerabilities: unavailable - analyzer image unavailable; OSV-Scanner was not run (no host fallback): ...
Checks:
  passed         python-syntax  (0 finding(s))
  unavailable    dependency-vulnerabilities  (0 finding(s)) - analyzer image unavailable; OSV-Scanner was not run (no host fallback): ...
Findings: none
Coverage gaps and operational problems:
  - dependency-vulnerabilities: unavailable - analyzer image unavailable; OSV-Scanner was not run (no host fallback): ...
```
Findings are listed most severe first as `[HIGH] rule-id  path:line`. The CLI inherits the Phase 2 limitations (
unsupported/unverified lockfile formats, no transitive resolution); PASS is not a proof that code is safe.


## `saferun run [--timeout S] [--project-dir DIR] [--allow-warnings] SCRIPT [-- ARGS...]`
Scans a Python script (`.py`; symlinks refused), then runs it **only inside the sandbox** (pinned `python:3.12-slim` by digest, no network, read-only root and project, non-root, no capabilities, resource limits, output cap, secrets redacted). Never on the host.
By default only the script is copied to a private temporary directory and scanned; `--project-dir` stages the whole directory (the script must be inside it). saferun options must precede `SCRIPT`; everything after it goes to the script.
The command is `python -I /workspace/<script> ARGS…` as an argument list (no shell).

**Script from standard input (`SCRIPT` = `-`).** `curl -fsSL URL | saferun run - [ARGS…]` instead of `curl … | python`. SafeRun reads the whole script first (at most 5 MB), writes it as `stdin.py` into the private temporary directory, and scans and runs that one copy, so the bytes scanned are the bytes run. Its size and SHA-256 are printed on stderr (compare them with a published checksum if there is one); the report is labelled `<stdin>` and findings name `stdin.py`. Refused with exit 64, nothing scanned or run: standard input is a terminal, missing or empty, larger than 5 MB, or `--project-dir` is given. Use `curl -f`, so an HTTP error sends nothing (refused as empty) instead of an error page. If a download breaks off midway, SafeRun receives a shorter script and cannot tell; it scans and runs what it received. As in every run, the script's own standard input inside the sandbox is empty.

| Scan result | `run` |
|---|---|
| PASS | runs the script |
| FAIL | refuses, exit 1; `--allow-warnings` does not change this |
| WARNING | refuses, exit 2. With `--allow-warnings` it runs only if the scan is **complete**, every check finished (passed / findings / not applicable) and no finding is high or critical; an incomplete, errored, timed-out, skipped or unavailable check is never overridden |
| scan impossible (Docker, analyzer, internal error) | refuses, exit 70 |

| Exit code | Meaning |
|---|---|
| 0 | the script ran and exited 0 |
| 1 / 2 | refused: FAIL / WARNING (the script did not run) |
| 3 | the script ran but exited non-zero, timed out (`--timeout`, default 30 s, max 3600) or was killed for memory |
| 64 | usage (missing file, not `.py`, symlink, script outside `--project-dir`; with `-`: standard input a terminal, missing, empty or over 5 MB, or `--project-dir` given; a requested package not in the accepted form, or `--with`/`--requirements` without `--install-deps`) |
| 70 | no verdict or the sandbox could not start, or `--install-deps` could not install or check the packages; the script did not run |
| 130 | interrupted |

A passing scan is not proof that a script is safe. Output is shown after the script finishes (not streamed), is capped, and has control, escape and bidi characters replaced by `?` (a script cannot rewrite your terminal or fake SafeRun's messages); scripts that need the network fail inside the sandbox, and so do scripts that need third-party packages unless `--install-deps` is given.

### Packages for the script (`--install-deps`, online, opt-in)
```bash
saferun run --install-deps script.py                   # the packages the script declares
saferun run --install-deps --with rich --with "httpx>=0.27" script.py
curl -fsSL URL | saferun run --install-deps -
```
- **What is installed:** the script's inline metadata (the standard `# /// script` block with `dependencies = [...]`, as `uv run` and `pipx run` read it), every `--with REQ`, and the lines of `--requirements FILE` (a file you name; never read from the project automatically). Only a name, optional `[extras]` and version conditions (`==`, `!=`, `~=`, `<`, `<=`, `>`, `>=`) are accepted; URLs, paths, `name @ ...`, pip options, environment markers and hashes are refused (exit 64), so a script cannot choose where or how pip installs. At most 50 packages can be requested. `--with` or `--requirements` without `--install-deps` is a usage error. No declared package: nothing is installed and the script runs as usual.
- **Order:** the script is scanned first; a refused script downloads nothing.
- **How:** SafeRun runs `python -m pip install` from its own Python environment, on your machine, because no SafeRun container has network: `--only-binary=:all:` (wheels only: no `setup.py` or build step runs), `--no-compile`, `--isolated` (your pip configuration and `PIP_*` variables are ignored), `--index-url https://pypi.org/simple`, `--no-cache-dir`, the sandbox image's wheel tags (asked from the image in one short sandbox run), a private temporary `--target`, and `--report` (the exact list of what was installed; every entry must be a wheel from PyPI's file host with a SHA-256). No package code runs on your machine; only package names (and pip's own requests) reach PyPI, never your code. Limits: 600 s, 200 packages, 1 GiB installed; links and special files in the result are refused.
- **Checks before the run:** every installed `name==version`, indirect ones included, against the offline OSV data (the normal dependency check), and the requested names against the bundled list of popular PyPI names (as `saferun check-names`; a look-alike is a medium finding). The report is printed as `SafeRun validation of <installed packages>`, with the installed list on stderr. The same rules as for the scan apply: high or critical → refused (exit 1); anything else → refused (exit 2) unless `--allow-warnings` and the check completed; no OSV data → refused even with `--allow-warnings`.
- **The run:** the packages are mounted read-only at `/deps` and the script starts through a fixed starter, `python -I -c <starter> /workspace/script.py ARGS…`, which adds `/deps` like site-packages (after the standard library, so a package cannot replace a standard module; `.pth` files are processed inside the sandbox) and runs the script as `__main__`.
- **Exit 70, the script not run:** pip missing from SafeRun's environment or older than 23.0, a package with no wheel for the sandbox (Linux, CPython 3.12), PyPI unreachable, a limit reached, or the check impossible.
- **Limits.** The code inside the packages is **not** checked (the rules would flag a lot of legitimate library code); a malicious package with no known advisory and no look-alike name passes the checks, and its code then runs inside the sandbox only (no network, limits). Packages that publish only source code cannot be installed. pip evaluates environment markers in package metadata for your machine, so on Windows or macOS a dependency needed only on Linux can be missing (the script then fails in the sandbox; it never runs on the host). Every run downloads again (no cache). PyPI only: no mirrors or private indexes; the script's `requires-python` is not checked.

## `saferun verify-images`
Checks that the container images SafeRun runs are present locally with the digests pinned in `saferun/sandbox/images.py`
(read-only: nothing is pulled, no container is started). `--format json` prints `{schema_version, ok, images[{name, reference,
pinned_digest, status, detail}]}`; `status` is `verified`, `missing` (the detail gives the exact `docker pull`), `mismatch` or `error`.
Exit codes: 0 all verified; 1 any image missing, mismatched or uninspectable; 64 usage; 70 Docker unusable (e.g. remote endpoint).
`saferun scan` itself refuses to start a sandbox run when the image digest does not match (exit 70, no verdict).
`--signature` (online; uses SafeRun's own verified cosign or one on PATH) additionally verifies the cosign signature of the published analyzer release (`ANALYZER_RELEASE`, currently `analyzer-v1.2.0`; with no release configured it reports that there is nothing to verify and exits 1): it must come from this repository's
release workflow on an `analyzer-v*` tag and name exactly the pinned repository and digest. JSON gains a `signature` object `{ok, reference, detail}` only when the flag is given; any failure
(including cosign missing) makes the exit code 1. See [release-images.md](release-images.md).

See [engine.md](engine.md) for the checks, statuses and verdict rules, and [PROJECT.md](../PROJECT.md) for limitations.

## `saferun osv-db`
`update [--dir D] [--allow-unverified] [--if-stale] [--max-age-days N]` downloads `PyPI` data (HTTPS). It refuses a download when the server sends no usable MD5 hash (unless `--allow-unverified`, which is recorded and shown in every
later scan), refuses archives that are unreadable or list fewer advisories than a sanity floor (PyPI 5 000; October 2026: 26 726), (connection failures and HTTP 408/429/5xx are retried three times with a back-off; any other failure keeps the previous file and manifest, and the data does not become "fresher"). `--if-stale` downloads only when the data is missing, invalid or older than `--max-age-days` (default 30). It records SHA-256, size, advisory count and time in
`manifest.json`. An existing directory passed with `--dir` is **never chmod'ed**; directories it creates are 0755 so the analyzer container (uid 65534) can read them. Every `update` (also with `--if-stale`) first removes data of ecosystems SafeRun no longer supports (npm; same rules as in `init` above). `status [--dir D] [--max-age-days N]` validates the PyPI data and prints
its age (exit 0 usable and fresh, 1 otherwise); within 5 days of the limit it adds a `WARNING:` line (exit still 0), and it names leftover npm data with a pointer to `saferun cleanup` (that data is no longer validated). Every scan re-validates: manifest present and well-formed, SHA-256 and size equal the recorded values, no symlinks, readable by the container user, advisory count above the floor, timestamp not
in the future. Any failure -> the dependency check is `error`; valid but older than 30 days -> `incomplete` (findings are still reported).
**Keeping it fresh.** SafeRun never refreshes the data by itself (scans stay offline). Schedule the refresh with your system's scheduler; `--if-stale` makes it a no-op while the data is current. Use the full path of `saferun` (`which saferun` / `where saferun`):
```bash
# Linux and macOS (crontab -e): every day at 09:00
0 9 * * * /path/to/saferun osv-db update --if-stale >> ~/.saferun-osv-update.log 2>&1
```
```powershell
# Windows (once, in a terminal): every day at 09:00
schtasks /Create /TN "SafeRun OSV update" /SC DAILY /ST 09:00 /TR "C:\path\to\saferun.exe osv-db update --if-stale"
```
On macOS a launchd agent (`~/Library/LaunchAgents/*.plist` with `StartCalendarInterval`) is the native alternative to cron. A run while offline fails and leaves the existing data untouched. These are standard scheduler examples; SafeRun's tests do not exercise them.
**Limits:** the MD5 and the recorded SHA-256 detect corruption and later modification of the files, not a malicious or compromised server (the MD5 comes from the same server; the SHA-256 is computed locally after download, so it does not
authenticate the original). The manifest sits next to the data, so whoever can write the directory can rewrite both. The advisory-count floor is a sanity check, not proof of completeness. The host reads only the zip's central directory (stdlib `zipfile`) to count advisories; the advisories themselves are opened only by OSV-Scanner in the container.

## `saferun cleanup [--yes]`
Lists what SafeRun left behind, then removes it only after confirmation:
- **old analyzer images**: `saferun.analyzer=1` label, not the image in the lock, not the one `saferun-analyzer:local` points to, not the pinned python image, not used by any container (an image that is used is listed under *Kept* with the reason);
- **OSV data of unsupported ecosystems** (npm), as recorded in SafeRun's manifest;
- **leftovers of crashed runs**: `saferun-*` containers past their deadline label and unlocked `saferun-ws-*` temporary workspaces (the rules of `reap_orphans`, see [sandbox.md](sandbox.md));
- **`analyzer-image-id.bak`** next to the analyzer lock (a hand-made backup from an old release checklist; SafeRun never uses it), only a regular file of the current user.

On a terminal it lists, then asks `Remove these N item(s)? [y/N]` (Enter = no). Without a terminal it only lists, unless `--yes`. Each image is checked against every guard again right before `docker rmi` (never `-f`). It never touches the current analyzer image, the python sandbox image or any image without the `saferun.analyzer` label. If Docker is unusable, images and containers are reported as not checked and the rest still works. Exit codes: 0 nothing to do, listed only, or everything removed · 1 something could not be checked or removed · 64 usage · 70 internal error · 130 interrupted.

## `saferun check-names [NAME ...] [--project DIR] [--online] [--format json]`
Looks for dependency names that resemble popular PyPI packages (`reqeusts` for `requests`). It is a separate command: **`scan` and `run` are unchanged and never do this check.** Nothing is installed or executed.

**Input.** Any `NAME`s given on the command line, and, with `--project DIR`, the dependency names declared in `requirements*.txt` and `pyproject.toml` **directly inside DIR** (not in sub-directories): `[project]` dependencies and optional dependencies, `[dependency-groups]`, `[build-system] requires` and Poetry's dependency tables. Symbolic links and files over 1 MB are not read; a file that is skipped, unparsable or referenced with `-r`/`-c` but not read is reported under "Not checked". URL, path and `-e` lines are listed as notes, not checked. Python only: `package.json` is not read.

**Offline (default, no network).** Each name is normalised (PEP 503) and compared with a snapshot of the 10 000 most downloaded PyPI package names bundled in the wheel (`saferun/data/top_pypi.txt`; the dataset date is printed on every run). A name in the snapshot is fine. A name that is not in it but is within 1 edit of a snapshot name (2 edits when both names have 8+ characters; insert, delete, replace or swap neighbouring letters) is flagged as *similar*; snapshot names of 4 characters or fewer (`six`, `pip`) and names of 4 characters or fewer are never matched. Any other name is *not in the snapshot* and is listed as such, not flagged.

**Online (`--online`, opt-in).** For names that are **not** in the snapshot, SafeRun asks PyPI (`GET https://pypi.org/simple/<name>/`, JSON) whether the project exists and when its first file was uploaded. **Only the package name is sent**, never code, paths or file contents. A name is flagged when PyPI has no such project or its first upload is under 30 days old. Existence and age only: download counts are not looked up. At most 2 000 names are looked up per run. If a lookup fails for any reason (offline, timeout, HTTP error, unexpected answer) the result is "could not check online", never a pass.

**Exit codes.** 0: nothing flagged and everything asked for was checked. 2: a name was flagged, a name could not be parsed, a file was not read, or an online lookup failed (never 0). 64: usage (no names and no `--project`, or the directory does not exist). 70: internal error. `--format json` prints `{schema_version: 1, exit_code, complete, online, snapshot{source, date, names}, names[{name, declared_in, state, similar_to, distance, findings, lookup}], invalid, notes, gaps}`; `state` is `popular`, `similar` or `unknown`.

**Limits (measured, not guaranteed).** It is a hint, not proof. Tested against the bundled snapshot with the dataset itself: about 98% of single-edit typos of popular names are caught; about 7% of real packages ranked just below the snapshot are flagged as similar to a popular one (a false alarm), roughly half of that from the 2-edit rule. It cannot recognise look-alikes of packages outside the snapshot, nor prefix/suffix tricks (`python-requests`) or other kinds of look-alikes. The snapshot ages; refresh it with `python tools/update_top_pypi.py` before a release and review the diff.

### Plain-English explanations (`In plain words:`)
Under each finding the text and styled reports print one extra line, `In plain words: ...`: one or two short sentences on what it is, why it matters and how to fix it. It is shown by default (no flag). The finding's `message` is unchanged.
- **JSON:** the finding gets an `explanation` string, only when one exists (reports and findings without one are unchanged; `schema_version` stays 1).
- **Covered:** the 14 Semgrep rules, withheld-file findings, Python syntax errors, secrets (one generic text for every `secrets.*` rule, never containing the value), and dependency findings. Anything else has no explanation.
- **Dependency findings** use a fixed template filled from the finding's own data (package, installed version, fixed versions, patch/minor/major label); advisory texts are not rewritten. With no fixed version it says so.
- **Wording:** "can" / "could" only. It never says an attack will happen or that a fix makes the project safe.

## Reading the output (colours, icons, progress)
On a terminal the commands are laid out for quick reading; piped output, CI logs and `--format json` stay plain and unchanged.
- **Verdict banner**: green `✓ PASS`, yellow `! WARNING`, red `✗ FAIL`, then why, then one line per check with an icon (`✓` passed, `✗` findings or error, `!` incomplete/unavailable/timeout, `–` skipped / not applicable).
- **Severity tags**: `[CRITICAL]` bold magenta, `[HIGH]` bold red, `[MEDIUM]` yellow, `[LOW]` cyan, `[INFO]` dim; a tally (`CRITICAL 2  HIGH 13  MEDIUM 15`) sits above the list. Fixed versions are green, long messages are wrapped, and a **What to do next** block follows (upgrade the packages, fix the flagged lines, run `saferun status`).
- **Progress**: `scan` shows a spinner with elapsed seconds on stderr while it works (so stdout and JSON are never touched), `init` shows a download progress bar for the OSV data and a spinner during the analyzer build. The cursor is hidden while animating and always restored, also on Ctrl-C.
- **Control**: `--color auto|always|never` on `scan`, `init`, `status`, `verify-images`, `osv-db status`, `check-names`, `cleanup`. `auto` = only on a terminal; `NO_COLOR` turns colour off, `FORCE_COLOR` on, `TERM=dumb` off; `SAFERUN_ASCII=1` (or a non-UTF-8 terminal) uses `+ x ! -` instead of `✓ ✗ ! –`.
- Untrusted text (file names, messages) is sanitized to one line **before** it is painted, so a project cannot inject escape sequences or fake report lines; colours are for people, the exit code and JSON are what scripts should use.
