# SafeRun 0.0.4 (alpha)

```sh
pip install --upgrade saferun-cli
saferun init      # skips what is already valid
saferun doctor
```

Every scan now runs two more checks, for hidden characters and suspicious files. `scan` can write SARIF for code scanning tools. `curl … | saferun run -` replaces `curl … | python`, and `run` can install a script's packages when you ask it to. Upgrades and cleanup are smoother. The analyzer image is unchanged (`analyzer-v1.2.0`), so upgrading from 0.0.3 downloads no new images.

## Read before upgrading
- **A project that passed on 0.0.3 can now get WARNING or FAIL.** The new checks `hidden-characters` and `suspicious-files` run on every `scan` and `run`. For example, a direction-changing character in a `.py` file is HIGH (FAIL), and a `.zip` in the project is LOW (WARNING). To turn them off, use `--no-hidden-characters` or `--no-suspicious-files`; the check is then `skipped` and the verdict is WARNING at best.
- **JSON report:** `schema_version` stays 1. The two checks are added at the end of `checks`, so the positions of the existing checks do not change.
- **npm data is removed.** `saferun init` and `saferun osv-db update` delete the npm OSV data that older versions downloaded (about 220 MB). SafeRun is Python-only.
- **`saferun scan` with no folder** now scans the current folder. In 0.0.3 it was a usage error (exit 64).

## New checks
- **`hidden-characters`** flags characters that make code read differently from how it runs:
  - direction-changing ("Trojan Source") and tag characters: HIGH in Python files, MEDIUM elsewhere;
  - invisible characters such as zero-width spaces: MEDIUM;
  - names written with look-alike letters that Python reads as another name: MEDIUM, or HIGH when Python reads them as `eval`, `exec`, `open`, `__import__` or similar.

  The raw character is never printed, only its code point (for example `U+202E RIGHT-TO-LEFT OVERRIDE`).
- **`suspicious-files`** flags:
  - programs (ELF, PE, Mach-O), native libraries, and programs or archives disguised under another name (such as a program named `.png`), plus auto-run files (`.pth`, `sitecustomize.py`): MEDIUM;
  - archives and `.pyc` files without their source: LOW.

  Only the file name and the first 4 KB of each file are read, and archives are not opened.

Both checks run in the pinned Python sandbox image with no network, like the syntax check. Nothing from the project is imported or executed.

## New commands and options
- **`saferun scan --format sarif`:** SARIF 2.1.0 output, with the same verdict and exit code as `--format json`. Uploading to GitHub code scanning has not been tried yet. A viewer that lists alerts only shows an incomplete scan as clean, so rely on the exit code.
- **`saferun scan`** (no folder) scans the current folder and prints its full path.
- **`saferun run -`** reads a script from standard input (`curl -fsSL URL | saferun run -`). It reads up to 5 MB, prints the size and SHA-256, then scans and runs that one copy in the sandbox.
- **`saferun run --install-deps`** (opt-in, online) installs the packages the script declares in a `# /// script` block, plus any you name with `--with REQ` or `--requirements FILE`:
  - pip runs on your computer and installs wheels only, from PyPI, so no package build step runs.
  - Every installed package is checked against the offline OSV data, and the names you asked for are checked for look-alikes of popular PyPI names, before the script runs.
  - The packages are mounted read-only in the sandbox.
  - **The code inside the packages is not checked.**
- **`saferun cleanup [--yes]`** lists, then removes after you confirm:
  - old analyzer images;
  - OSV data for ecosystems SafeRun no longer supports;
  - leftovers of crashed runs.

  It never touches the current analyzer image or the Python image.
- **`saferun osv-db update --if-stale [--max-age-days N]`** downloads only when the data is missing, invalid or too old, so you can run it daily from cron or Task Scheduler. `docs/cli.md` has examples.

## Upgrades and data
- **Outdated analyzer:** when a future SafeRun version pins newer analyzer tools or rules, `saferun status` shows the analyzer as `outdated`. `saferun init` then replaces it without `--repair` and removes the old image if no container uses it. Scans never use an outdated analyzer. This does not apply to 0.0.4 itself, which uses the same analyzer as 0.0.3.
- **Early warning:** from day 25, `scan`, `status`, `doctor` and `osv-db status` warn that the OSV data is about to go stale. At day 30 the dependency check becomes incomplete.
- **Output:** text SafeRun prints from a project (file names, messages) now also has zero-width and tag characters replaced, as direction-changing characters already were.

## Known limits
- A PASS means the existing checks found nothing. It is not proof that the code is safe.
- `--install-deps` does not check the code inside packages. A malicious package with no known advisory and no look-alike name passes, and then runs inside the sandbox only (no network, resource limits).
- `hidden-characters` does not yet flag names that mix scripts (for example, a Cyrillic letter inside a Latin name), left-to-right and right-to-left marks, or variation selectors.
- Ubuntu/Linux is fully tested, including the Docker tests. On Windows and macOS the non-Docker tests pass in CI, but Docker Desktop integration has not been manually verified.

## Files
The wheel and sdist, with their SHA-256 hashes, are on [PyPI](https://pypi.org/project/saferun-cli/0.0.4/) and in the GitHub Release `v0.0.4`. The analyzer image is still `analyzer-v1.2.0`, signed and recorded in `ANALYZER_RELEASE`; check it with `saferun verify-images --signature`.
