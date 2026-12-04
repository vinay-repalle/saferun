"""`saferun run SCRIPT [ARGS...]`: scan a Python script, and only if the scan allows it, run it INSIDE the existing hardened sandbox.

The script never runs on the host. The scan is the normal `validate_project` (syntax, Semgrep, dependencies); the run is the normal
`run_sandboxed` (pinned python image, no network, read-only root and project, non-root, no capabilities, resource limits, output cap and
secret redaction). By default only the script itself is staged and scanned (a copy in a private temporary directory); `--project-dir`
stages a whole directory that contains it. A passing scan is NOT a proof of safety: it only means the checks found nothing they know about.

`saferun run -` reads the script from standard input (e.g. `curl -fsSL URL | saferun run -`): all of it is read first (at most
MAX_SCRIPT_BYTES), written as `stdin.py` into the private temporary directory, and that one copy is scanned and run, so the bytes scanned
are the bytes run. Refused (exit 64, nothing scanned or run): standard input is a terminal, missing or empty, larger than the limit, or
`--project-dir` is given. Its size and SHA-256 are printed on stderr. The script's own standard input inside the sandbox is empty, as for
every run. A download that broke off midway arrives as a shorter script: SafeRun cannot tell, it scans and runs what it received.

`--install-deps` (ONLINE, opt-in; see deps.py): after the scan allowed the script, the packages it declares (inline `# /// script`
metadata, `--with`, `--requirements FILE`) are installed on the host with pip, wheels only, into a private folder; every installed
name==version is checked with the offline OSV data and the requested names with the offline look-alike check; the same FAIL/WARNING rules
and --allow-warnings limits apply to that report. Only then the folder is mounted read-only at /deps and the script runs through a fixed
starter that adds it like site-packages. Installation or check impossible -> exit 70, the script is not run.

Refusal (script not run): FAIL -> exit 1; WARNING -> exit 2. --allow-warnings only accepts a WARNING that comes from a COMPLETE scan whose
findings are all below high severity; an incomplete, errored, timed-out, skipped or unavailable check, or any high/critical finding, is never overridden.
Other exit codes: 0 the script ran and exited 0; 3 it ran and exited non-zero / timed out / was killed; 64 usage; 70 could not be scanned or sandboxed.
"""
from __future__ import annotations

import hashlib
import os
import re
import shutil
import stat
import tempfile
from dataclasses import dataclass
from pathlib import Path

from . import deps
from .engine import ValidationOptions, Verdict, validate_project
from .engine.model import CheckStatus, Severity
from .sandbox import SandboxError, SandboxLimits, run_sandboxed
from .sandbox.profiles import PYTHON

EXIT_PASS, EXIT_FAIL, EXIT_WARNING, EXIT_SCRIPT_FAILED, EXIT_USAGE, EXIT_FATAL = 0, 1, 2, 3, 64, 70
MAX_SCRIPT_BYTES = 5 * 1024 * 1024
STDIN_ARG, STDIN_NAME, STDIN_LABEL = "-", "stdin.py", "<stdin>"
_CHUNK = 64 * 1024


_COMPLETED = frozenset({CheckStatus.PASSED, CheckStatus.FINDINGS, CheckStatus.NOT_APPLICABLE})
_SERIOUS = frozenset({Severity.CRITICAL, Severity.HIGH})


def warning_blockers(report) -> list[str]:
    """Reasons a WARNING can NOT be overridden by --allow-warnings (empty list: it may be). Fail closed."""
    out = []
    if not report.complete:
        out.append("the scan is incomplete")
    out += [f"check {c.name} did not complete ({c.status.value})" for c in report.checks if c.status not in _COMPLETED]
    out += [f"{f.severity.value} finding {f.rule_id}" for f in report.findings if f.severity in _SERIOUS]
    return out


# The script's output is untrusted text: terminal escape sequences in it could clear the screen, rewrite earlier lines or fake SafeRun's own
# messages. Everything except newline and tab that is a control, escape, C1 or bidi-override character is replaced before it reaches the terminal.
_UNSAFE_OUTPUT = re.compile("[\x00-\x08\x0b-\x1f\x7f-\x9f\u200e\u200f\u202a-\u202e\u2066-\u2069]")


def safe_output(text: str) -> str:
    return _UNSAFE_OUTPUT.sub("?", text.replace("\r\n", "\n"))


class RunUsageError(ValueError):
    pass


@dataclass
class Staged:
    root: Path          # directory handed to scan and sandbox
    rel_script: str     # script path relative to root, posix


def stage(script: Path, project_dir: Path | None, tmp_root: Path) -> Staged:
    """Describe what will be scanned and run. Raises RunUsageError."""
    try:
        st = os.lstat(script)
    except OSError:
        raise RunUsageError(f"script does not exist: {script}") from None
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise RunUsageError(f"not a regular file (symlinks are refused): {script}")
    if script.suffix != ".py":
        raise RunUsageError("only Python scripts (.py) can be run")
    if st.st_size > MAX_SCRIPT_BYTES:
        raise RunUsageError(f"script is larger than {MAX_SCRIPT_BYTES} bytes")
    if project_dir is not None:
        root = project_dir.resolve()
        if not root.is_dir():
            raise RunUsageError(f"not a directory: {project_dir}")
        try:
            rel = script.resolve().relative_to(root)
        except ValueError:
            raise RunUsageError("the script must be inside --project-dir") from None
        return Staged(root, rel.as_posix())
    root = tmp_root / "project"
    root.mkdir(mode=0o755)
    os.chmod(root, 0o755)                        # the sandbox user is "other": it must be able to read what it is given
    dest = root / script.name
    shutil.copyfile(script, dest)
    os.chmod(dest, 0o644)
    return Staged(root, script.name)


def _is_terminal(stream) -> bool:
    try:
        return bool(stream.isatty())
    except (AttributeError, OSError, ValueError):
        return False


def read_script(stream, limit: int = MAX_SCRIPT_BYTES) -> bytes:
    """The whole script from a binary stream (standard input). Raises RunUsageError; never reads more than limit + 1 bytes."""
    if stream is None:
        raise RunUsageError("no standard input to read the script from")
    if _is_terminal(stream):
        raise RunUsageError("standard input is a terminal: pipe a script into it, e.g. curl -fsSL URL | saferun run -")
    chunks, total = [], 0
    while total <= limit:
        try:
            b = stream.read(min(_CHUNK, limit + 1 - total))
        except OSError as e:
            raise RunUsageError(f"could not read standard input: {e}") from None
        if not b:
            break
        if not isinstance(b, bytes):
            raise RunUsageError("standard input is not a byte stream")
        chunks.append(b)
        total += len(b)
    if total > limit:
        raise RunUsageError(f"the script on standard input is larger than {limit} bytes")
    if total == 0:
        raise RunUsageError("no script received on standard input (it was empty)")
    return b"".join(chunks)


def stage_bytes(data: bytes, tmp_root: Path) -> Staged:
    """Write a script read from standard input into a fresh private project directory as stdin.py."""
    root = tmp_root / "project"
    root.mkdir(mode=0o755)
    os.chmod(root, 0o755)                        # the sandbox user is "other": it must be able to read what it is given
    dest = root / STDIN_NAME
    fd = os.open(dest, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o644)
    with os.fdopen(fd, "wb") as fh:
        fh.write(data)
    os.chmod(dest, 0o644)
    return Staged(root, STDIN_NAME)


@dataclass(frozen=True)
class DepsBackend:
    """The three dependency steps; replaced in tests."""
    tags: object = deps.sandbox_tags
    install: object = deps.install
    check: object = deps.check_installed


def _warning_refusal(report, allow_warnings: bool) -> list[str]:
    return warning_blockers(report) if allow_warnings else ["--allow-warnings was not given"]


def _prepare_deps(reqs: list[str], tmp: Path, *, allow_warnings: bool, out, err, render_deps, backend: DepsBackend
                  ) -> tuple[int | None, Path | None]:
    """Install and check the requested packages. Returns (exit code, None) when the script must not run, else (None, folder)."""
    err.write(f"saferun: --install-deps: installing {len(reqs)} requested package(s) and what they depend on from PyPI, wheels only "
              f"(no package code runs on this machine): {', '.join(reqs)}\n")
    try:
        tags = backend.tags(tmp)
        target, installed = backend.install(reqs, tags, tmp)
        report = backend.check(installed, reqs, tmp)
    except (deps.DepsError, SandboxError) as e:
        err.write(f"saferun: the packages could not be installed or checked, so the script was NOT run: {e}\n")
        return EXIT_FATAL, None
    except Exception as e:  # noqa: BLE001 - never run anything after an unexpected failure
        err.write(f"saferun: internal error while installing or checking the packages, so the script was NOT run: {type(e).__name__}: {e}\n")
        return EXIT_FATAL, None
    err.write(f"saferun: installed {len(installed)} package(s): " + ", ".join(f"{i.name}=={i.version}" for i in installed) + "\n")
    if render_deps:
        out.write(render_deps(report))
    if report.verdict is Verdict.FAIL:
        err.write("saferun: the installed packages have high-severity problems: the script was NOT run.\n")
        return EXIT_FAIL, None
    if report.verdict is not Verdict.PASS:
        blockers = _warning_refusal(report, allow_warnings)
        if blockers:
            err.write("saferun: the verdict for the installed packages is WARNING: the script was NOT run (" + "; ".join(blockers[:5]) + "); "
                      "--allow-warnings never overrides an incomplete check or a high/critical finding.\n")
            return EXIT_WARNING, None
    return None, target


def run_script(script: str, script_args: list[str], *, project_dir: str | None = None, timeout_s: float = 30.0,
               allow_warnings: bool = False, out, err, render=None, scan=validate_project, sandbox=run_sandboxed, stdin=None,
               install_deps: bool = False, with_reqs=(), requirements_file: str | None = None, render_deps=None,
               deps_backend: DepsBackend | None = None) -> int:
    """Returns the process exit code. `scan`, `sandbox` and `deps_backend` are injectable for tests. `stdin` (a binary stream) is read
    only for script "-". `install_deps` (with `with_reqs`, `requirements_file`) installs and checks the declared packages first."""
    with tempfile.TemporaryDirectory(prefix="saferun-run-") as tmp:
        reqs: list[str] = []
        try:
            if (with_reqs or requirements_file) and not install_deps:
                raise RunUsageError("--with and --requirements need --install-deps")
            if script == STDIN_ARG:
                if project_dir:
                    raise RunUsageError("--project-dir cannot be used with - (a script read from standard input has no project directory)")
                data = read_script(stdin)
                staged = stage_bytes(data, Path(tmp))
                err.write(f"saferun: read {len(data)} bytes from standard input (SHA-256 {hashlib.sha256(data).hexdigest()}).\n")
            else:
                staged = stage(Path(script), Path(project_dir) if project_dir else None, Path(tmp))
            if install_deps:
                reqs = deps.collect((staged.root / staged.rel_script).read_bytes(), with_reqs, requirements_file)
        except (RunUsageError, deps.DepsUsageError) as e:
            err.write(f"saferun: {e}\n")
            return EXIT_USAGE
        try:
            report = scan(staged.root, ValidationOptions())
        except SandboxError as e:
            err.write(f"saferun: cannot scan, so the script was NOT run (no verdict): {e}\n")
            return EXIT_FATAL
        except Exception as e:  # noqa: BLE001 - never run anything after an unexpected scan failure
            err.write(f"saferun: internal error while scanning, so the script was NOT run: {type(e).__name__}: {e}\n")
            return EXIT_FATAL
        if render:
            out.write(render(report))
        if report.verdict is Verdict.FAIL:
            err.write("saferun: the scan found high-severity problems: the script was NOT run.\n")
            return EXIT_FAIL
        if report.verdict is not Verdict.PASS:
            blockers = _warning_refusal(report, allow_warnings)
            if blockers:
                err.write("saferun: the scan verdict is WARNING: the script was NOT run (" + "; ".join(blockers[:5]) + "). Fix the findings or the "
                          "missing setup (`saferun doctor`); --allow-warnings never overrides an incomplete check or a high/critical finding.\n")
                return EXIT_WARNING
        command = [PYTHON.interpreter, "-I", f"/workspace/{staged.rel_script}", *script_args]
        extra = {}
        if install_deps and not reqs:
            err.write("saferun: --install-deps: the script declares no packages and none were given; nothing was installed.\n")
        elif install_deps:
            code, target = _prepare_deps(reqs, Path(tmp), allow_warnings=allow_warnings, out=out, err=err, render_deps=render_deps,
                                         backend=deps_backend or DepsBackend())
            if code is not None:
                return code
            command = deps.starter_command(staged.rel_script, script_args)
            extra["readonly_mounts"] = ((target, deps.DEPS_MOUNT),)
        err.write("saferun: scan verdict " + report.verdict.value.upper() + ". A scan is not proof of safety; running inside the sandbox "
                  "(no network, read-only filesystem, non-root, resource limits" + (", packages read-only at /deps" if extra else "") + ").\n")
        try:
            res = sandbox(staged.root, command, limits=SandboxLimits(timeout_s=timeout_s), image=PYTHON.image, **extra)
        except SandboxError as e:
            err.write(f"saferun: the sandbox could not run the script: {e}\n")
            return EXIT_FATAL
    out.write(safe_output(res.stdout))
    if res.stderr:
        err.write(safe_output(res.stderr))
    if res.timed_out:
        err.write(f"saferun: the script was stopped after {timeout_s:g} s.\n")
    if res.oom_killed:
        err.write("saferun: the script was killed for exceeding the memory limit.\n")
    if res.output_truncated:
        err.write("saferun: output was truncated at the sandbox limit.\n")
    return EXIT_PASS if res.exit_code == 0 and not res.timed_out and not res.oom_killed else EXIT_SCRIPT_FAILED
