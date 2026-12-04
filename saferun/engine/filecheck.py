"""Shared parts of the checks that look at every file of the project (`hidden-characters`, `suspicious-files`).

Like `python-syntax`, each check runs ONE fixed driver with `python -I -c` inside the pinned python sandbox image (standard library only).
Nothing from the project is imported or executed and nothing from it is put on the command line. The driver walks the read-only copy at
/workspace, skipping the same folders as `python-syntax`, and prints JSON lines: one per file it has something to say about, then a
completion marker with the number of files it looked at. The host refuses output it does not fully understand (status `error`, never
clean) and checks that number against its own count of the same copy, so a driver that missed files cannot look like a clean result.
"""
from __future__ import annotations

import json
import time

from ..sandbox import SandboxError, SandboxLimits
from ..sandbox.profiles import PYTHON
from .context import CheckContext
from .model import CheckResult, CheckStatus, clean_text

SKIP_DIRS = (".git", ".venv", "node_modules", "site-packages", "venv")   # the folders the python-syntax driver skips
MAX_FILES = 20_000      # files per check; the workspace copy itself stops at 20 000 entries, so any project it accepts is fully covered
MAX_LISTED = 50         # per-file problems listed in `errors` (the count in `detail` is always complete)

WALK = r"""
import json, os
ROOT, MAX = '/workspace', %d
SKIP = set(%r)
files, truncated = [], False
for d, dirs, names in os.walk(ROOT):
    dirs[:] = sorted(x for x in dirs if x not in SKIP)
    for n in sorted(names):
        if len(files) >= MAX:
            truncated = True
        else:
            files.append(os.path.join(d, n))
def out(o):
    print(json.dumps(o), flush=True)
""" % (MAX_FILES, SKIP_DIRS)


def targets(files: list[str]) -> list[str]:
    """The files the driver walks: every file of the copy that is not inside a skipped folder."""
    return [f for f in files if not any(p in SKIP_DIRS for p in f.split("/")[:-1])]


def as_int(v, low: int = 0) -> int | None:
    return v if isinstance(v, int) and not isinstance(v, bool) and v >= low else None


def read_lines(text: str, expected: list[str]) -> tuple[list[dict], dict]:
    """(per-file objects, completion marker). ValueError on anything malformed, unknown files, repeats or a wrong file count."""
    known, seen, per_file, done = set(expected), set(), [], None
    for raw in text.splitlines():
        if not raw.strip():
            continue
        if done is not None:
            raise ValueError("driver output continues after its completion marker")
        try:
            o = json.loads(raw)
        except (json.JSONDecodeError, RecursionError):
            raise ValueError("driver output is not valid JSON lines") from None
        if not isinstance(o, dict):
            raise ValueError("driver output line is not an object")
        if o.get("done") is True:
            done = o
        elif isinstance(o.get("file"), str):
            if o["file"] not in known:
                raise ValueError("driver reported a file that was not in the project")
            if o["file"] in seen:
                raise ValueError("driver reported a file twice")
            seen.add(o["file"])
            per_file.append(o)
        else:
            raise ValueError("unrecognised driver output line")
    if done is None:
        raise ValueError("driver output ended before its completion marker")
    if as_int(done.get("count")) != min(len(expected), MAX_FILES) or done.get("truncated") is not (len(expected) > MAX_FILES):
        raise ValueError("driver file count does not match the project")
    return per_file, done


def run_driver(ctx: CheckContext, name: str, driver: str, tool: str, what: str) -> tuple[CheckResult, str | None]:
    """Run `driver` in the python sandbox image. Returns (result, stdout); stdout is None when the run failed and `result` says why."""
    try:
        ctx.image_available(PYTHON.image)
    except SandboxError as e:
        return CheckResult(name, CheckStatus.UNAVAILABLE, tool=f"{tool} ({PYTHON.label})",
                           detail=clean_text(f"sandbox or image unavailable: {e}")), None
    t0 = time.monotonic()
    res = CheckResult(name, CheckStatus.ERROR, tool=f"{tool} ({PYTHON.label}, sandboxed)")
    try:
        r = ctx.sandbox(ctx.project, ["python", "-I", "-c", driver],
                        SandboxLimits(timeout_s=ctx.timeout_s, max_output_bytes=ctx.max_output), image=PYTHON.image)
    except SandboxError as e:
        res.detail = clean_text(f"sandbox refused or failed to run: {e}")
        return res, None
    finally:
        res.duration_s = time.monotonic() - t0
    if r.timed_out:
        res.status, res.detail = CheckStatus.TIMEOUT, f"{what} exceeded {ctx.timeout_s:g}s and was killed"
        return res, None
    if r.oom_killed or r.output_truncated or r.exit_code != 0:
        res.detail = clean_text(f"sandboxed run failed (exit {r.exit_code}, oom={r.oom_killed}, "
                                f"truncated={r.output_truncated}): {r.stderr.strip()[-200:]}")
        return res, None
    return res, r.stdout


def finish(res: CheckResult, ctx: CheckContext, findings: list, problems: list[str], more: int, truncated: bool) -> CheckResult:
    """Fill in findings, caps and the final status (problems or a file-count cut make the check INCOMPLETE, never clean)."""
    res.findings = findings[: ctx.max_findings]
    res.truncated_findings = max(0, len(findings) - ctx.max_findings) + more
    if truncated:
        problems = problems + [f"more than {MAX_FILES} files; the rest were not checked"]
    res.errors = problems[:MAX_LISTED] + ([f"and {len(problems) - MAX_LISTED} more"] if len(problems) > MAX_LISTED else [])
    if problems:
        res.status, res.detail = CheckStatus.INCOMPLETE, clean_text(f"{len(problems)} problem(s): " + "; ".join(problems), 300)
    else:
        res.status = CheckStatus.FINDINGS if findings else CheckStatus.PASSED
    return res
