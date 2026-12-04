#!/usr/bin/env python3
"""Clean-machine end-to-end test of the SafeRun user install path. Dev tooling; Python standard library only; Linux only.

What a new user does, on a machine with no SafeRun state, step by step, each with an expected exit code and expected JSON fields:
  build the wheel from the checked-out commit (or `--pypi VERSION`: install the published saferun-cli) -> fresh venv -> install
  -> `saferun status` (nothing ready yet) -> `saferun init --all` (cosign, signed analyzer by digest, python image, OSV data)
  -> `status` -> `doctor` -> `verify-images --signature` -> `scan` of generated sample projects -> `run` -> `cleanup` (list only).
Writes report.json, report.md and per-step logs to --out-dir. Exit 0 only if every step matched; 1 if a step did not; 64 usage or refusal;
70 internal error.

Isolation: a fresh venv and fresh HOME / XDG_* / TMPDIR in a temporary folder, so the analyzer lock, the cosign copy and the OSV data are
new and separate from any real installation; SAFERUN_*, PYTHON*, PIP_* and VIRTUAL_ENV variables are not passed on. Docker images live
in the shared Docker daemon. `init` tags the signed analyzer image as `saferun-analyzer:local`, which a real installation also uses, so the
script refuses to start when that tag exists, unless --shared-docker is given: it then records the tag's image ID first and, if the run
changed it, tags the old ID back at the end. It never deletes images, never passes --yes to `cleanup` and never touches the real data folder.

Sample projects are written as text at run time and only scanned; `saferun run` executes the two sample scripts inside SafeRun's sandbox.
Network use: pypi.org (build tools and the wheel's dependencies), Docker Hub, ghcr.io, Sigstore (TUF, Rekor), github.com (cosign), the OSV
data bucket. Nothing about any project is sent. Expectations match this checkout; an older published version can fail steps for
checks it does not have.
"""
from __future__ import annotations

import argparse
import json
import os
import platform
import re
import secrets
import shlex
import shutil
import string
import subprocess
import sys
import tarfile
import tempfile
import time
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

ROOT = Path(__file__).resolve().parents[2]
ANALYZER_TAG = "saferun-analyzer:local"
EXIT_OK, EXIT_FAILED, EXIT_USAGE, EXIT_INTERNAL = 0, 1, 64, 70
VERSION_RE = re.compile(r"[0-9][0-9A-Za-z.+!-]{0,40}")
DROP_ENV = ("SAFERUN_", "PYTHON", "PIP_", "VIRTUAL_ENV", "XDG_", "CONDA_")
ALL_CHECKS = ("workspace-sensitive-files", "python-syntax", "python-static-analysis", "dependency-vulnerabilities", "hardcoded-secrets",
              "hidden-characters", "suspicious-files")
# Printed by the sample scripts. The source only holds the two halves, so finding the whole marker in the output proves the script ran.
RAN, MUST_NOT_RUN = ("saferun-e2e-", "ran-ok"), ("saferun-e2e-", "must-not-run")
ELF_HEADER = b"\x7fELF\x02\x01\x01" + b"\x00" * 57


# ------------------------------------------------------------------------------------------------------------------ running commands
@dataclass
class Result:
    exit_code: int | None
    stdout: str
    stderr: str
    timed_out: bool = False
    duration_s: float = 0.0


def _text(v) -> str:
    return v.decode("utf-8", "replace") if isinstance(v, bytes) else (v or "")


def run_command(argv: list[str], *, env: dict, cwd: Path, timeout: float) -> Result:
    """argv only (no shell); stdin is /dev/null, so every SafeRun command sees no terminal."""
    t0 = time.monotonic()
    try:
        p = subprocess.run(argv, env=env, cwd=cwd, stdin=subprocess.DEVNULL, capture_output=True, text=True, encoding="utf-8",
                           errors="replace", timeout=timeout)
        return Result(p.returncode, p.stdout, p.stderr, False, time.monotonic() - t0)
    except subprocess.TimeoutExpired as e:
        return Result(None, _text(e.stdout), _text(e.stderr), True, time.monotonic() - t0)
    except OSError as e:
        return Result(None, "", f"{type(e).__name__}: {e}", False, time.monotonic() - t0)


Runner = Callable[..., Result]


def venv_command(path: Path) -> list[str]:
    """`python -m venv PATH`, or `virtualenv` when this Python has no ensurepip (Debian/Ubuntu without the python3-venv package)."""
    try:
        import ensurepip  # noqa: F401
    except ImportError:
        tool = shutil.which("virtualenv")
        if tool:
            return [tool, "-p", sys.executable, str(path)]
    return [sys.executable, "-m", "venv", str(path)]


# ------------------------------------------------------------------------------------------------------------------ samples
def fake_token() -> str:
    """An npm-format token made at run time (gitleaks rule npm-access-token), so no token-shaped text is stored in this file."""
    return "npm_" + "".join(secrets.choice(string.ascii_lowercase + string.digits) for _ in range(36))


def samples(token: str) -> dict[str, dict[str, str | bytes]]:
    rlo, lri, pdi = chr(0x202E), chr(0x2066), chr(0x2069)
    return {
        "clean": {"app.py": "def greet(name):\n    return f'hello {name}'\n\n\nprint(greet('world'))\n"},
        "code-finding": {"app.py": "user_input = input()\nprint(eval(user_input))\n"},
        "secret": {"app.py": "print('deploy')\n", "deploy.js": f'// fake token made for a SafeRun end-to-end test\nconst token = "{token}";\n'},
        "dependency": {"app.py": "import requests\n", "requirements.txt": "requests==2.19.1\n"},
        "hidden-character": {"access.py": f"access = 'user'\nif access != 'none{rlo} {lri}# admin{pdi} {lri}':\n    print('denied')\n"},
        "suspicious-file": {"app.py": "print('hello')\n", "logo.png": ELF_HEADER},
        "syntax-error": {"broken.py": "def f(:\n    pass\n"},
    }


def scripts() -> dict[str, str]:
    return {"hello.py": f"print({RAN[0]!r} + {RAN[1]!r})\n",
            "evil.py": f"print({MUST_NOT_RUN[0]!r} + {MUST_NOT_RUN[1]!r})\nprint(eval(input()))\n"}


def write_tree(root: Path, files: dict) -> Path:
    for name, content in files.items():
        p = root / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(content if isinstance(content, bytes) else content.encode("utf-8"))
    return root


# ------------------------------------------------------------------------------------------------------------------ expectations
def _json(r: Result):
    try:
        return json.loads(r.stdout)
    except (json.JSONDecodeError, ValueError):
        raise ValueError("the output is not JSON") from None


def _findings(d: dict) -> list[dict]:
    return [f for c in d.get("checks", []) for f in c.get("findings", [])]


def scan_check(verdict: str, *, complete: bool | None = None, finding: tuple[str, str, str | None] | None = None,
               all_checks: bool = False) -> Callable[[Result], list[str]]:
    """Expected verdict, optional `complete`, and optionally one finding: (check name, rule id prefix, severity or None)."""
    def check(r: Result) -> list[str]:
        d, out = _json(r), []
        if d.get("schema_version") != 1:
            out.append(f"schema_version {d.get('schema_version')!r}, expected 1")
        if d.get("verdict") != verdict:
            out.append(f"verdict {d.get('verdict')!r}, expected {verdict!r}")
        if complete is not None and d.get("complete") is not complete:
            out.append(f"complete {d.get('complete')!r}, expected {complete!r}")
        if all_checks and [c.get("name") for c in d.get("checks", [])] != list(ALL_CHECKS):
            out.append(f"checks {[c.get('name') for c in d.get('checks', [])]}, expected {list(ALL_CHECKS)}")
        if finding:
            name, prefix, sev = finding
            hits = [f for f in _findings(d) if f.get("check") == name and str(f.get("rule_id", "")).startswith(prefix)
                    and (sev is None or f.get("severity") == sev)]
            if not hits:
                out.append(f"no {sev or 'any-severity'} finding {prefix}* from {name}")
        return out
    return check


def dependency_check(package: str) -> Callable[[Result], list[str]]:
    def check(r: Result) -> list[str]:
        d = _json(r)
        dep = next((c for c in d.get("checks", []) if c.get("name") == "dependency-vulnerabilities"), {})
        out = [] if dep.get("status") == "findings" else [f"dependency-vulnerabilities is {dep.get('status')!r}, expected 'findings'"]
        if not any((f.get("package") or {}).get("name") == package for f in dep.get("findings", [])):
            out.append(f"no finding for the package {package}")
        return out
    return check


# sample name, expected exit codes, check of the JSON report. Also used by tests/test_e2e_clean_machine.py against the installed scanner.
SCANS: list[tuple[str, tuple[int, ...], Callable[[Result], list[str]]]] = [
    ("clean", (0,), scan_check("PASS", complete=True, all_checks=True)),
    ("code-finding", (1,), scan_check("FAIL", finding=("python-static-analysis", "saferun.python.dynamic-code-execution", "high"))),
    ("secret", (1,), scan_check("FAIL", finding=("hardcoded-secrets", "secrets.npm-access-token", "high"))),
    ("dependency", (1, 2), dependency_check("requests")),
    ("hidden-character", (1,), scan_check("FAIL", finding=("hidden-characters", "hidden-characters.bidi-control", "high"))),
    ("suspicious-file", (2,), scan_check("WARNING", complete=True, finding=("suspicious-files", "suspicious-files.extension-mismatch", "medium"))),
    ("syntax-error", (2,), scan_check("WARNING", finding=("python-syntax", "python.syntax-error", "medium"))),
]


def ran_check(r: Result) -> list[str]:
    return [] if "".join(RAN) in r.stdout else ["the script's output is missing: it did not run"]


def refused_check(r: Result) -> list[str]:
    out = ["the script ran although the scan found a high-severity problem"] if "".join(MUST_NOT_RUN) in r.stdout + r.stderr else []
    return out + ([] if "NOT run" in r.stderr else ["no 'NOT run' message on stderr"])


def status_check(ready: bool) -> Callable[[Result], list[str]]:
    def check(r: Result) -> list[str]:
        comps = {c.get("component"): c.get("state") for c in _json(r).get("components", [])}
        if ready:
            return [f"{k} is {v!r}, expected 'ready'" for k, v in comps.items() if v != "ready"] or ([] if comps else ["no components listed"])
        return [f"{k} is already ready on a clean machine" for k in ("analyzer", "osv-db") if comps.get(k) == "ready"]
    return check


def doctor_check(r: Result) -> list[str]:
    return [f"doctor FAIL: {c.get('name')}: {c.get('detail')}" for c in _json(r).get("checks", []) if c.get("level") == "FAIL"]


def signature_check(r: Result) -> list[str]:
    d = _json(r)
    return ([] if d.get("ok") is True else ["verify-images ok is not true"]) + \
           ([] if (d.get("signature") or {}).get("ok") is True else ["the cosign signature was not verified"])


# ------------------------------------------------------------------------------------------------------------------ the run
@dataclass
class Outcome:
    name: str
    command: str
    expected: str
    status: str = "not run"          # ok | failed | not run
    exit_code: int | None = None
    problems: list[str] = field(default_factory=list)
    duration_s: float = 0.0
    timed_out: bool = False


def clean_env(environ: dict, tmp: Path, venv: Path) -> dict:
    env = {k: v for k, v in environ.items() if not k.startswith(DROP_ENV)}
    home = tmp / "home"
    env.update(HOME=str(home), XDG_DATA_HOME=str(home / "data"), XDG_CACHE_HOME=str(home / "cache"), XDG_CONFIG_HOME=str(home / "config"),
               XDG_STATE_HOME=str(home / "state"), TMPDIR=str(tmp / "tmp"), NO_COLOR="1", LC_ALL="C.UTF-8",
               PATH=os.pathsep.join([str(venv / "bin"), environ.get("PATH", os.defpath)]))
    if "DOCKER_CONFIG" not in environ:      # keep the user's Docker contexts working although HOME changed (pulls stay anonymous)
        real = Path(environ.get("HOME", "~")).expanduser() / ".docker"
        if real.is_dir():
            env["DOCKER_CONFIG"] = str(real)
    return env


class EndToEnd:
    def __init__(self, *, tmp: Path, out_dir: Path, pypi: str | None, shared_docker: bool, runner: Runner = run_command,
                 environ: dict | None = None, root: Path = ROOT):
        self.tmp, self.out_dir, self.pypi, self.shared_docker, self.runner, self.root = tmp, out_dir, pypi, shared_docker, runner, root
        self.venv = tmp / "venv"
        self.work = tmp / "work"
        self.env = clean_env(dict(os.environ if environ is None else environ), tmp, self.venv)
        self.token = fake_token()
        self.outcomes: list[Outcome] = []
        self.stopped = False
        self.notes: list[str] = []
        self.doctor_warnings: list[str] = []
        self.tag = {"before": None, "after": None, "restored": False}
        self.source: dict = {"kind": "pypi" if pypi else "wheel", "version": pypi or ""}

    # -- helpers
    def _show(self, argv: list[str]) -> str:
        return shlex.join(argv).replace(str(self.tmp), "$TMP").replace(str(self.root), "$REPO")

    def _log(self, n: int, name: str, r: Result) -> None:
        logs = self.out_dir / "logs"
        logs.mkdir(parents=True, exist_ok=True)
        safe = re.sub(r"[^A-Za-z0-9_.-]", "_", name)
        for kind, text in (("stdout", r.stdout), ("stderr", r.stderr)):
            (logs / f"{n:02d}-{safe}.{kind}.txt").write_text(text.replace(self.token, "<fake-token>"), encoding="utf-8")

    def step(self, name: str, argv: list[str], *, expect=(0,), timeout: float = 600, check=None, required: bool = False,
             cwd: Path | None = None) -> Result | None:
        o = Outcome(name, self._show(argv), " or ".join(map(str, expect)))
        self.outcomes.append(o)
        if self.stopped:
            return None
        print(f"[e2e] {name}: {o.command}", flush=True)
        r = self.runner(argv, env=self.env, cwd=cwd or self.work, timeout=timeout)
        o.exit_code, o.duration_s, o.timed_out = r.exit_code, round(r.duration_s, 1), r.timed_out
        if r.timed_out:
            o.problems.append(f"timed out after {timeout:g} s")
        elif r.exit_code not in expect:
            o.problems.append(f"exit code {r.exit_code}, expected {o.expected}" + (f": {r.stderr.strip()[-300:]}" if r.stderr.strip() else ""))
        if check is not None and not r.timed_out:
            try:
                o.problems += check(r)
            except Exception as e:  # noqa: BLE001 - an unexpected output shape is a failed step, never a crash
                o.problems.append(f"output not as expected: {e}")
        if self.token in r.stdout or self.token in r.stderr:
            o.problems.append("the fake token appeared in the output (SafeRun must never print a secret)")
        o.problems = [p.replace(self.token, "<fake-token>") for p in o.problems]
        o.status = "failed" if o.problems else "ok"
        self._log(len(self.outcomes), name, r)
        print(f"[e2e]   -> {o.status}" + (f": {'; '.join(o.problems)}" if o.problems else ""), flush=True)
        if o.problems and required:
            self.stopped = True
        return r

    def _tag_id(self) -> str | None:
        r = self.runner(["docker", "image", "inspect", "--format", "{{.Id}}", ANALYZER_TAG], env=self.env, cwd=self.tmp, timeout=60)
        out = r.stdout.strip()
        return out if r.exit_code == 0 and out.startswith("sha256:") else None

    # -- phases
    def prepare(self) -> None:
        for d in (self.work, self.tmp / "tmp", self.tmp / "home"):
            d.mkdir(parents=True, exist_ok=True)
        for name, files in samples(self.token).items():
            write_tree(self.work / name, files)
        write_tree(self.work / "scripts", scripts())

    def install(self) -> None:
        py = str(self.venv / "bin" / "python")
        if self.pypi:
            self.step("create a fresh virtual environment", venv_command(self.venv), required=True)
            self.step("install the published package", [py, "-m", "pip", "install", "--no-input", f"saferun-cli=={self.pypi}"],
                      timeout=900, required=True)
        else:
            src, dist, bvenv = self.tmp / "src", self.tmp / "dist", self.tmp / "build-venv"
            head = self.runner(["git", "-C", str(self.root), "rev-parse", "HEAD"], env=self.env, cwd=self.tmp, timeout=60)
            dirty = self.runner(["git", "-C", str(self.root), "status", "--porcelain"], env=self.env, cwd=self.tmp, timeout=60)
            self.source["commit"] = head.stdout.strip() if head.exit_code == 0 else "unknown"
            self.source["tree_dirty"] = bool(dirty.stdout.strip()) if dirty.exit_code == 0 else None
            if self.source["tree_dirty"]:
                self.notes.append("the working tree had uncommitted changes; the wheel was built from the commit only (git archive HEAD)")
            r = self.step("export the committed source", ["git", "-C", str(self.root), "archive", "--format=tar", "-o", str(self.tmp / "src.tar"),
                                                          "HEAD"], timeout=300, required=True)
            if r is not None and not self.stopped:
                with tarfile.open(self.tmp / "src.tar") as t:
                    t.extractall(src, filter="data")
            self.step("create a build environment", venv_command(bvenv), required=True)
            self.step("install the build tool", [str(bvenv / "bin" / "python"), "-m", "pip", "install", "--no-input", "build>=1.2"],
                      timeout=600, required=True)
            self.step("build the wheel", [str(bvenv / "bin" / "python"), "-m", "build", "--wheel", "--outdir", str(dist), str(src)],
                      timeout=900, required=True)
            wheels = sorted(dist.glob("saferun_cli-*.whl")) if dist.is_dir() else []
            if not self.stopped and len(wheels) != 1:
                self.outcomes[-1].status, self.stopped = "failed", True
                self.outcomes[-1].problems.append(f"expected one saferun_cli wheel, found {len(wheels)}")
            if wheels:
                self.source["version"] = wheels[0].name.split("-")[1]
            self.step("create a fresh virtual environment", venv_command(self.venv), required=True)
            self.step("install the wheel", [py, "-m", "pip", "install", "--no-input", str(wheels[0]) if wheels else "<no wheel>"],
                      timeout=900, required=True)
        want = self.source["version"]
        self.step("saferun --version", ["saferun", "--version"], required=True,
                  check=lambda r: [] if r.stdout.split() == ["saferun", want] else [f"version output {r.stdout.strip()!r}, expected 'saferun {want}'"])
        venv = str(self.venv.resolve())
        self.step("the installed package is the one under test", [py, "-I", "-c", "import saferun; print(saferun.__file__)"], required=True,
                  check=lambda r: [] if str(Path(r.stdout.strip()).resolve()).startswith(venv) else [f"saferun imported from {r.stdout.strip()!r}"])

    def setup(self) -> None:
        self.step("status before setup (clean state)", ["saferun", "status", "--format", "json"], expect=(1,), check=status_check(False))
        self.step("saferun init --all", ["saferun", "init", "--all"], timeout=2700, required=True)
        self.step("status after setup", ["saferun", "status", "--format", "json"], check=status_check(True))
        r = self.step("doctor", ["saferun", "doctor", "--format", "json"], check=doctor_check)
        if r is not None:
            try:
                self.doctor_warnings = [f"{c.get('name')}: {c.get('detail')}" for c in _json(r).get("checks", []) if c.get("level") == "WARNING"]
            except ValueError:
                pass
        self.step("verify-images --signature", ["saferun", "verify-images", "--signature", "--format", "json"], timeout=900, check=signature_check)

    def use(self) -> None:
        for name, expect, check in SCANS:
            self.step(f"scan: {name}", ["saferun", "scan", str(self.work / name), "--format", "json"], expect=expect, check=check, timeout=900)
        sdir = self.work / "scripts"
        self.step("run: clean script runs in the sandbox", ["saferun", "run", str(sdir / "hello.py")], check=ran_check, timeout=900)
        self.step("run: dangerous script is refused", ["saferun", "run", str(sdir / "evil.py")], expect=(1,), check=refused_check, timeout=900)
        self.step("cleanup (list only, no --yes)", ["saferun", "cleanup"])

    def run(self) -> int:
        self.tag["before"] = self._tag_id()
        if self.tag["before"] and not self.shared_docker:
            print(f"refusing: the Docker tag {ANALYZER_TAG} already exists (image {self.tag['before'][:19]}...), probably from a real SafeRun "
                  "installation. This test would re-point it. Run it on a clean machine (the clean-machine workflow), or pass --shared-docker: "
                  "the tag is then restored to this image at the end.", file=sys.stderr)
            return EXIT_USAGE
        started = datetime.now(timezone.utc)
        t0 = time.monotonic()
        try:
            self.prepare()
            self.step("Docker is usable", ["docker", "version", "--format", "{{.Server.Version}}"], timeout=120, required=True)
            self.install()
            self.setup()
            self.use()
        finally:
            self._restore_tag()
            self.write_report(started, time.monotonic() - t0)
        return EXIT_OK if self.passed else EXIT_FAILED

    def _restore_tag(self) -> None:
        before = self.tag["before"]
        after = self.tag["after"] = self._tag_id()
        if before and after != before:
            r = self.runner(["docker", "tag", before, ANALYZER_TAG], env=self.env, cwd=self.tmp, timeout=60)
            self.tag["restored"] = r.exit_code == 0 and self._tag_id() == before
            self.notes.append(f"{ANALYZER_TAG} was re-pointed by the run and " +
                              ("restored to the image it named before" if self.tag["restored"] else
                               f"could NOT be restored: run `docker tag {before} {ANALYZER_TAG}` yourself"))
        elif not before and after:
            self.notes.append(f"the run left the analyzer image tagged {ANALYZER_TAG} and the python image in Docker; remove them with "
                              "`docker rmi` if they are not wanted")

    @property
    def passed(self) -> bool:
        before, after = self.tag["before"], self.tag["after"]
        tag_ok = not before or after == before or self.tag["restored"]      # a real installation's tag is left as it was
        return bool(self.outcomes) and all(o.status == "ok" for o in self.outcomes) and tag_ok

    # -- report
    def environment(self) -> dict:
        r = self.runner(["docker", "version", "--format", "{{.Server.Version}}"], env=self.env, cwd=self.tmp, timeout=60)
        return {"os": platform.platform(), "machine": platform.machine(), "python": platform.python_version(),
                "docker_server": r.stdout.strip() if r.exit_code == 0 else "unavailable",
                "venv_tool": "virtualenv" if venv_command(self.tmp)[1:2] == ["-p"] else "venv"}

    def write_report(self, started: datetime, duration: float) -> None:
        self.out_dir.mkdir(parents=True, exist_ok=True)
        doc = {"schema_version": 1, "result": "PASS" if self.passed else "FAIL", "started_at": started.isoformat(timespec="seconds"),
               "duration_s": round(duration, 1), "mode": "shared-docker" if self.tag["before"] else "fresh-docker",
               "source": self.source, "environment": self.environment(), "analyzer_tag": self.tag, "doctor_warnings": self.doctor_warnings,
               "notes": self.notes, "steps": [asdict(o) for o in self.outcomes]}
        (self.out_dir / "report.json").write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
        (self.out_dir / "report.md").write_text(render_markdown(doc), encoding="utf-8")


def render_markdown(doc: dict) -> str:
    src = doc["source"]
    what = f"wheel built from commit `{src.get('commit', '?')[:12]}`" if src["kind"] == "wheel" else f"`saferun-cli=={src['version']}` from PyPI"
    env = doc["environment"]
    out = [f"# SafeRun clean-machine end-to-end test: {doc['result']}", "",
           f"- Started {doc['started_at']}, took {doc['duration_s']:.0f} s; mode: {doc['mode']}",
           f"- Installed: {what} (version {src.get('version') or '?'})",
           f"- Machine: {env['os']} ({env['machine']}), Python {env['python']}, Docker {env['docker_server']}, venvs made with "
           f"{env.get('venv_tool', 'venv')}", "",
           "| # | Step | Expected exit | Exit | Result | Seconds |", "|---|---|---|---|---|---|"]
    for i, s in enumerate(doc["steps"], 1):
        out.append(f"| {i} | {s['name']} | {s['expected']} | {s['exit_code'] if s['exit_code'] is not None else '-'} | {s['status']} | "
                   f"{s['duration_s']:.1f} |")
    problems = [(s["name"], p) for s in doc["steps"] for p in s["problems"]]
    if problems:
        out += ["", "## Problems", ""] + [f"- **{n}:** {p}" for n, p in problems]
    if doc["doctor_warnings"]:
        out += ["", "## doctor warnings (recorded, not failures)", ""] + [f"- {w}" for w in doc["doctor_warnings"]]
    if doc["notes"]:
        out += ["", "## Notes", ""] + [f"- {n}" for n in doc["notes"]]
    out += ["", "Not covered: Windows and macOS (Docker Desktop; see docs/platform-test-checklist.md), ARM64. A passing run shows that "
                "installing and using SafeRun works on this machine; it is not a security evaluation."]
    return "\n".join(out) + "\n"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Clean-machine end-to-end test of the SafeRun install path (Linux, needs Docker and network).")
    ap.add_argument("--pypi", metavar="VERSION", help="install saferun-cli==VERSION from PyPI instead of building the wheel from this commit")
    ap.add_argument("--shared-docker", action="store_true",
                    help=f"run although {ANALYZER_TAG} already exists (a real installation); the tag is restored at the end")
    ap.add_argument("--out-dir", default="e2e-report", help="where report.json, report.md and logs/ are written (default: e2e-report)")
    ap.add_argument("--keep", action="store_true", help="keep the temporary folder (venv, data, samples) for inspection")
    try:
        args = ap.parse_args(argv)
    except SystemExit as e:                     # --help -> 0; a usage error -> 64, as documented (argparse would exit 2)
        return EXIT_OK if e.code in (0, None) else EXIT_USAGE
    if platform.system() != "Linux":
        print("this test supports Linux only (macOS and Windows: docs/platform-test-checklist.md)", file=sys.stderr)
        return EXIT_USAGE
    if args.pypi is not None and not VERSION_RE.fullmatch(args.pypi):
        print(f"--pypi: not a version number: {args.pypi!r}", file=sys.stderr)
        return EXIT_USAGE
    tmp = Path(tempfile.mkdtemp(prefix="saferun-e2e-"))
    try:
        e2e = EndToEnd(tmp=tmp, out_dir=Path(args.out_dir).resolve(), pypi=args.pypi, shared_docker=args.shared_docker)
        code = e2e.run()
        if code != EXIT_USAGE:
            print(f"[e2e] result: {'PASS' if code == EXIT_OK else 'FAIL'}; report: {Path(args.out_dir).resolve() / 'report.md'}")
        return code
    except Exception as e:  # noqa: BLE001
        print(f"[e2e] internal error: {type(e).__name__}: {e}", file=sys.stderr)
        return EXIT_INTERNAL
    finally:
        if args.keep:
            print(f"[e2e] kept: {tmp}")
        else:
            shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
