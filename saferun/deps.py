"""`saferun run --install-deps`: install a script's declared packages (wheels only) so the script can import them in the sandbox.

What is requested comes from three places, merged and de-duplicated: the script's inline metadata (the `# /// script` block of PEP 723,
key `dependencies`), `--with REQ` and `--requirements FILE` (a file the user names; never read from the project automatically). Only plain
requirements are accepted: a name, optional extras, optional version conditions. URLs, paths, `name @ ...` references, pip options,
environment markers and hashes are refused (a usage error), so nothing in a script can change where or how pip installs.

Installation runs `python -m pip install` from SafeRun's own environment ON THE HOST, because every SafeRun container runs without network:
  * `--only-binary=:all:`: wheels only, so no setup.py or build backend ever runs; `--no-compile`; nothing of the packages runs here;
  * `--isolated` (pip config files and PIP_* variables ignored), `--index-url https://pypi.org/simple`, `--no-cache-dir`, `--no-input`;
  * the sandbox image's own wheel tags (asked from the image in one short, network-less sandbox run) and `--target` a private folder;
  * `--report`: the exact list of what was installed, parsed strictly (names, versions, wheel URLs on PyPI's file host, SHA-256).
Only package names reach PyPI. Limits: MAX_DECLARED requested, MAX_PACKAGES installed, MAX_INSTALLED_BYTES, PIP_TIMEOUT_S.
The installed set is then checked (known vulnerabilities of every installed name==version with the offline OSV data; requested names
that look like popular packages) and, only if the caller's verdict rules allow it, mounted read-only at /deps for the script's run.
Not checked: the code inside the packages. Environment markers in package metadata are evaluated by pip for the host system.
"""
from __future__ import annotations

import json
import os
import re
import stat
import subprocess
import sys
import tomllib
from dataclasses import dataclass
from pathlib import Path

from . import pkgnames
from .engine.engine import ValidationOptions, validate_dependencies
from .engine.model import CheckResult, CheckStatus, Finding, Severity, ValidationReport, clean_text
from .sandbox import SandboxError, SandboxLimits, run_sandboxed
from .sandbox.profiles import PYTHON

MAX_DECLARED = 50
MAX_PACKAGES = 200
MAX_INSTALLED_BYTES = 1024 ** 3
PIP_TIMEOUT_S = 600.0
MIN_PIP = (23, 0)
MAX_REQ_FILE_BYTES = 1024 * 1024
MAX_REQ_LEN = 200
INDEX_URL = "https://pypi.org/simple"
PYPI_FILES = "https://files.pythonhosted.org/packages/"
DEPS_MOUNT = "/deps"
NAMES_CHECK = "requested-package-names"
# -E: no PYTHON* variables; -P: the current folder is not put on sys.path (a stray pip.py could not be imported instead of pip)
PIP = (sys.executable, "-E", "-P", "-m", "pip")

_NAME = r"[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?"
_SPEC = r"(?:==|!=|~=|<=|>=|<|>)[A-Za-z0-9.*+!_-]+"
_REQ_RE = re.compile(rf"(?P<name>{_NAME})(?P<extras>\[{_NAME}(?:,{_NAME})*\])?(?P<spec>{_SPEC}(?:,{_SPEC})*)?")
# the same with blanks allowed only between the parts (never inside a name or a version: "pkg==1.0 other" stays refused)
_B = r"[ \t]*"
_SPEC_B = rf"(?:==|!=|~=|<=|>=|<|>){_B}[A-Za-z0-9.*+!_-]+"
_REQ_B_RE = re.compile(rf"{_B}{_NAME}{_B}(?:\[{_B}{_NAME}{_B}(?:,{_B}{_NAME}{_B})*\])?{_B}(?:{_SPEC_B}{_B}(?:,{_B}{_SPEC_B}{_B})*)?")
_NAME_RE = re.compile(_NAME)
_VERSION_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9.+!_-]{0,99}")
_SHA256_RE = re.compile(r"[0-9a-f]{64}")
_TAG_RE = re.compile(r"[a-z0-9_]{1,64}")
_PYVER_RE = re.compile(r"3\.[0-9]{1,2}")
_PIP_VERSION_RE = re.compile(r"pip (\d+)\.(\d+)")
# PEP 723 reference expression; a script with more than one `script` block is an error
_METADATA_RE = re.compile(r"(?m)^# /// (?P<type>[a-zA-Z0-9-]+)$\s(?P<content>(^#(| .*)$\s)+)^# ///$")

# Asks the sandbox image which wheels it can load. Prints one JSON line; the host validates every value.
TAGS_DRIVER = """\
import json, sys
from pip._vendor.packaging import tags
seen_p, seen_a = [], []
for t in tags.sys_tags():
    if t.platform != "any" and t.platform not in seen_p:
        seen_p.append(t.platform)
    if t.abi not in seen_a:
        seen_a.append(t.abi)
print(json.dumps({"python": "%d.%d" % sys.version_info[:2], "implementation": tags.interpreter_name(), "abis": seen_a, "platforms": seen_p}))
"""

# Runs the script with the installed packages: /deps is added like site-packages (after the standard library, .pth files processed),
# then the script runs as __main__ with its own arguments. Fixed text; the script path and arguments arrive in argv.
STARTER = """\
import runpy, site, sys
site.addsitedir("/deps")
sys.argv = sys.argv[1:]
runpy.run_path(sys.argv[0], run_name="__main__")
"""


class DepsUsageError(ValueError):
    """A requested package or a requirements file that is not accepted (exit 64)."""


class DepsError(Exception):
    """The packages could not be installed or checked (exit 70); the script is not run."""


@dataclass(frozen=True)
class Tags:
    python: str                 # "3.12"
    implementation: str         # "cp"
    abis: tuple[str, ...]
    platforms: tuple[str, ...]


@dataclass(frozen=True)
class Installed:
    name: str
    version: str
    sha256: str
    url: str
    requested: bool


# ------------------------------------------------------------------------------------------------ what is requested

def parse_requirement(text, where: str) -> str:
    """A requirement in the accepted form, without spaces; raises DepsUsageError naming `where` otherwise."""
    if not isinstance(text, str):
        raise DepsUsageError(f"{where}: a requirement must be text")
    s = re.sub(r"[ \t]+", "", text)
    if not s or len(text) > MAX_REQ_LEN or not _REQ_B_RE.fullmatch(text) or not _REQ_RE.fullmatch(s):
        raise DepsUsageError(f"{where}: not accepted: {clean_text(text, 100)!r} (only a package name, optional [extras] and version "
                             "conditions such as ==1.2 or >=1,<2; no URLs, paths, '@' references, pip options, markers or hashes)")
    return s


def requirement_name(req: str) -> str:
    return pkgnames.normalize(_REQ_RE.fullmatch(req).group("name"))


def script_metadata(data: bytes) -> list[str]:
    """The `dependencies` of the script's PEP 723 inline metadata (empty when there is no `script` block)."""
    text = data.decode("utf-8", errors="replace").replace("\r\n", "\n")
    blocks = [m for m in _METADATA_RE.finditer(text) if m.group("type") == "script"]
    if not blocks:
        return []
    if len(blocks) > 1:
        raise DepsUsageError("the script has more than one '# /// script' metadata block")
    content = "".join(line[2:] if line.startswith("# ") else line[1:] for line in blocks[0].group("content").splitlines(keepends=True))
    try:
        meta = tomllib.loads(content)
    except tomllib.TOMLDecodeError as e:
        raise DepsUsageError(f"the script's '# /// script' metadata is not valid TOML: {clean_text(e, 200)}") from None
    deps = meta.get("dependencies", [])
    if not isinstance(deps, list):
        raise DepsUsageError("the script's metadata: 'dependencies' must be a list of requirement strings")
    return [parse_requirement(d, "the script's metadata") for d in deps]


def read_requirements_file(path: str) -> list[str]:
    """Requirement lines of a file the user named: blank lines and comments are skipped; anything else must be a plain requirement."""
    p = Path(path)
    try:
        st = os.lstat(p)
    except OSError:
        raise DepsUsageError(f"--requirements: file does not exist: {path}") from None
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise DepsUsageError(f"--requirements: not a regular file (symlinks are refused): {path}")
    if st.st_size > MAX_REQ_FILE_BYTES:
        raise DepsUsageError(f"--requirements: larger than {MAX_REQ_FILE_BYTES} bytes: {path}")
    try:
        text = p.read_bytes().decode("utf-8")
    except (OSError, UnicodeDecodeError) as e:
        raise DepsUsageError(f"--requirements: cannot read {path} as UTF-8 text: {clean_text(e, 200)}") from None
    out = []
    for n, line in enumerate(text.splitlines(), 1):
        line = re.sub(r"(^|\s)#.*$", "", line).strip()
        if line:
            out.append(parse_requirement(line, f"--requirements line {n}"))
    return out


def collect(script_bytes: bytes, with_reqs=(), requirements_file: str | None = None) -> list[str]:
    """All requested requirements in order (script metadata, --with, --requirements), duplicates removed; at most MAX_DECLARED."""
    reqs = script_metadata(script_bytes)
    reqs += [parse_requirement(r, "--with") for r in with_reqs]
    if requirements_file:
        reqs += read_requirements_file(requirements_file)
    out = list(dict.fromkeys(reqs))
    if len(out) > MAX_DECLARED:
        raise DepsUsageError(f"{len(out)} packages requested; at most {MAX_DECLARED} are accepted")
    return out


# ------------------------------------------------------------------------------------------------ the sandbox's wheel tags

def parse_tags(stdout: str) -> Tags:
    try:
        lines = [x for x in stdout.splitlines() if x.strip()]
        if len(lines) != 1:
            raise ValueError("expected one line")
        d = json.loads(lines[0])
        py, impl, abis, plats = d["python"], d["implementation"], d["abis"], d["platforms"]
        if not (isinstance(py, str) and _PYVER_RE.fullmatch(py) and isinstance(impl, str) and _TAG_RE.fullmatch(impl)):
            raise ValueError("bad interpreter")
        for seq in (abis, plats):
            if not isinstance(seq, list) or not 0 < len(seq) <= 200 or not all(isinstance(x, str) and _TAG_RE.fullmatch(x) for x in seq):
                raise ValueError("bad tag list")
    except (ValueError, KeyError, TypeError) as e:
        raise DepsError(f"could not read the sandbox image's wheel tags ({e})") from None
    return Tags(py, impl, tuple(abis), tuple(plats))


def sandbox_tags(tmp: Path, sandbox=run_sandboxed) -> Tags:
    """Ask the pinned python image (no network, empty project) which wheels it can load."""
    empty = tmp / "tags-project"
    empty.mkdir(mode=0o755)
    os.chmod(empty, 0o755)
    try:
        r = sandbox(empty, [PYTHON.interpreter, "-I", "-c", TAGS_DRIVER], limits=SandboxLimits(timeout_s=60), image=PYTHON.image)
    except SandboxError as e:
        raise DepsError(f"could not ask the sandbox image for its wheel tags: {e}") from None
    if r.exit_code != 0 or r.timed_out:
        raise DepsError(f"could not ask the sandbox image for its wheel tags (exit {r.exit_code})")
    return parse_tags(r.stdout)


# ------------------------------------------------------------------------------------------------ pip

def _pip_env() -> dict:
    """The host environment without Python and pip settings (pip also gets --isolated); proxies and HOME stay."""
    return {k: v for k, v in os.environ.items() if not k.upper().startswith(("PYTHON", "PIP_", "VIRTUAL_ENV"))}


def check_pip(runner=subprocess.run) -> str:
    try:
        r = runner([*PIP, "--version"], capture_output=True, text=True, errors="replace", timeout=60,
                   stdin=subprocess.DEVNULL, env=_pip_env())
    except (OSError, subprocess.SubprocessError) as e:
        raise DepsError(f"cannot start pip: {e}") from None
    m = _PIP_VERSION_RE.match(r.stdout or "")
    if r.returncode != 0 or not m:
        raise DepsError("pip is not available in SafeRun's Python environment (install it there, e.g. `python -m ensurepip` or "
                        "`uv tool install saferun-cli --with pip`)")
    if (int(m.group(1)), int(m.group(2))) < MIN_PIP:
        raise DepsError(f"pip {m.group(1)}.{m.group(2)} is too old; --install-deps needs pip {MIN_PIP[0]}.{MIN_PIP[1]} or newer "
                        "(python -m pip install --upgrade pip)")
    return f"{m.group(1)}.{m.group(2)}"


def pip_argv(reqs: list[str], tags: Tags, target: Path, report: Path, find_links: Path | None = None) -> list[str]:
    """The exact pip command line. `find_links` (a local folder of wheels, no index) exists for tests only."""
    source = ["--no-index", "--find-links", str(find_links)] if find_links else ["--index-url", INDEX_URL]
    return [*PIP, "install", "--isolated", "--no-input", "--disable-pip-version-check", "--no-cache-dir",
            "--progress-bar", "off", "--only-binary=:all:", "--no-compile", "--no-warn-script-location",
            "--target", str(target), "--report", str(report), *source,
            "--python-version", tags.python, "--implementation", tags.implementation,
            *[x for a in tags.abis for x in ("--abi", a)], *[x for p in tags.platforms for x in ("--platform", p)],
            "--", *reqs]


def parse_report(text: str, url_prefix: str = PYPI_FILES) -> list[Installed]:
    """pip's installation report, strictly: every entry needs a valid name and version, a .whl URL under `url_prefix` and a SHA-256."""
    try:
        d = json.loads(text)
        items = d["install"]
        if not isinstance(items, list):
            raise ValueError("'install' is not a list")
        out = []
        for it in items:
            meta, info = it["metadata"], it["download_info"]
            name, version, url = meta["name"], meta["version"], info["url"]
            sha = info["archive_info"]["hashes"]["sha256"]
            if not (isinstance(name, str) and _NAME_RE.fullmatch(name) and len(name) <= 100):
                raise ValueError(f"bad package name {clean_text(name, 100)!r}")
            if not (isinstance(version, str) and _VERSION_RE.fullmatch(version)):
                raise ValueError(f"bad version for {name}")
            if not (isinstance(url, str) and url.startswith(url_prefix) and url.split("#", 1)[0].endswith(".whl") and len(url) < 2000):
                raise ValueError(f"{name} does not come from the expected wheel location")
            if not (isinstance(sha, str) and _SHA256_RE.fullmatch(sha)):
                raise ValueError(f"no SHA-256 for {name}")
            out.append(Installed(name, version, sha, url, it.get("requested") is True))
    except (ValueError, KeyError, TypeError) as e:
        raise DepsError(f"pip's installation report could not be used: {clean_text(e, 200)}") from None
    if len({pkgnames.normalize(i.name) for i in out}) != len(out):
        raise DepsError("pip's installation report lists a package twice")
    return out


def _tidy(target: Path) -> int:
    """Make the installed files readable by the sandbox user; refuse links and special files; return the total size in bytes."""
    total = 0
    for dirpath, dirs, files in os.walk(target, followlinks=False):
        os.chmod(dirpath, 0o755)
        for n in dirs + files:
            p = os.path.join(dirpath, n)
            st = os.lstat(p)
            if stat.S_ISLNK(st.st_mode) or not (stat.S_ISREG(st.st_mode) or stat.S_ISDIR(st.st_mode)):
                raise DepsError(f"the installed packages contain a link or special file: {clean_text(os.path.relpath(p, target), 200)}")
            if stat.S_ISREG(st.st_mode):
                total += st.st_size
                os.chmod(p, 0o755 if st.st_mode & stat.S_IXUSR else 0o644)
        if total > MAX_INSTALLED_BYTES:
            raise DepsError(f"the installed packages are larger than {MAX_INSTALLED_BYTES // 1024 ** 2} MB")
    return total


def _pip_problem(stderr: str) -> str:
    lines = [clean_text(x, 300) for x in (stderr or "").splitlines() if x.strip()]
    return " | ".join(lines[-4:]) or "no details"


def install(reqs: list[str], tags: Tags, tmp: Path, *, runner=subprocess.run, find_links: Path | None = None,
            url_prefix: str = PYPI_FILES, timeout_s: float = PIP_TIMEOUT_S) -> tuple[Path, list[Installed]]:
    """pip-install `reqs` (wheels only) into a fresh folder under `tmp`; return the folder and the installed list."""
    check_pip(runner)
    target, report = tmp / "deps", tmp / "pip-report.json"
    target.mkdir(mode=0o700)
    try:
        r = runner(pip_argv(reqs, tags, target, report, find_links), capture_output=True, text=True, errors="replace",
                   timeout=timeout_s, stdin=subprocess.DEVNULL, env=_pip_env(), cwd=tmp)
    except subprocess.TimeoutExpired:
        raise DepsError(f"pip did not finish within {timeout_s:g} s") from None
    except (OSError, subprocess.SubprocessError) as e:
        raise DepsError(f"cannot start pip: {e}") from None
    if r.returncode != 0:
        raise DepsError(f"pip could not install the packages (wheels only, for the sandbox's Linux/Python): {_pip_problem(r.stderr)}")
    try:
        text = report.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        raise DepsError("pip wrote no installation report") from None
    installed = parse_report(text, url_prefix)
    if len(installed) > MAX_PACKAGES:
        raise DepsError(f"{len(installed)} packages would be installed; at most {MAX_PACKAGES} are accepted")
    _tidy(target)
    return target, installed


# ------------------------------------------------------------------------------------------------ checks on what was installed

def names_check(reqs: list[str], snapshot: pkgnames.Snapshot | None = None) -> CheckResult:
    """Requested names that look like typos of popular PyPI packages (offline, as `saferun check-names`): medium findings."""
    snap = snapshot or pkgnames.load_snapshot()
    findings = []
    for name in dict.fromkeys(requirement_name(r) for r in reqs):
        hit = pkgnames.find_similar(name, snap)
        if hit:
            findings.append(Finding(check=NAMES_CHECK, rule_id="requested-package-names.lookalike", severity=Severity.MEDIUM,
                                    category="dependency", message=clean_text(
                                        f"requested package '{name}' is not a popular package but looks like '{hit[0]}' ({hit[1]} edit(s) "
                                        "apart): check the spelling before running")))
    return CheckResult(NAMES_CHECK, CheckStatus.FINDINGS if findings else CheckStatus.PASSED, findings=findings,
                       tool=f"bundled snapshot of popular PyPI names ({snap.date})",
                       notes=["offline comparison of the requested names only; indirect dependencies are not compared"])


def check_installed(installed: list[Installed], reqs: list[str], tmp: Path, *, validate=validate_dependencies,
                    options: ValidationOptions | None = None) -> ValidationReport:
    """Known vulnerabilities of every installed name==version (offline OSV data) plus the requested-name check."""
    pins = tmp / "pins"
    pins.mkdir(mode=0o700)
    (pins / "requirements.txt").write_text("".join(f"{i.name}=={i.version}\n" for i in installed), encoding="utf-8")
    return validate(pins, options or ValidationOptions(), extra_checks=(names_check(reqs),))


def starter_command(rel_script: str, script_args: list[str]) -> list[str]:
    return [PYTHON.interpreter, "-I", "-c", STARTER, f"/workspace/{rel_script}", *script_args]
