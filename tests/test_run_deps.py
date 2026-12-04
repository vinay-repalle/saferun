"""`saferun run --install-deps`: requested packages (inline metadata, --with, --requirements), wheels-only install on the host with pip,
checks on the installed set, read-only /deps in the sandbox (saferun/deps.py, saferun/runcmd.py)."""
import base64
import hashlib
import io
import json
import os
import stat
import subprocess
import sys
import zipfile
from functools import partial
from pathlib import Path
from types import SimpleNamespace

import pytest

from conftest import require_image
from saferun import cli, deps, pkgnames, runcmd
from saferun.engine import engine as engine_mod
from saferun.engine.model import CheckResult, CheckStatus, Finding, Severity, ValidationReport, Verdict
from saferun.sandbox import SandboxError
from saferun.sandbox.profiles import PYTHON

NETWORK_TESTS = os.environ.get("SAFERUN_NETWORK_TESTS", "").lower() in ("1", "true", "yes")
TAGS = deps.Tags("3.12", "cp", ("cp312", "abi3", "none"), ("manylinux_2_41_x86_64", "manylinux2014_x86_64", "linux_x86_64"))
SHA = "a" * 64


def meta_script(*reqs, body="print('ok')\n"):
    lines = "".join(f"#   {json.dumps(r)},\n" for r in reqs)
    return f"# /// script\n# requires-python = \">=3.12\"\n# dependencies = [\n{lines}# ]\n# ///\n{body}".encode()


# ------------------------------------------------------------------------------------------------ requirement strings

@pytest.mark.parametrize("text, out", [
    ("requests", "requests"), ("requests==2.31.0", "requests==2.31.0"), ("requests[socks]>=2,<3", "requests[socks]>=2,<3"),
    ("Foo.Bar_baz", "Foo.Bar_baz"), ("x-y~=1.4.2", "x-y~=1.4.2"), ("pkg!=1.0", "pkg!=1.0"), ("numpy>=1.26.0rc1", "numpy>=1.26.0rc1"),
    ("a == 1.0", "a==1.0"), ("pkg[a,b]==1.*", "pkg[a,b]==1.*"), ("torch==2.1.0+cpu", "torch==2.1.0+cpu"), (" pkg\t", "pkg")])
def test_accepted_requirements(text, out):
    assert deps.parse_requirement(text, "t") == out


@pytest.mark.parametrize("text", [
    "", " ", "requests @ https://evil.example/r.whl", "https://evil.example/x.whl", "git+https://github.com/x/y", "file:///tmp/x.whl",
    "./local", "../x", "/abs/path", "C:\\x", "-r other.txt", "--index-url=http://evil", "-e .", "requests; python_version<'3.13'",
    "requests --hash=sha256:" + SHA, "requests===1.0", "req\nother", "req\rother", "a" * 201, "pkg[", "pkg[extra", "pkg(>=1)",
    "pkg==1.0;", "pkg>=1.0,", "pkg==", ">=1.0", "pkg==1.0 other", "_pkg", "pkg-", "pkg[]", "pkg==1;os.system('x')", 123, None])
def test_refused_requirements(text):
    with pytest.raises(deps.DepsUsageError) as e:
        deps.parse_requirement(text, "where")
    assert str(e.value).startswith("where: ")


def test_requirement_names_are_normalised():
    assert deps.requirement_name("Foo.Bar_baz[x]>=1") == "foo-bar-baz"


# ------------------------------------------------------------------------------------------------ inline script metadata (PEP 723)

def test_script_metadata_is_read():
    assert deps.script_metadata(meta_script("requests<3", "rich >= 13")) == ["requests<3", "rich>=13"]


@pytest.mark.parametrize("data", [b"print(1)\n", b"# /// pyproject\n# x = 1\n# ///\n", b"# /// script\n# ///\n", b"\xff\xfe junk",
                                  b"# //// script\n# dependencies = ['x']\n# ///\n"])
def test_no_script_block_means_no_requirements(data):
    assert deps.script_metadata(data) == []


def test_metadata_block_variants():
    crlf = meta_script("requests").replace(b"\n", b"\r\n")
    assert deps.script_metadata(crlf) == ["requests"]
    bare = b"#!/usr/bin/env python\n# /// script\n#\n# dependencies = ['idna']\n# [tool.x]\n# y = 1\n# ///\nimport idna\n"
    assert deps.script_metadata(bare) == ["idna"]
    assert deps.script_metadata(b"# /// script\n# requires-python = '>=3.12'\n# ///\n") == []


@pytest.mark.parametrize("data, reason", [
    (meta_script("a") + meta_script("b"), "more than one"),
    (b"# /// script\n# dependencies = [\n# ///\n", "not valid TOML"),
    (b"# /// script\n# dependencies = 'requests'\n# ///\n", "must be a list"),
    (b"# /// script\n# dependencies = [1]\n# ///\n", "must be text"),
    (meta_script("requests @ https://evil.example/r.whl"), "not accepted"),
    (meta_script("--index-url=https://evil.example"), "not accepted")])
def test_bad_metadata_is_a_usage_error(data, reason):
    with pytest.raises(deps.DepsUsageError, match=reason):
        deps.script_metadata(data)


# ------------------------------------------------------------------------------------------------ --requirements FILE

def test_requirements_file(tmp_path):
    f = tmp_path / "req.txt"
    f.write_text("# comment\n\nrequests==2.31.0  # pinned\nrich>=13\n   \n")
    assert deps.read_requirements_file(str(f)) == ["requests==2.31.0", "rich>=13"]


@pytest.mark.parametrize("content, reason", [
    ("-r other.txt\n", "line 1"), ("ok\n--index-url https://evil.example\n", "line 2"), ("-e .\n", "line 1"),
    ("x @ file:///tmp/x\n", "line 1"), ("pkg --hash=sha256:" + SHA + "\n", "line 1")])
def test_requirements_file_refuses_options_and_references(tmp_path, content, reason):
    f = tmp_path / "req.txt"
    f.write_text(content)
    with pytest.raises(deps.DepsUsageError, match=reason):
        deps.read_requirements_file(str(f))


def test_requirements_file_must_be_a_small_regular_utf8_file(tmp_path):
    with pytest.raises(deps.DepsUsageError, match="does not exist"):
        deps.read_requirements_file(str(tmp_path / "missing.txt"))
    with pytest.raises(deps.DepsUsageError, match="not a regular file"):
        deps.read_requirements_file(str(tmp_path))
    big = tmp_path / "big.txt"
    big.write_bytes(b"#" * (deps.MAX_REQ_FILE_BYTES + 1))
    with pytest.raises(deps.DepsUsageError, match="larger than"):
        deps.read_requirements_file(str(big))
    bad = tmp_path / "bad.txt"
    bad.write_bytes(b"caf\xe9\n")
    with pytest.raises(deps.DepsUsageError, match="UTF-8"):
        deps.read_requirements_file(str(bad))


@pytest.mark.skipif(os.name != "posix", reason="symlinks")
def test_requirements_file_symlink_is_refused(tmp_path):
    real = tmp_path / "real.txt"
    real.write_text("requests\n")
    (tmp_path / "link.txt").symlink_to(real)
    with pytest.raises(deps.DepsUsageError, match="symlinks are refused"):
        deps.read_requirements_file(str(tmp_path / "link.txt"))


def test_collect_merges_in_order_without_duplicates(tmp_path):
    f = tmp_path / "r.txt"
    f.write_text("idna\nrequests<3\n")
    assert deps.collect(meta_script("requests<3", "rich"), ["rich", "certifi"], str(f)) == ["requests<3", "rich", "certifi", "idna"]
    with pytest.raises(deps.DepsUsageError, match="at most 50"):
        deps.collect(b"", [f"pkg{i}" for i in range(deps.MAX_DECLARED + 1)])
    assert len(deps.collect(b"", [f"pkg{i}" for i in range(deps.MAX_DECLARED)])) == deps.MAX_DECLARED


# ------------------------------------------------------------------------------------------------ sandbox tags and pip

def test_parse_tags():
    line = json.dumps({"python": "3.12", "implementation": "cp", "abis": ["cp312", "abi3", "none"], "platforms": ["manylinux_2_41_x86_64"]})
    assert deps.parse_tags(f"\n{line}\n") == deps.Tags("3.12", "cp", ("cp312", "abi3", "none"), ("manylinux_2_41_x86_64",))


@pytest.mark.parametrize("stdout", [
    "", "not json", '{"python": "3.12"}', "1\n2",
    json.dumps({"python": "2.7", "implementation": "cp", "abis": ["none"], "platforms": ["x"]}),
    json.dumps({"python": "3.12", "implementation": "c p", "abis": ["none"], "platforms": ["x"]}),
    json.dumps({"python": "3.12", "implementation": "cp", "abis": [], "platforms": ["x"]}),
    json.dumps({"python": "3.12", "implementation": "cp", "abis": ["none"], "platforms": ["--index-url"]}),
    json.dumps({"python": "3.12", "implementation": "cp", "abis": ["none"], "platforms": ["x"] * 201}),
    json.dumps({"python": "3.12", "implementation": "cp", "abis": "none", "platforms": ["x"]})])
def test_unusable_tags_are_an_error(stdout):
    with pytest.raises(deps.DepsError, match="wheel tags"):
        deps.parse_tags(stdout)


def test_sandbox_tags_errors(tmp_path):
    def refuse(*a, **k):
        raise SandboxError("docker down")
    (tmp_path / "a").mkdir()
    (tmp_path / "b").mkdir()
    with pytest.raises(deps.DepsError, match="docker down"):
        deps.sandbox_tags(tmp_path / "a", sandbox=refuse)
    with pytest.raises(deps.DepsError, match="exit 1"):
        deps.sandbox_tags(tmp_path / "b", sandbox=lambda *a, **k: SimpleNamespace(exit_code=1, timed_out=False, stdout=""))


def test_pip_command_line_is_fixed(tmp_path):
    argv = deps.pip_argv(["requests<3", "rich"], TAGS, tmp_path / "deps", tmp_path / "r.json")
    assert argv[:6] == [sys.executable, "-E", "-P", "-m", "pip", "install"]
    for flag in ("--isolated", "--no-input", "--no-cache-dir", "--only-binary=:all:", "--no-compile", "--disable-pip-version-check"):
        assert flag in argv
    assert argv[argv.index("--target") + 1] == str(tmp_path / "deps") and argv[argv.index("--report") + 1] == str(tmp_path / "r.json")
    assert argv[argv.index("--index-url") + 1] == "https://pypi.org/simple" and "--no-index" not in argv and "--find-links" not in argv
    assert argv[argv.index("--python-version") + 1] == "3.12" and argv[argv.index("--implementation") + 1] == "cp"
    assert [argv[i + 1] for i, a in enumerate(argv) if a == "--abi"] == list(TAGS.abis)
    assert [argv[i + 1] for i, a in enumerate(argv) if a == "--platform"] == list(TAGS.platforms)
    assert argv[-3:] == ["--", "requests<3", "rich"]
    local = deps.pip_argv(["x"], TAGS, tmp_path, tmp_path / "r.json", find_links=tmp_path / "wheels")
    assert "--index-url" not in local and local[local.index("--find-links") + 1] == str(tmp_path / "wheels") and "--no-index" in local


@pytest.mark.parametrize("rc, out, reason", [(0, "pip 22.3.1 from /x (python 3.12)\n", "too old"), (1, "", "not available"),
                                             (0, "garbage", "not available")])
def test_check_pip_refuses_missing_or_old_pip(rc, out, reason):
    with pytest.raises(deps.DepsError, match=reason):
        deps.check_pip(lambda *a, **k: SimpleNamespace(returncode=rc, stdout=out))


def test_check_pip_accepts_a_current_pip_and_never_sees_python_variables(monkeypatch):
    monkeypatch.setenv("PYTHONPATH", "/evil")
    monkeypatch.setenv("PIP_INDEX_URL", "https://evil.example/simple")
    monkeypatch.setenv("HTTPS_PROXY", "http://proxy:3128")
    seen = {}
    def runner(argv, **kw):
        seen.update(kw, argv=argv)
        return SimpleNamespace(returncode=0, stdout="pip 24.0 from /x (python 3.12)\n")
    assert deps.check_pip(runner) == "24.0"
    assert "PYTHONPATH" not in seen["env"] and "PIP_INDEX_URL" not in seen["env"] and seen["env"]["HTTPS_PROXY"] == "http://proxy:3128"
    assert seen["stdin"] is subprocess.DEVNULL and seen["argv"] == [*deps.PIP, "--version"]


def entry(name="requests", version="2.31.0", url=None, sha=SHA, requested=True):
    return {"metadata": {"name": name, "version": version}, "requested": requested,
            "download_info": {"url": url or f"{deps.PYPI_FILES}aa/bb/{name}-{version}-py3-none-any.whl", "archive_info": {"hashes": {"sha256": sha}}}}


def test_parse_report():
    got = deps.parse_report(json.dumps({"version": "1", "install": [entry(), entry("idna", "3.6", requested=False)]}))
    assert got == [deps.Installed("requests", "2.31.0", SHA, f"{deps.PYPI_FILES}aa/bb/requests-2.31.0-py3-none-any.whl", True),
                   deps.Installed("idna", "3.6", SHA, f"{deps.PYPI_FILES}aa/bb/idna-3.6-py3-none-any.whl", False)]


@pytest.mark.parametrize("item", [
    entry(name="bad name"), entry(name="x" * 101), entry(version="1.0;rm"), entry(version=""), entry(url="https://evil.example/requests.whl"),
    entry(url=deps.PYPI_FILES + "aa/requests-2.31.0.tar.gz"), entry(url="file:///tmp/requests-2.31.0-py3-none-any.whl"), entry(sha="xyz"),
    entry(sha=None), {"metadata": {"name": "x"}}, "string", [], {"metadata": {"name": "x", "version": "1"}, "download_info": {"url": 1}}])
def test_unusable_report_entries_are_an_error(item):
    with pytest.raises(deps.DepsError, match="installation report"):
        deps.parse_report(json.dumps({"install": [item]}))


@pytest.mark.parametrize("text", ["", "not json", "[]", '{"install": {}}', json.dumps({"install": [entry(), entry(name="Requests")]})])
def test_unusable_reports_are_an_error(text):
    with pytest.raises(deps.DepsError):
        deps.parse_report(text)


class FakePip:
    """Answers `pip --version`; for `pip install` writes the report and a package into --target."""

    def __init__(self, rc=0, items=None, files=None, stderr="", write_report=True):
        self.rc, self.items, self.files, self.stderr, self.write_report = rc, items, files, stderr, write_report
        self.calls = []

    def __call__(self, argv, **kw):
        self.calls.append((argv, kw))
        if argv[-1] == "--version":
            return SimpleNamespace(returncode=0, stdout="pip 25.0.1 from /x (python 3.12)\n")
        target, report = Path(argv[argv.index("--target") + 1]), Path(argv[argv.index("--report") + 1])
        for rel, data in (self.files if self.files is not None else {"requests/__init__.py": b"x = 1\n", "bin/tool": b"#!x\n"}).items():
            p = target / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            if isinstance(data, Path):
                p.symlink_to(data)
            else:
                p.write_bytes(data)
        if (target / "bin" / "tool").is_file() and os.name == "posix":
            os.chmod(target / "bin" / "tool", 0o700)
        if self.write_report:
            report.write_text(json.dumps({"version": "1", "install": self.items if self.items is not None else [entry()]}))
        return SimpleNamespace(returncode=self.rc, stdout="", stderr=self.stderr)


def test_install_with_fake_pip(tmp_path, monkeypatch):
    monkeypatch.setenv("PYTHONPATH", "/evil")
    pip = FakePip()
    target, installed = deps.install(["requests"], TAGS, tmp_path, runner=pip)
    assert target == tmp_path / "deps" and [(i.name, i.version) for i in installed] == [("requests", "2.31.0")]
    argv, kw = pip.calls[1]
    assert kw["cwd"] == tmp_path and kw["timeout"] == deps.PIP_TIMEOUT_S and "PYTHONPATH" not in kw["env"] and kw["stdin"] is subprocess.DEVNULL
    if os.name == "posix":
        assert stat.S_IMODE(os.stat(target).st_mode) == 0o755
        assert stat.S_IMODE(os.stat(target / "requests" / "__init__.py").st_mode) == 0o644
        assert stat.S_IMODE(os.stat(target / "bin" / "tool").st_mode) == 0o755


@pytest.mark.parametrize("pip, reason", [
    (FakePip(rc=1, stderr="ERROR: Could not find a version that satisfies the requirement nosuchpkg\nERROR: No matching distribution"),
     "No matching distribution"),
    (FakePip(write_report=False), "no installation report"),
    (FakePip(items=[entry(f"p{i}") for i in range(deps.MAX_PACKAGES + 1)]), "at most 200"),
    (FakePip(items=[entry(url="https://evil.example/requests-1-py3-none-any.whl")]), "expected wheel location")])
def test_install_failures_are_errors(tmp_path, pip, reason):
    with pytest.raises(deps.DepsError, match=reason):
        deps.install(["requests"], TAGS, tmp_path, runner=pip)


def test_install_timeout_and_start_failure(tmp_path):
    def slow(argv, **kw):
        if argv[-1] == "--version":
            return SimpleNamespace(returncode=0, stdout="pip 25.0 from x\n")
        raise subprocess.TimeoutExpired(argv, kw["timeout"])
    with pytest.raises(deps.DepsError, match="did not finish within"):
        deps.install(["x"], TAGS, tmp_path, runner=slow)
    def broken(*a, **k):
        raise OSError("no python")
    (tmp_path / "n").mkdir()
    with pytest.raises(deps.DepsError, match="cannot start pip"):
        deps.install(["x"], TAGS, tmp_path / "n", runner=broken)


@pytest.mark.skipif(os.name != "posix", reason="symlinks")
def test_installed_links_are_refused(tmp_path):
    with pytest.raises(deps.DepsError, match="link or special file"):
        deps.install(["x"], TAGS, tmp_path, runner=FakePip(files={"pkg/evil": Path("/etc/passwd")}))


def test_installed_size_limit(tmp_path, monkeypatch):
    monkeypatch.setattr(deps, "MAX_INSTALLED_BYTES", 10)
    with pytest.raises(deps.DepsError, match="larger than"):
        deps.install(["x"], TAGS, tmp_path, runner=FakePip(files={"pkg/big.bin": b"x" * 11}))


# ------------------------------------------------------------------------------------------------ checks on the installed set

def test_names_check_flags_lookalikes_of_requested_names_only():
    snap = pkgnames.load_snapshot()
    c = deps.names_check(["reqeusts>=2", "requests", "rich", "six"], snap)
    assert c.status is CheckStatus.FINDINGS and [f.message for f in c.findings] == [
        "requested package 'reqeusts' is not a popular package but looks like 'requests' (1 edit(s) apart): check the spelling before running"]
    assert c.findings[0].severity is Severity.MEDIUM and c.findings[0].check == deps.NAMES_CHECK
    assert deps.names_check(["requests", "numpy"], snap).status is CheckStatus.PASSED


def test_check_installed_pins_every_installed_package(tmp_path):
    seen = {}
    def validate(folder, options, extra_checks=()):
        seen["pins"] = (folder / "requirements.txt").read_text()
        seen["extra"] = [c.name for c in extra_checks]
        return "report"
    inst = [deps.Installed("requests", "2.31.0", SHA, "u", True), deps.Installed("idna", "3.6", SHA, "u", False)]
    assert deps.check_installed(inst, ["requests"], tmp_path, validate=validate) == "report"
    assert seen == {"pins": "requests==2.31.0\nidna==3.6\n", "extra": [deps.NAMES_CHECK]}


def test_validate_dependencies_keeps_only_the_dependency_checks(monkeypatch, tmp_path):
    seen = {}
    def fake(project, opts):
        seen["opts"] = opts
        checks = [CheckResult(engine_mod.WORKSPACE_CHECK, CheckStatus.PASSED, analysis=False),
                  CheckResult("python-syntax", CheckStatus.SKIPPED), CheckResult("dependency-vulnerabilities", CheckStatus.PASSED)]
        return ValidationReport(Verdict.WARNING, ["skipped"], False, checks, {"copied_files": 1})
    monkeypatch.setattr(engine_mod, "validate_project", fake)
    names = CheckResult(deps.NAMES_CHECK, CheckStatus.FINDINGS, findings=[
        Finding(check=deps.NAMES_CHECK, rule_id="requested-package-names.lookalike", severity=Severity.MEDIUM, message="m", category="dependency")])
    rep = engine_mod.validate_dependencies(tmp_path, extra_checks=(names,))
    o = seen["opts"]
    assert o.dependency_scan and not (o.python_syntax or o.python_analysis or o.secrets_check or o.hidden_characters or o.suspicious_files)
    assert [c.name for c in rep.checks] == [engine_mod.WORKSPACE_CHECK, "dependency-vulnerabilities", deps.NAMES_CHECK]
    assert rep.verdict is Verdict.WARNING and rep.complete and rep.workspace == {"copied_files": 1}
    rep = engine_mod.validate_dependencies(tmp_path, extra_checks=(CheckResult(deps.NAMES_CHECK, CheckStatus.PASSED),))
    assert rep.verdict is Verdict.PASS and rep.complete


def test_starter_command():
    cmd = deps.starter_command("s.py", ["a b", "--x"])
    assert cmd == ["python", "-I", "-c", deps.STARTER, "/workspace/s.py", "a b", "--x"]
    assert 'site.addsitedir("/deps")' in deps.STARTER and "run_name=\"__main__\"" in deps.STARTER


def test_starter_runs_the_script_with_its_arguments_and_deps_after_the_stdlib(tmp_path):
    """The starter's logic on the host, with /deps replaced by a temporary folder (the real one is tested in Docker below)."""
    pkg = tmp_path / "deps"
    (pkg / "json").mkdir(parents=True)
    (pkg / "json" / "__init__.py").write_text("raise SystemExit('stdlib shadowed')\n")
    (pkg / "demo.py").write_text("VALUE = 42\n")
    script = tmp_path / "s.py"
    script.write_text("import json, os, sys, demo\nprint(__name__, demo.VALUE, sys.argv, json.__file__.replace(os.sep, '/').endswith('json/__init__.py') and 'deps' not in json.__file__)\n")
    starter = deps.STARTER.replace('"/deps"', repr(str(pkg)))
    r = subprocess.run([sys.executable, "-I", "-c", starter, str(script), "a b", "--x"], capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stderr
    assert r.stdout == f"__main__ 42 [{str(script)!r}, 'a b', '--x'] True\n"


# ------------------------------------------------------------------------------------------------ run --install-deps (fake backend)

def report(verdict=Verdict.PASS, complete=None, findings=()):
    checks = [CheckResult("dependency-vulnerabilities", CheckStatus.FINDINGS if findings else CheckStatus.PASSED, findings=list(findings))]
    return ValidationReport(verdict, [], verdict is Verdict.PASS if complete is None else complete, checks)


class Backend:
    def __init__(self, dep_report=None, fail_at=None, error=deps.DepsError("no wheel for nosuchpkg")):
        self.dep_report, self.fail_at, self.error = dep_report or report(), fail_at, error
        self.calls = []

    def tags(self, tmp):
        self.calls.append("tags")
        if self.fail_at == "tags":
            raise self.error
        return TAGS

    def install(self, reqs, tags, tmp):
        self.calls.append(("install", tuple(reqs)))
        if self.fail_at == "install":
            raise self.error
        target = tmp / "deps"
        target.mkdir()
        return target, [deps.Installed("requests", "2.31.0", SHA, "u", True), deps.Installed("idna", "3.6", SHA, "u", False)]

    def check(self, installed, reqs, tmp):
        self.calls.append("check")
        if self.fail_at == "check":
            raise self.error
        return self.dep_report

    def as_backend(self):
        return runcmd.DepsBackend(tags=self.tags, install=self.install, check=self.check)


class Recorder:
    def __init__(self):
        self.calls = []

    def __call__(self, root, command, **kw):
        self.calls.append((root, command, kw))
        return SimpleNamespace(exit_code=0, stdout="out\n", stderr="", timed_out=False, oom_killed=False, output_truncated=False)


def never(*a, **k):
    pytest.fail("must not be called")


def go(tmp_path, script_bytes=None, verdict=Verdict.PASS, backend=None, **kw):
    script = tmp_path / "s.py"
    script.write_bytes(meta_script("requests<3") if script_bytes is None else script_bytes)
    backend = backend or Backend()
    rec, out, err = Recorder(), io.StringIO(), io.StringIO()
    rendered = []
    kw.setdefault("install_deps", True)
    rc = runcmd.run_script(str(script), kw.pop("args", []), out=out, err=err, scan=lambda r, o: report(verdict), sandbox=rec,
                           deps_backend=backend.as_backend(), render_deps=lambda rep: rendered.append(rep) or "DEPS-REPORT\n", **kw)
    return rc, rec, backend, out.getvalue(), err.getvalue(), rendered


def test_success_runs_through_the_starter_with_deps_read_only(tmp_path):
    rc, rec, backend, out, err, rendered = go(tmp_path, args=["a"])
    assert rc == 0 and backend.calls == ["tags", ("install", ("requests<3",)), "check"] and len(rendered) == 1
    root, command, kw = rec.calls[0]
    assert command == deps.starter_command("s.py", ["a"])
    (target, mount), = kw["readonly_mounts"]
    assert mount == "/deps" and target.name == "deps" and kw["image"] == PYTHON.image
    assert "installed 2 package(s): requests==2.31.0, idna==3.6" in err and "packages read-only at /deps" in err
    assert "from PyPI, wheels only (no package code runs on this machine): requests<3" in err
    assert out == "DEPS-REPORT\nout\n"


def test_without_install_deps_nothing_changes(tmp_path):
    rc, rec, backend, _, err, _ = go(tmp_path, install_deps=False)
    assert rc == 0 and backend.calls == [] and "readonly_mounts" not in rec.calls[0][2]
    assert rec.calls[0][1] == ["python", "-I", "/workspace/s.py"] and "install" not in err


def test_install_deps_with_nothing_declared_runs_normally(tmp_path):
    rc, rec, backend, _, err, _ = go(tmp_path, script_bytes=b"print(1)\n")
    assert rc == 0 and backend.calls == [] and rec.calls[0][1] == ["python", "-I", "/workspace/s.py"]
    assert "declares no packages" in err


def test_with_and_requirements_need_install_deps(tmp_path):
    for kw in ({"with_reqs": ["rich"]}, {"requirements_file": str(tmp_path / "r.txt")}):
        err = io.StringIO()
        rc = runcmd.run_script(str(tmp_path / "s.py"), [], out=io.StringIO(), err=err, scan=never, sandbox=never, **kw)
        assert rc == runcmd.EXIT_USAGE and "need --install-deps" in err.getvalue()


@pytest.mark.parametrize("script_bytes, kw", [
    (meta_script("requests @ https://evil.example/r.whl"), {}), (b"print(1)\n", {"with_reqs": ["--index-url=https://evil.example"]}),
    (meta_script("a") + meta_script("b"), {})])
def test_bad_requirements_are_refused_before_scanning(tmp_path, script_bytes, kw):
    script = tmp_path / "s.py"
    script.write_bytes(script_bytes)
    err = io.StringIO()
    rc = runcmd.run_script(str(script), [], out=io.StringIO(), err=err, scan=never, sandbox=never, install_deps=True,
                           deps_backend=runcmd.DepsBackend(tags=never, install=never, check=never), **kw)
    assert rc == runcmd.EXIT_USAGE and ("not accepted" in err.getvalue() or "more than one" in err.getvalue())


@pytest.mark.parametrize("verdict, code", [(Verdict.FAIL, runcmd.EXIT_FAIL), (Verdict.WARNING, runcmd.EXIT_WARNING)])
def test_a_refused_script_downloads_nothing(tmp_path, verdict, code):
    rc, rec, backend, _, _, _ = go(tmp_path, verdict=verdict)
    assert rc == code and backend.calls == [] and rec.calls == []


def test_dependency_fail_refuses_even_with_allow_warnings(tmp_path):
    bad = Finding(check="dependency-vulnerabilities", rule_id="GHSA-x", severity=Severity.HIGH, message="m", category="dependency")
    rc, rec, _, _, err, _ = go(tmp_path, backend=Backend(report(Verdict.FAIL, findings=[bad])), allow_warnings=True)
    assert rc == runcmd.EXIT_FAIL and rec.calls == [] and "installed packages have high-severity problems" in err


def test_dependency_warning_rules(tmp_path):
    medium = Finding(check="dependency-vulnerabilities", rule_id="GHSA-y", severity=Severity.MEDIUM, message="m", category="dependency")
    rc, rec, _, _, err, _ = go(tmp_path, backend=Backend(report(Verdict.WARNING, complete=True, findings=[medium])))
    assert rc == runcmd.EXIT_WARNING and rec.calls == [] and "--allow-warnings was not given" in err
    rc, rec, _, _, _, _ = go(tmp_path, backend=Backend(report(Verdict.WARNING, complete=True, findings=[medium])), allow_warnings=True)
    assert rc == 0 and len(rec.calls) == 1
    incomplete = report(Verdict.WARNING, complete=False)
    incomplete.checks[0].status = CheckStatus.ERROR
    rc, rec, _, _, err, _ = go(tmp_path, backend=Backend(incomplete), allow_warnings=True)
    assert rc == runcmd.EXIT_WARNING and rec.calls == [] and "did not complete (error)" in err


@pytest.mark.parametrize("fail_at, error", [("tags", deps.DepsError("no tags")), ("tags", SandboxError("docker down")),
                                            ("install", deps.DepsError("no wheel for nosuchpkg")), ("check", SandboxError("copy failed")),
                                            ("check", RuntimeError("bug"))])
def test_install_or_check_problems_never_run_the_script(tmp_path, fail_at, error):
    rc, rec, _, _, err, _ = go(tmp_path, backend=Backend(fail_at=fail_at, error=error))
    assert rc == runcmd.EXIT_FATAL and rec.calls == [] and "the script was NOT run" in err


def test_stdin_script_can_declare_packages(tmp_path):
    backend, rec, err = Backend(), Recorder(), io.StringIO()
    stream = io.BytesIO(meta_script("rich"))
    rc = runcmd.run_script("-", [], out=io.StringIO(), err=err, scan=lambda r, o: report(), sandbox=rec, stdin=stream, install_deps=True,
                           deps_backend=backend.as_backend())
    assert rc == 0 and backend.calls[1] == ("install", ("rich",)) and rec.calls[0][1][4] == "/workspace/stdin.py"


def test_cli_flags_are_passed_through(monkeypatch, tmp_path, capsys):
    seen = {}
    def fake(script, args, **kw):
        seen.update(kw, script=script)
        kw["out"].write(kw["render_deps"](report()))
        return 0
    monkeypatch.setattr(runcmd, "run_script", fake)
    assert cli.main(["run", "--color", "never", "--install-deps", "--with", "rich", "--with", "idna==3.6", "--requirements", "r.txt", "s.py"]) == 0
    assert seen["install_deps"] is True and seen["with_reqs"] == ["rich", "idna==3.6"] and seen["requirements_file"] == "r.txt"
    assert capsys.readouterr().out.startswith("SafeRun validation of <installed packages>")
    seen.clear()
    assert cli.main(["run", "s.py"]) == 0
    assert seen["install_deps"] is False and seen["with_reqs"] == [] and seen["requirements_file"] is None


# ------------------------------------------------------------------------------------------------ real pip + real sandbox (no network)

def _record_line(name: str, data: bytes) -> str:
    digest = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode()
    return f"{name},sha256={digest},{len(data)}"


def build_wheel(folder: Path, dist: str, version: str, files: dict[str, str]) -> Path:
    """A minimal pure-Python wheel (py3-none-any) built by hand: nothing is executed to build it."""
    norm = dist.replace("-", "_")
    info = f"{norm}-{version}.dist-info"
    content = {**{k: v.encode() for k, v in files.items()},
               f"{info}/METADATA": f"Metadata-Version: 2.1\nName: {dist}\nVersion: {version}\n".encode(),
               f"{info}/WHEEL": b"Wheel-Version: 1.0\nGenerator: saferun-tests\nRoot-Is-Purelib: true\nTag: py3-none-any\n"}
    record = "".join(_record_line(k, v) + "\n" for k, v in content.items()) + f"{info}/RECORD,,\n"
    path = folder / f"{norm}-{version}-py3-none-any.whl"
    with zipfile.ZipFile(path, "w") as z:
        for k, v in content.items():
            z.writestr(k, v)
        z.writestr(f"{info}/RECORD", record)
    return path


def _real_backend(wheels: Path):
    return runcmd.DepsBackend(install=partial(deps.install, find_links=wheels, url_prefix=wheels.as_uri() + "/"))


def _needs_full_setup():
    from test_adversarial import BUILT, HAVE_DB
    require_image(PYTHON.image)
    if not (BUILT and HAVE_DB):
        pytest.skip("needs the analyzer image and current OSV data (saferun init --all)")


@pytest.mark.docker
def test_real_install_and_run_with_local_wheels(tmp_path, ws_root, capsys):
    _needs_full_setup()
    wheels = tmp_path / "wheels"
    wheels.mkdir()
    build_wheel(wheels, "saferun-demo-pkg", "1.0", {"saferun_demo_pkg/__init__.py": "VALUE = 'demo 42'\n",
                                                    "json/__init__.py": "raise SystemExit('stdlib shadowed')\n"})
    script = tmp_path / "s.py"
    script.write_bytes(meta_script("saferun-demo-pkg==1.0", body=(
        "import json, os, sys, saferun_demo_pkg\n"
        "print(saferun_demo_pkg.VALUE, saferun_demo_pkg.__file__, json.__file__, sys.argv[1:])\n"
        "try:\n    open('/deps/new.txt', 'w')\nexcept OSError as e:\n    print('read-only', e.errno)\n")))
    out, err = io.StringIO(), io.StringIO()
    rc = runcmd.run_script(str(script), ["x y"], out=out, err=err, install_deps=True, deps_backend=_real_backend(wheels),
                           render_deps=lambda rep: f"DEPS {rep.verdict.value} {[(c.name, c.status.value) for c in rep.checks]}\n")
    assert rc == 0, err.getvalue()
    lines = out.getvalue().splitlines()
    assert lines[0] == ("DEPS PASS [('workspace-sensitive-files', 'passed'), ('dependency-vulnerabilities', 'passed'), "
                        "('requested-package-names', 'passed')]")
    assert lines[1] == "demo 42 /deps/saferun_demo_pkg/__init__.py /usr/local/lib/python3.12/json/__init__.py ['x y']"
    assert lines[2] in ("read-only 30", "read-only 13")       # EROFS (or EACCES): /deps is read-only in the sandbox
    assert "installed 1 package(s): saferun-demo-pkg==1.0" in err.getvalue()


@pytest.mark.docker
def test_real_install_of_a_known_vulnerable_version_is_refused(tmp_path, ws_root):
    _needs_full_setup()
    wheels = tmp_path / "wheels"
    wheels.mkdir()
    build_wheel(wheels, "requests", "2.19.1", {"requests/__init__.py": "print('MUST_NOT' + '_RUN')\n"})   # a stand-in, never imported
    script = tmp_path / "s.py"
    script.write_bytes(meta_script("requests==2.19.1", body="import requests\n"))
    out, err = io.StringIO(), io.StringIO()
    rendered = []
    rc = runcmd.run_script(str(script), [], out=out, err=err, install_deps=True, deps_backend=_real_backend(wheels),
                           render_deps=lambda rep: rendered.append(rep) or "")
    assert rc in (runcmd.EXIT_FAIL, runcmd.EXIT_WARNING), err.getvalue()
    assert "MUST_NOT_RUN" not in out.getvalue() and "NOT run" in err.getvalue()
    vulns = [f for f in rendered[0].findings if f.check == "dependency-vulnerabilities"]
    assert vulns and all(f.package.name == "requests" and f.package.version == "2.19.1" for f in vulns)


@pytest.mark.docker
def test_real_install_refuses_a_package_without_a_wheel(tmp_path, ws_root):
    require_image(PYTHON.image)
    wheels = tmp_path / "wheels"
    wheels.mkdir()
    (wheels / "onlysource-1.0.tar.gz").write_bytes(b"not used")
    script = tmp_path / "s.py"
    script.write_bytes(meta_script("onlysource"))
    err = io.StringIO()
    rc = runcmd.run_script(str(script), [], out=io.StringIO(), err=err, install_deps=True, deps_backend=_real_backend(wheels),
                           scan=lambda r, o: report())
    assert rc == runcmd.EXIT_FATAL and "could not install" in err.getvalue() and "NOT run" in err.getvalue()


@pytest.mark.docker
@pytest.mark.skipif(not NETWORK_TESTS, reason="downloads from PyPI; set SAFERUN_NETWORK_TESTS=1 to run")
def test_real_pypi_install(tmp_path, ws_root, capsys):
    _needs_full_setup()
    script = tmp_path / "s.py"
    script.write_bytes(meta_script("requests<3", body="import requests\nprint('requests', requests.__version__, requests.__file__)\n"))
    rc = cli.main(["run", "--color", "never", "--install-deps", str(script)])
    cap = capsys.readouterr()
    assert rc == 0, cap.err
    assert cap.out.splitlines()[-1].startswith("requests 2.") and cap.out.rstrip().endswith("/deps/requests/__init__.py")
    assert "installed " in cap.err and "requests==2." in cap.err
