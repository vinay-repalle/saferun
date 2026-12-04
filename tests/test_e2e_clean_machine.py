"""tools/e2e/clean_machine.py (clean-machine end-to-end test) and its manual workflow.

The script's logic is tested with a fake command runner (no network, no Docker). One docker test checks that the generated sample projects
and scripts give the expected results with the scanner of this checkout and the components already installed, so the expectations in the
script cannot drift from SafeRun's behaviour. The real end-to-end run is the workflow (started by the owner) or a manual run.
"""
import importlib.util
import json
import os
import re
import sys
import tarfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "tools" / "e2e" / "clean_machine.py"
WORKFLOW = ROOT / ".github" / "workflows" / "clean-machine.yml"


def _load():
    spec = importlib.util.spec_from_file_location("clean_machine", SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    sys.modules["clean_machine"] = mod
    spec.loader.exec_module(mod)
    return mod


cm = _load()
R = cm.Result
TAG = cm.ANALYZER_TAG


def scan_doc(verdict, *, complete=True, findings=(), dep_status="not_applicable"):
    checks = []
    for name in cm.ALL_CHECKS:
        fs = [{"check": name, "rule_id": rid, "severity": sev, "package": pkg} for (c, rid, sev, pkg) in findings if c == name]
        status = dep_status if name == "dependency-vulnerabilities" else ("findings" if fs else "passed")
        checks.append({"name": name, "status": status, "findings": fs})
    return json.dumps({"schema_version": 1, "verdict": verdict, "complete": complete, "checks": checks})


SCAN_OUT = {
    "clean": (0, scan_doc("PASS")),
    "code-finding": (1, scan_doc("FAIL", findings=[("python-static-analysis", "saferun.python.dynamic-code-execution", "high", None)])),
    "secret": (1, scan_doc("FAIL", findings=[("hardcoded-secrets", "secrets.npm-access-token", "high", None)])),
    "dependency": (1, scan_doc("FAIL", dep_status="findings",
                               findings=[("dependency-vulnerabilities", "PYSEC-2018-28", "critical", {"name": "requests", "version": "2.19.1"})])),
    "hidden-character": (1, scan_doc("FAIL", findings=[("hidden-characters", "hidden-characters.bidi-control", "high", None)])),
    "suspicious-file": (2, scan_doc("WARNING", findings=[("suspicious-files", "suspicious-files.extension-mismatch", "medium", None)])),
    "syntax-error": (2, scan_doc("WARNING", complete=False, findings=[("python-syntax", "python.syntax-error", "medium", None)])),
}


class Fake:
    """Answers every command the script runs with what a working installation prints. `over` replaces answers by key."""
    def __init__(self, tag=None, init_tag="sha256:" + "b" * 64, over=None):
        self.tag, self.init_tag, self.over = tag, init_tag, over or {}
        self.calls, self.status_calls = [], 0

    def __call__(self, argv, *, env, cwd, timeout):
        self.calls.append({"argv": list(argv), "env": env, "cwd": cwd, "timeout": timeout})
        key = self.key(argv)
        if key in self.over:
            r = self.over[key]
            return r(argv) if callable(r) else r
        return self.default(key, argv)

    @staticmethod
    def key(argv):
        a = [str(x) for x in argv]
        if a[0] == "docker":
            return "docker " + a[1] + (" " + a[2] if a[1] == "image" else "")
        if a[0] == "git":
            return "git " + a[3]
        if a[0] == "saferun":
            if a[1] == "scan":
                return "scan " + Path(a[2]).name
            if a[1] == "run":
                return "run " + Path(a[2]).name
            return a[1]
        if a[1:3] == ["-m", "venv"] or (a[0].endswith("virtualenv") and a[1] == "-p"):
            return "venv"
        if a[1:3] == ["-m", "pip"]:
            return "pip"
        if a[1:3] == ["-m", "build"]:
            return "build"
        if a[1] == "-I":
            return "import"
        return " ".join(a)

    def default(self, key, argv):
        if key == "docker image inspect":
            return R(0, self.tag + "\n", "") if self.tag else R(1, "", "No such image")
        if key == "docker tag":
            self.tag = argv[2]
            return R(0, "", "")
        if key == "docker version":
            return R(0, "29.8.0\n", "")
        if key == "git rev-parse":
            return R(0, "c" * 40 + "\n", "")
        if key == "git status":
            return R(0, "", "")
        if key == "git archive":
            out = Path(argv[argv.index("-o") + 1])
            with tarfile.open(out, "w") as t:
                t.add(SCRIPT, arcname="pyproject.toml")
            return R(0, "", "")
        if key == "venv":
            (Path(argv[-1]) / "bin").mkdir(parents=True, exist_ok=True)
            return R(0, "", "")
        if key == "build":
            dist = Path(argv[argv.index("--outdir") + 1])
            dist.mkdir(parents=True, exist_ok=True)
            (dist / "saferun_cli-0.0.3-py3-none-any.whl").write_bytes(b"PK")
            return R(0, "", "")
        if key in ("pip", "cleanup"):
            return R(0, "", "")
        if key == "--version":
            return R(0, "saferun 0.0.3\n", "")
        if key == "import":
            return R(0, str(Path(argv[0]).parents[1] / "lib" / "python3.12" / "site-packages" / "saferun" / "__init__.py") + "\n", "")
        if key == "status":
            self.status_calls += 1
            state = "missing" if self.status_calls == 1 else "ready"
            comps = [{"component": c, "state": state} for c in ("python", "analyzer", "osv-db")]
            return R(1 if state == "missing" else 0, json.dumps({"schema_version": 1, "components": comps}), "")
        if key == "init":
            self.tag = self.init_tag
            return R(0, "all components ready\n", "")
        if key == "doctor":
            return R(0, json.dumps({"checks": [{"name": "Docker", "level": "PASS"}, {"name": "AppArmor", "level": "WARNING", "detail": "x"}]}), "")
        if key == "verify-images":
            return R(0, json.dumps({"ok": True, "signature": {"ok": True}}), "")
        if key.startswith("scan "):
            code, out = SCAN_OUT[key[5:]]
            return R(code, out, "")
        if key == "run hello.py":
            return R(0, "report...\n" + "".join(cm.RAN) + "\n", "saferun: scan verdict PASS.\n")
        if key == "run evil.py":
            return R(1, "report...\n", "saferun: the scan found high-severity problems: the script was NOT run.\n")
        raise AssertionError(f"unexpected command {argv}")


def e2e(tmp_path, fake, **kw):
    env = {"PATH": "/usr/bin", "HOME": str(tmp_path / "realhome"), "SAFERUN_OSV_DB": "/real/osv", "PYTHONPATH": str(ROOT),
           "VIRTUAL_ENV": "/x", "XDG_DATA_HOME": "/real/data", "DOCKER_HOST": "unix:///var/run/docker.sock"}
    args = dict(tmp=tmp_path / "t", out_dir=tmp_path / "out", pypi=None, shared_docker=False, runner=fake, environ=env, root=ROOT)
    args.update(kw)
    (tmp_path / "t").mkdir(exist_ok=True)
    return cm.EndToEnd(**args)


def report(tmp_path):
    return json.loads((tmp_path / "out" / "report.json").read_text())


# ---- the run ----------------------------------------------------------------------------------------------------------------

def test_a_working_installation_passes_and_the_report_lists_every_step(tmp_path):
    fake = Fake()
    assert e2e(tmp_path, fake).run() == cm.EXIT_OK
    rep = report(tmp_path)
    assert rep["result"] == "PASS" and rep["mode"] == "fresh-docker" and rep["schema_version"] == 1
    names = [s["name"] for s in rep["steps"]]
    assert names[:2] == ["Docker is usable", "export the committed source"] and "saferun init --all" in names
    assert [n for n in names if n.startswith("scan: ")] == [f"scan: {s[0]}" for s in cm.SCANS]
    assert names[-3:] == ["run: clean script runs in the sandbox", "run: dangerous script is refused", "cleanup (list only, no --yes)"]
    assert all(s["status"] == "ok" and not s["problems"] for s in rep["steps"])
    assert rep["source"] == {"kind": "wheel", "version": "0.0.3", "commit": "c" * 40, "tree_dirty": False}
    assert rep["doctor_warnings"] == ["AppArmor: x"] and "left the analyzer image tagged" in rep["notes"][0]
    md = (tmp_path / "out" / "report.md").read_text()
    assert md.startswith("# SafeRun clean-machine end-to-end test: PASS") and "| saferun init --all |" in md and "Not covered" in md
    assert len(list((tmp_path / "out" / "logs").glob("*.stdout.txt"))) == len(rep["steps"])
    init = next(c for c in fake.calls if c["argv"][:2] == ["saferun", "init"])
    assert init["argv"] == ["saferun", "init", "--all"] and init["timeout"] >= 1800
    assert not any("--yes" in c["argv"] for c in fake.calls if c["argv"][:2] == ["saferun", "cleanup"])


def test_commands_run_isolated_from_any_real_installation(tmp_path):
    fake = Fake()
    e2e(tmp_path, fake).run()
    tmp = str(tmp_path / "t")
    for c in fake.calls:
        env = c["env"]
        assert not any(k.startswith(("SAFERUN_", "PYTHON", "VIRTUAL_ENV")) for k in env), env
        assert env["HOME"].startswith(tmp) and env["XDG_DATA_HOME"].startswith(tmp) and env["TMPDIR"].startswith(tmp)
        assert env["PATH"].split(os.pathsep)[0] == str(tmp_path / "t" / "venv" / "bin") and env["DOCKER_HOST"].startswith("unix://")
        assert str(c["cwd"]).startswith(tmp)
    saferun = [c for c in fake.calls if c["argv"][0] == "saferun"]
    assert saferun and all(str(c["cwd"]) == str(tmp_path / "t" / "work") for c in saferun)


def test_a_wrong_result_fails_the_run_and_later_steps_still_run(tmp_path):
    fake = Fake(over={"scan clean": R(2, scan_doc("WARNING", complete=False), "")})
    assert e2e(tmp_path, fake).run() == cm.EXIT_FAILED
    rep = report(tmp_path)
    (bad,) = [s for s in rep["steps"] if s["status"] != "ok"]
    assert bad["name"] == "scan: clean" and any("verdict 'WARNING', expected 'PASS'" in p for p in bad["problems"])
    assert rep["result"] == "FAIL" and rep["steps"][-1]["status"] == "ok"


@pytest.mark.parametrize("key, answer, problem", [
    ("init", R(1, "", "analyzer FAILED"), "exit code 1, expected 0"),
    ("init", R(None, "", "", timed_out=True), "timed out"),
    ("build", R(0, "", ""), "expected one saferun_cli wheel, found 0"),
    ("--version", R(0, "saferun 9.9.9\n", ""), "expected 'saferun 0.0.3'"),
    ("import", R(0, "/elsewhere/saferun/__init__.py\n", ""), "saferun imported from"),
])
def test_a_failed_required_step_stops_the_run(tmp_path, key, answer, problem):
    over = {key: answer}
    if key == "build":
        over["build"] = lambda argv: R(0, "", "")            # builds nothing
    fake = Fake(over=over)
    assert e2e(tmp_path, fake).run() == cm.EXIT_FAILED
    steps = report(tmp_path)["steps"]
    i = next(i for i, s in enumerate(steps) if s["status"] == "failed")
    assert any(problem in p for p in steps[i]["problems"]), steps[i]
    assert steps[i + 1:] and all(s["status"] == "not run" for s in steps[i + 1:])
    assert not any(c["argv"][:2] == ["saferun", "scan"] for c in fake.calls)


@pytest.mark.parametrize("key, answer, problem", [
    ("status", R(0, json.dumps({"components": [{"component": "analyzer", "state": "ready"}]}), ""), "analyzer is already ready"),
    ("doctor", R(1, json.dumps({"checks": [{"name": "Docker", "level": "FAIL", "detail": "down"}]}), ""), "doctor FAIL: Docker: down"),
    ("verify-images", R(0, json.dumps({"ok": True, "signature": {"ok": False}}), ""), "cosign signature was not verified"),
    ("scan dependency", R(2, scan_doc("WARNING", dep_status="incomplete"), ""), "dependency-vulnerabilities is 'incomplete'"),
    ("scan secret", R(1, "not json", ""), "the output is not JSON"),
    ("run hello.py", R(0, "report only\n", ""), "did not run"),
    ("run evil.py", R(1, "".join(cm.MUST_NOT_RUN), "NOT run"), "the script ran although"),
])
def test_each_expectation_is_checked(tmp_path, key, answer, problem):
    fake = Fake(over={key: answer})
    assert e2e(tmp_path, fake).run() == cm.EXIT_FAILED
    probs = [p for s in report(tmp_path)["steps"] for p in s["problems"]]
    assert any(problem in p for p in probs), probs


def test_a_printed_secret_fails_the_step_and_is_never_stored(tmp_path):
    run = e2e(tmp_path, Fake())
    run.runner.over["scan secret"] = lambda argv: R(1, scan_doc("FAIL", findings=[("hardcoded-secrets", "secrets.npm-access-token", "high", None)])
                                                    + run.token, "leaked " + run.token)
    assert run.run() == cm.EXIT_FAILED
    (bad,) = [s for s in report(tmp_path)["steps"] if s["status"] == "failed"]
    assert bad["name"] == "scan: secret" and any("fake token appeared" in p for p in bad["problems"])
    for f in (tmp_path / "out").rglob("*"):
        if f.is_file():
            assert run.token not in f.read_text()


# ---- the shared Docker daemon -------------------------------------------------------------------------------------------------

OLD = "sha256:" + "a" * 64


def test_refuses_when_a_real_installation_tag_exists(tmp_path, capsys):
    fake = Fake(tag=OLD)
    assert e2e(tmp_path, fake).run() == cm.EXIT_USAGE
    assert [c["argv"][:3] for c in fake.calls] == [["docker", "image", "inspect"]] and "--shared-docker" in capsys.readouterr().err
    assert not (tmp_path / "out" / "report.json").exists()


def test_shared_docker_restores_a_changed_tag(tmp_path):
    fake = Fake(tag=OLD)
    assert e2e(tmp_path, fake, shared_docker=True).run() == cm.EXIT_OK
    rep = report(tmp_path)
    assert fake.tag == OLD and ["docker", "tag", OLD, TAG] in [c["argv"] for c in fake.calls]
    assert rep["mode"] == "shared-docker" and rep["analyzer_tag"]["restored"] is True and "restored" in rep["notes"][-1]


def test_shared_docker_leaves_an_unchanged_tag_alone(tmp_path):
    fake = Fake(tag=OLD, init_tag=OLD)
    assert e2e(tmp_path, fake, shared_docker=True).run() == cm.EXIT_OK
    assert not any(c["argv"][:2] == ["docker", "tag"] for c in fake.calls)


def test_a_tag_that_cannot_be_restored_fails_the_run_and_says_how_to_fix_it(tmp_path):
    fake = Fake(tag=OLD, over={"docker tag": R(1, "", "denied")})
    assert e2e(tmp_path, fake, shared_docker=True).run() == cm.EXIT_FAILED
    rep = report(tmp_path)
    assert rep["result"] == "FAIL" and f"docker tag {OLD} {TAG}" in rep["notes"][-1]


# ---- install source, arguments, samples ----------------------------------------------------------------------------------------

def test_pypi_mode_installs_the_published_package_without_building(tmp_path):
    fake = Fake()
    assert e2e(tmp_path, fake, pypi="0.0.3").run() == cm.EXIT_OK
    argvs = [c["argv"] for c in fake.calls]
    assert any(a[-1] == "saferun-cli==0.0.3" for a in argvs) and not any(a[0] == "git" for a in argvs)
    assert report(tmp_path)["source"] == {"kind": "pypi", "version": "0.0.3"}


@pytest.mark.parametrize("bad", ["--index-url=http://x", "1.0; rm -rf /", "", "latest", "0.0.3 --pre"])
def test_bad_pypi_versions_are_refused(bad, monkeypatch):
    monkeypatch.setattr(cm.platform, "system", lambda: "Linux")
    assert cm.main([f"--pypi={bad}"]) == cm.EXIT_USAGE
    assert cm.main(["--pypi"]) == cm.EXIT_USAGE and cm.main(["--no-such-flag"]) == cm.EXIT_USAGE and cm.main(["--help"]) == cm.EXIT_OK


def test_only_linux_is_supported(monkeypatch):
    monkeypatch.setattr(cm.platform, "system", lambda: "Darwin")
    assert cm.main([]) == cm.EXIT_USAGE


def test_samples_hold_no_stored_secret_and_markers_prove_execution():
    src = SCRIPT.read_text()
    assert not re.search(r"npm_[a-z0-9]{36}", src, re.I) and src.isascii()
    tok = cm.fake_token()
    assert re.fullmatch(r"npm_[a-z0-9]{36}", tok) and tok != cm.fake_token()
    s = cm.samples(tok)
    assert tok in s["secret"]["deploy.js"] and chr(0x202E) in s["hidden-character"]["access.py"]
    assert s["suspicious-file"]["logo.png"].startswith(b"\x7fELF")
    for marker, name in ((cm.RAN, "hello.py"), (cm.MUST_NOT_RUN, "evil.py")):
        assert "".join(marker) not in cm.scripts()[name]               # only the printed output can contain the whole marker
    assert [s[0] for s in cm.SCANS] == list(s)


def test_venv_falls_back_to_virtualenv_only_without_ensurepip(tmp_path, monkeypatch):
    import builtins
    real_import = builtins.__import__

    def no_ensurepip(name, *a, **k):
        if name == "ensurepip":
            raise ImportError("no ensurepip")
        return real_import(name, *a, **k)
    monkeypatch.setattr(builtins, "__import__", no_ensurepip)
    monkeypatch.setattr(cm.shutil, "which", lambda n: "/usr/bin/virtualenv" if n == "virtualenv" else None)
    assert cm.venv_command(tmp_path / "v") == ["/usr/bin/virtualenv", "-p", sys.executable, str(tmp_path / "v")]
    monkeypatch.setattr(cm.shutil, "which", lambda n: None)
    assert cm.venv_command(tmp_path / "v") == [sys.executable, "-m", "venv", str(tmp_path / "v")]   # fails with Python's own clear message
    monkeypatch.setattr(builtins, "__import__", real_import)
    if importlib.util.find_spec("ensurepip"):
        assert cm.venv_command(tmp_path / "v")[1:3] == ["-m", "venv"]


def test_run_command_uses_no_terminal_and_enforces_the_time_limit(tmp_path):
    r = cm.run_command([sys.executable, "-c", "import sys; print(sys.stdin.isatty(), sys.stdin.read() == '')"], env=dict(os.environ),
                       cwd=tmp_path, timeout=30)
    assert r.exit_code == 0 and r.stdout.split() == ["False", "True"]
    t = cm.run_command([sys.executable, "-c", "import time; time.sleep(30)"], env=dict(os.environ), cwd=tmp_path, timeout=0.5)
    assert t.timed_out and t.exit_code is None
    missing = cm.run_command(["/nonexistent/saferun"], env=dict(os.environ), cwd=tmp_path, timeout=5)
    assert missing.exit_code is None and "FileNotFoundError" in missing.stderr


# ---- the workflow -------------------------------------------------------------------------------------------------------------

@pytest.fixture(scope="module")
def wf() -> str:
    return WORKFLOW.read_text()


def test_workflow_is_manual_only_read_only_pinned_and_never_publishes(wf):
    on = wf.split("\non:\n", 1)[1].split("\npermissions:", 1)[0]
    assert re.match(r"\s*workflow_dispatch:\n", on) and not re.search(r"^\s*(push|pull_request\w*|schedule):", on, re.M)
    assert wf.split("\npermissions:\n", 1)[1].split("\n\n", 1)[0].strip() == "contents: read"
    assert "secrets." not in wf and "id-token" not in wf and "packages:" not in wf
    uses = re.findall(r"^\s*(?:- )?uses: (\S+)", wf, re.M)
    assert uses and all(re.fullmatch(r"[\w./-]+@[0-9a-f]{40}", u) for u in uses), uses
    for forbidden in ("docker push", "docker login", "twine upload", "gh release", "git push", "git tag", "--shared-docker"):
        assert forbidden not in wf, forbidden


def test_workflow_passes_the_input_through_the_environment_only(wf):
    runs = re.findall(r"run: \|\n((?:\s{10,}.*\n)+)", wf)
    assert runs and not any("${{" in r for r in runs)                   # no expression inside a shell script (script injection)
    assert "PYPI_VERSION: ${{ inputs.pypi_version }}" in wf and "tools/e2e/clean_machine.py" in wf


def test_workflow_is_valid_yaml_on_a_fresh_linux_runner_and_uploads_the_report():
    ruamel = pytest.importorskip("ruamel.yaml")
    doc = ruamel.YAML(typ="safe").load(WORKFLOW.read_text())
    (job,) = doc["jobs"].values()
    assert job["runs-on"] == "ubuntu-24.04" and job["timeout-minutes"] <= 120
    up = [s for s in job["steps"] if "upload-artifact" in s.get("uses", "")]
    assert up and up[0]["if"] == "always()" and up[0]["with"]["path"] == "e2e-report/"


# ---- the samples against the scanner of this checkout ---------------------------------------------------------------------------

@pytest.mark.docker
def test_samples_give_the_expected_results_with_the_installed_scanner(tmp_path, ws_root):
    from test_adversarial import BUILT, HAVE_DB
    if not (BUILT and HAVE_DB):
        pytest.skip("needs the analyzer image and current OSV data (saferun init --all)")
    token = cm.fake_token()
    env = {k: v for k, v in os.environ.items() if not k.startswith("PYTHON")} | {"TMPDIR": str(ws_root), "NO_COLOR": "1"}
    work = tmp_path / "work"
    for name, files in cm.samples(token).items():
        cm.write_tree(work / name, files)
    cm.write_tree(work / "scripts", cm.scripts())
    for name, expect, check in cm.SCANS:
        r = cm.run_command([sys.executable, "-m", "saferun", "scan", str(work / name), "--format", "json"], env=env, cwd=ROOT, timeout=600)
        assert r.exit_code in expect and check(r) == [], (name, r.exit_code, check(r) if r.stdout else r.stderr[-500:])
        assert token not in r.stdout + r.stderr
    ok = cm.run_command([sys.executable, "-m", "saferun", "run", str(work / "scripts" / "hello.py")], env=env, cwd=ROOT, timeout=600)
    assert ok.exit_code == 0 and cm.ran_check(ok) == [], ok.stderr[-500:]
    no = cm.run_command([sys.executable, "-m", "saferun", "run", str(work / "scripts" / "evil.py")], env=env, cwd=ROOT, timeout=600)
    assert no.exit_code == 1 and cm.refused_check(no) == []
    assert list(ws_root.iterdir()) == []
