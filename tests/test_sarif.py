"""`saferun scan PATH --format sarif`: SARIF 2.1.0 built from the same report as --format json (saferun/sarif.py)."""
import json
import tomllib
from datetime import date
from pathlib import Path

import pytest

from conftest import require_image
from saferun import __version__, cli, sarif
from saferun.engine.accept import AcceptedFinding, AcceptEntry
from saferun.engine.model import CheckResult, CheckStatus, Finding, PackageRef, Severity, ValidationReport, Verdict
from saferun.sandbox.profiles import PYTHON

ROOT = Path(__file__).resolve().parent.parent
ESC, RLO, TAG_A, E_ACUTE = chr(0x1B), chr(0x202E), chr(0xE0041), chr(0xE9)
LEVELS = {"none", "note", "warning", "error"}


def finding(rule="saferun.python.dynamic-code-execution", sev=Severity.HIGH, path="app.py", line=3, **kw):
    kw.setdefault("message", "eval() runs text as code")
    return Finding(check=kw.pop("check", "python-analysis"), rule_id=rule, severity=sev, path=path, line=line, **kw)


def report(*findings, checks=None, verdict=Verdict.FAIL, complete=True, **kw):
    checks = checks if checks is not None else [CheckResult("python-analysis", CheckStatus.FINDINGS if findings else CheckStatus.PASSED,
                                                            findings=list(findings))]
    return ValidationReport(verdict=verdict, reasons=["a reason"], complete=complete, checks=checks, **kw)


def doc(rep):
    d = json.loads(sarif.render_sarif(rep))
    assert d["version"] == "2.1.0" and d["$schema"] == sarif.SARIF_SCHEMA and len(d["runs"]) == 1
    return d["runs"][0]


def test_structure_has_what_github_requires():
    rep = report(finding(), finding("saferun.python.subprocess-shell-true", Severity.MEDIUM, "x/y.py", 9, explanation="plain words"),
                 finding("GHSA-x84v-xcm2-53pg", Severity.MEDIUM, "requirements.txt", None, check="dependency-scan", category="dependency",
                         message="requests 2.19.1: leak", package=PackageRef("requests", "2.19.1", "PyPI")))
    run = doc(rep)
    driver = run["tool"]["driver"]
    assert driver["name"] == "SafeRun" and driver["version"] == __version__ and driver["informationUri"] == sarif.INFORMATION_URI
    assert "semanticVersion" not in driver            # a dev version would not be SemVer; GitHub uses `version` when it is absent
    rules = driver["rules"]
    assert [r["id"] for r in rules] == ["saferun.python.dynamic-code-execution", "saferun.python.subprocess-shell-true", "GHSA-x84v-xcm2-53pg"]
    for r in rules:
        for key in ("shortDescription", "fullDescription", "help"):
            assert 0 < len(r[key]["text"]) <= 1024
        assert r["defaultConfiguration"]["level"] in LEVELS
        assert r["properties"]["tags"][0] == "security" and len(r["properties"]["tags"]) <= 20
    assert len(run["results"]) == 3
    for res in run["results"]:
        assert res["message"]["text"] and res["level"] in LEVELS
        assert rules[res["ruleIndex"]]["id"] == res["ruleId"]
        uri = res["locations"][0]["physicalLocation"]["artifactLocation"]
        assert uri["uriBaseId"] == "%SRCROOT%" and not uri["uri"].startswith("/")
    assert rules[1]["help"]["text"] == "plain words" and rules[1]["fullDescription"]["text"] == "plain words"
    assert rules[0]["help"]["text"] == "eval() runs text as code"       # no explanation: the message is used, never an empty string


@pytest.mark.parametrize("sev, level, score", [
    (Severity.CRITICAL, "error", "9.5"), (Severity.HIGH, "error", "8.0"), (Severity.MEDIUM, "warning", "5.5"),
    (Severity.UNKNOWN, "warning", "5.5"), (Severity.LOW, "note", "2.0"), (Severity.INFO, "note", None)])
def test_severity_mapping(sev, level, score):
    run = doc(report(finding(sev=sev)))
    assert run["results"][0]["level"] == level
    rule = run["tool"]["driver"]["rules"][0]
    assert rule["defaultConfiguration"]["level"] == level and rule["properties"].get("security-severity") == score
    if score:
        assert 0.0 < float(score) <= 10.0


def test_rules_are_listed_once_with_the_worst_severity():
    run = doc(report(finding(sev=Severity.LOW, message="a"), finding(sev=Severity.HIGH, line=8, message="b"),
                     finding("other.rule", Severity.MEDIUM, message="same"), finding("other.rule", Severity.MEDIUM, line=4, message="same")))
    rules = run["tool"]["driver"]["rules"]
    assert [r["id"] for r in rules] == ["saferun.python.dynamic-code-execution", "other.rule"]
    assert [r["ruleIndex"] for r in run["results"]] == [0, 0, 1, 1]
    assert [r["level"] for r in run["results"]] == ["note", "error", "warning", "warning"]
    assert rules[0]["properties"]["security-severity"] == "8.0" and rules[0]["defaultConfiguration"]["level"] == "error"
    assert rules[0]["shortDescription"]["text"] == "python-analysis: saferun.python.dynamic-code-execution"   # messages differ
    assert rules[1]["shortDescription"]["text"] == "same"


@pytest.mark.parametrize("path, uri", [
    ("app.py", "app.py"), ("src/a b.py", "src/a%20b.py"), ("x?y.py", "x%3Fy.py"), (f"d/{E_ACUTE}.py", "d/%C3%A9.py"),
    ("a:b.py", "a%3Ab.py"), ("100%.py", "100%25.py"), ("#x.py", "%23x.py"),
    ("/etc/passwd", None), ("../x.py", None), ("a/../b.py", None), ("./a.py", None), ("C:/x.py", None), ("C:\\x.py", None),
    ("c:", None), ("a//b.py", None), ("dir/", None), ("", None), (None, None)])
def test_paths_are_relative_and_uri_encoded(path, uri):
    assert sarif.artifact_uri(path) == uri
    res = doc(report(finding(path=path)))["results"][0]
    if uri is None:
        assert "locations" not in res
    else:
        assert res["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == uri


@pytest.mark.parametrize("line, end, region", [
    (None, None, None), (0, None, None), (-1, 5, None), (3, None, {"startLine": 3}), (3, 3, {"startLine": 3}),
    (3, 7, {"startLine": 3, "endLine": 7}), (7, 3, {"startLine": 7})])
def test_regions_only_when_the_line_is_known(line, end, region):
    phys = doc(report(finding(line=line, end_line=end)))["results"][0]["locations"][0]["physicalLocation"]
    assert phys.get("region") == region


def test_hostile_text_never_appears_raw_or_escaped():
    bad = f"x{ESC}[2J{RLO}evil{TAG_A}\r\nline"
    f = finding(rule=f"r{ESC}{RLO}", path=f"p{RLO}.py", message=bad, explanation=bad, cwe=(bad,), check=f"c{ESC}",
                package=PackageRef(bad, bad, bad), vulnerability_ids=(bad,), fixed_versions=(bad,))
    checks = [CheckResult(f"c{ESC}", CheckStatus.ERROR, findings=[f], detail=bad)]
    acc = [AcceptedFinding(finding(message=bad), AcceptEntry(id=bad, reason=bad, expires=date(2099, 1, 1)))]
    out = sarif.render_sarif(ValidationReport(Verdict.WARNING, [bad], False, checks, accepted=acc, accept_notes=[bad]))
    for needle in (ESC, RLO, TAG_A, "\r", "\\u001b", "\\u202e", "\\udb40", "\\r"):
        assert needle not in out.lower()
    json.loads(out)


def test_accepted_findings_are_suppressed_results():
    acc = AcceptedFinding(finding("GHSA-aaaa-bbbb-cccc", Severity.HIGH, "requirements.txt", None, category="dependency", check="dependency-scan"),
                          AcceptEntry(id="GHSA-aaaa-bbbb-cccc", reason="not reachable from our code", expires=date(2099, 1, 31)))
    run = doc(report(finding(), accepted=[acc], accept_notes=["entry X expired"]))
    plain, suppressed = run["results"]
    assert "suppressions" not in plain
    assert suppressed["ruleId"] == "GHSA-aaaa-bbbb-cccc" and suppressed["suppressions"] == [{
        "kind": "external", "status": "accepted", "justification": "not reachable from our code",
        "properties": {"accepted_id": "GHSA-aaaa-bbbb-cccc", "expires": "2099-01-31"}}]
    assert run["tool"]["driver"]["rules"][suppressed["ruleIndex"]]["helpUri"] == "https://osv.dev/vulnerability/GHSA-aaaa-bbbb-cccc"
    assert run["properties"]["saferun"]["accept_notes"] == ["entry X expired"]


def test_unfinished_checks_are_notifications_and_the_verdict_is_kept():
    checks = [CheckResult(s.value, s, detail=f"why {s.value}") for s in CheckStatus]
    run = doc(report(checks=checks, verdict=Verdict.WARNING, complete=False))
    got = {n["properties"]["check"]: (n["level"], n["message"]["text"]) for n in run["invocations"][0]["toolExecutionNotifications"]}
    assert got == {"error": ("error", "check error error: why error"), "timeout": ("error", "check timeout timeout: why timeout"),
                   "unavailable": ("error", "check unavailable unavailable: why unavailable"),
                   "incomplete": ("warning", "check incomplete incomplete: why incomplete"),
                   "skipped": ("warning", "check skipped skipped: why skipped")}
    assert run["invocations"][0]["executionSuccessful"] is True and run["results"] == []
    assert run["properties"]["saferun"] == {"schema_version": 1, "verdict": "WARNING", "complete": False, "reasons": ["a reason"],
                                            "checks": [{"name": s.value, "status": s.value} for s in CheckStatus]}
    assert "accept_notes" not in run["properties"]["saferun"]


def test_complete_scan_has_no_notifications():
    run = doc(report(verdict=Verdict.PASS))
    assert run["invocations"][0]["toolExecutionNotifications"] == [] and run["results"] == [] and run["tool"]["driver"]["rules"] == []


def test_finding_without_a_file_has_no_location_but_is_listed():
    run = doc(report(finding(path=None, line=None)))
    assert len(run["results"]) == 1 and "locations" not in run["results"][0]


def test_dependency_details_and_help_link():
    f = finding("PYSEC-2018-28", Severity.MEDIUM, "requirements.txt", None, check="dependency-scan", category="dependency",
                package=PackageRef("requests", "2.19.1", "PyPI"), vulnerability_ids=("PYSEC-2018-28", "CVE-2018-18074"),
                fixed_versions=("2.20.0",), fix_kind="minor")
    odd = finding("weird/id", Severity.LOW, "requirements.txt", None, category="dependency", check="dependency-scan")
    run = doc(report(f, odd))
    assert run["results"][0]["properties"] == {
        "check": "dependency-scan", "category": "dependency", "severity": "medium", "package": {"name": "requests", "version": "2.19.1", "ecosystem": "PyPI"},
        "vulnerability_ids": ["PYSEC-2018-28", "CVE-2018-18074"], "fixed_versions": ["2.20.0"], "fix_kind": "minor"}
    rules = run["tool"]["driver"]["rules"]
    assert rules[0]["helpUri"] == "https://osv.dev/vulnerability/PYSEC-2018-28" and "helpUri" not in rules[1]
    assert "security" in rules[0]["properties"]["tags"] and "dependency" in rules[0]["properties"]["tags"]


def test_code_rules_have_no_help_link_and_cwe_tags():
    run = doc(report(finding(cwe=("CWE-95: Improper Neutralization", "cwe-78", "CWE-95", "nonsense")),
                     finding(line=9, cwe=tuple(f"CWE-{i}" for i in range(100, 130)))))
    rule = run["tool"]["driver"]["rules"][0]
    tags = rule["properties"]["tags"]
    assert "helpUri" not in rule and tags[:4] == ["security", "code", "external/cwe/cwe-95", "external/cwe/cwe-78"]
    assert len(tags) == sarif.MAX_TAGS


def test_long_texts_stay_within_githubs_limits():
    run = doc(report(finding(message="m" * 5000, explanation="e" * 5000)))
    rule = run["tool"]["driver"]["rules"][0]
    assert all(len(rule[k]["text"]) <= 1024 for k in ("shortDescription", "fullDescription", "help"))


def test_output_is_deterministic():
    rep = report(finding(), finding("b", Severity.LOW, "z.py", 1))
    assert sarif.render_sarif(rep) == sarif.render_sarif(rep)


def test_information_uri_is_the_projects_homepage():
    meta = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    assert sarif.INFORMATION_URI == meta["project"]["urls"]["Homepage"]


@pytest.mark.parametrize("verdict, code", [(Verdict.PASS, 0), (Verdict.FAIL, 1), (Verdict.WARNING, 2)])
def test_cli_sarif_has_the_same_exit_code_as_json(tmp_path, monkeypatch, capsys, verdict, code):
    rep = report(*([finding()] if verdict is Verdict.FAIL else []), verdict=verdict, complete=verdict is Verdict.PASS)
    monkeypatch.setattr(cli, "validate_project", lambda path, options: rep)
    assert cli.main(["scan", str(tmp_path), "--format", "json"]) == code
    assert json.loads(capsys.readouterr().out)["verdict"] == verdict.value
    assert cli.main(["scan", str(tmp_path), "--format", "sarif"]) == code
    out = capsys.readouterr().out
    assert json.loads(out)["runs"][0]["properties"]["saferun"]["verdict"] == verdict.value and out == sarif.render_sarif(rep)


def test_cli_sarif_fatal_error_writes_no_sarif(tmp_path, monkeypatch, capsys):
    def boom(path, options):
        raise RuntimeError("bug")
    monkeypatch.setattr(cli, "validate_project", boom)
    assert cli.main(["scan", str(tmp_path), "--format", "sarif"]) == cli.EXIT_FATAL
    assert capsys.readouterr().out == ""


@pytest.mark.parametrize("command", [["status"], ["doctor"], ["verify-images"], ["check-names", "x"]])
def test_sarif_is_offered_by_scan_only(command):
    with pytest.raises(SystemExit) as e:
        cli.build_parser().parse_args([*command, "--format", "sarif"])
    assert e.value.code == cli.EXIT_USAGE


@pytest.mark.docker
def test_real_scan_as_sarif(tmp_path, ws_root, capsys):
    from test_adversarial import BUILT
    require_image(PYTHON.image)
    if not BUILT:
        pytest.skip("needs the verified analyzer image (saferun init)")
    proj = tmp_path / "proj"
    (proj / "src dir").mkdir(parents=True)
    (proj / "src dir" / "bad.py").write_text("import sys\n\nresult = eval(sys.argv[1])\n")
    (proj / "ok.py").write_text("print('hello')\n")
    rc = cli.main(["scan", str(proj), "--format", "sarif", "--no-dependency-scan", "--color", "never"])
    run = json.loads(capsys.readouterr().out)["runs"][0]
    assert rc == cli.EXIT_FAIL and run["properties"]["saferun"]["verdict"] == "FAIL"
    hits = [r for r in run["results"] if r["ruleId"] == "saferun.python.dynamic-code-execution"]
    assert len(hits) == 1 and hits[0]["level"] == "error"
    phys = hits[0]["locations"][0]["physicalLocation"]
    assert phys["artifactLocation"]["uri"] == "src%20dir/bad.py" and phys["region"]["startLine"] == 3
    rule = run["tool"]["driver"]["rules"][hits[0]["ruleIndex"]]
    assert rule["properties"]["security-severity"] == "8.0" and rule["help"]["text"].startswith("eval() and exec()")
    notes = run["invocations"][0]["toolExecutionNotifications"]
    assert [(n["properties"]["check"], n["level"]) for n in notes] == [("dependency-vulnerabilities", "warning")]
