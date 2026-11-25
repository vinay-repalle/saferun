"""Check `hidden-characters`: bidi controls, invisible and tag characters, look-alike Python names (driver in the python sandbox image).

Hidden characters are built with chr() so that this file itself contains none. Rule logic is tested by running the fixed driver on the
host against temporary files (a POSIX shortcut: the real run is in a Linux container, covered by the docker tests at the end).
"""
import json
import os
import subprocess
import sys
import time
from types import SimpleNamespace

import pytest

from conftest import require_image
from engine_helpers import make_ctx
from saferun import cli, runcmd, ui
from saferun.engine import CheckStatus, Severity, ValidationOptions, Verdict, filecheck, validate_project
from saferun.engine import hiddenchars as hc
from saferun.engine.explain import explain
from saferun.engine.model import Finding, clean_text
from saferun.sandbox import SandboxError
from saferun.sandbox.profiles import PYTHON
from test_explanations import FORBIDDEN

RLO, LRI, PDI, LRE = chr(0x202E), chr(0x2066), chr(0x2069), chr(0x202A)
ZWSP, ZWNJ, ZWJ, WJ, BOM = chr(0x200B), chr(0x200C), chr(0x200D), chr(0x2060), chr(0xFEFF)
TAG_A, TAG_B = chr(0xE0041), chr(0xE0042)
HIDDEN = (RLO, LRI, PDI, LRE, ZWSP, ZWNJ, ZWJ, WJ, BOM, TAG_A, TAG_B)
MAN, LAPTOP, FE0F, SKIN = chr(0x1F468), chr(0x1F4BB), chr(0xFE0F), chr(0x1F3FD)
PERSIAN = chr(0x0645) + chr(0x06CC) + ZWNJ + chr(0x062E) + chr(0x0648)     # a word that needs U+200C between two letters
MICRO = chr(0x00B5)                                                          # NFKC: GREEK SMALL LETTER MU
CAFE = "caf" + chr(0x00E9)                                                   # stable under NFKC


def fw(s: str) -> str:
    """Full-width letters: Python reads fw("eval") as eval."""
    return "".join(chr(ord(c) + 0xFEE0) for c in s)


def no_hidden(text: str) -> bool:
    return not any(ch in text for ch in HIDDEN) and not any(0xE0000 <= ord(ch) <= 0xE007F for ch in text)


posix_only = pytest.mark.skipif(os.name == "nt", reason="the driver runs in a Linux container; running it on the host is a POSIX shortcut")


def write(proj, files: dict):
    for name, content in files.items():
        p = proj / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(content if isinstance(content, bytes) else content.encode("utf-8"))
    return proj


def host_run(tmp_path, files: dict, mod=hc):
    """Run the fixed driver on the host against `files`; returns the parsed result (the same parser as the real check)."""
    proj = write(tmp_path / "proj", files)
    driver = mod.DRIVER.replace("'/workspace'", repr(str(proj)), 1)
    r = subprocess.run([sys.executable, "-I", "-c", driver], capture_output=True, text=True, timeout=120)
    assert r.returncode == 0, r.stderr[-2000:]
    rel = sorted(p.relative_to(proj).as_posix() for p in proj.rglob("*") if p.is_file())
    return mod.parse_output(r.stdout, filecheck.targets(rel))


def by(findings):
    return {(f.path, f.line, f.rule_id.split(".", 1)[1]): f for f in findings}


# ---- rules (driver on the host) ---------------------------------------------------------------------------------------------

@posix_only
def test_bidi_controls_high_in_python_files_medium_elsewhere(tmp_path):
    trojan = f"access = 'user'\nif access != 'none{RLO} {LRI}# admin{PDI} {LRI}':\n    pass\n"
    found, problems, more, done = host_run(tmp_path, {"trojan.py": trojan, "stub.pyi": f"x: int  # {LRE}\n", "notes.md": f"a\nb\nc{RLO}\n"})
    f = by(found)
    assert set(f) == {("trojan.py", 2, "bidi-control"), ("stub.pyi", 1, "bidi-control"), ("notes.md", 3, "bidi-control")}
    assert f["trojan.py", 2, "bidi-control"].severity is Severity.HIGH and f["stub.pyi", 1, "bidi-control"].severity is Severity.HIGH
    assert f["notes.md", 3, "bidi-control"].severity is Severity.MEDIUM
    msg = f["trojan.py", 2, "bidi-control"].message
    assert "U+202E RIGHT-TO-LEFT OVERRIDE, U+2066 LEFT-TO-RIGHT ISOLATE, U+2069 POP DIRECTIONAL ISOLATE" in msg and no_hidden(msg)
    assert all(x.category == "hidden-character" and x.check == hc.NAME for x in found)
    assert problems == [] and more == 0 and done["count"] == 3 and done["text"] == 3


@posix_only
def test_tag_characters_high_in_python_files_medium_elsewhere(tmp_path):
    found, *_ = host_run(tmp_path, {"a.py": f"x = 1  # ok{TAG_A}{TAG_B}\n", "AGENTS.md": f"Be helpful.{TAG_A}\n"})
    f = by(found)
    assert f["a.py", 1, "tag-character"].severity is Severity.HIGH and f["AGENTS.md", 1, "tag-character"].severity is Severity.MEDIUM
    assert "U+E0041 TAG LATIN CAPITAL LETTER A, U+E0042 TAG LATIN CAPITAL LETTER B" in f["a.py", 1, "tag-character"].message


@posix_only
def test_invisible_characters_and_what_is_not_flagged(tmp_path):
    found, *_ = host_run(tmp_path, {
        "zw.txt": f"zero{ZWSP}width\nword{WJ}joiner\nmid{BOM}dle\njoin{ZWJ}ascii\n",
        "bom-start.txt": f"{BOM}a normal UTF-8 file with a byte order mark\n",
        "bom-start.py": f"{BOM}x = 1\n",
        "emoji.md": f"dev {MAN}{ZWJ}{LAPTOP}, skin {MAN}{SKIN}{ZWJ}{LAPTOP}, heart {chr(0x2764)}{FE0F}{ZWJ}{chr(0x1F525)}\n",
        "persian.md": f"{PERSIAN}\n",
        "edge.txt": f"{ZWJ}start\nend{ZWJ}",
    })
    f = by(found)
    assert set(f) == {("zw.txt", 1, "invisible"), ("zw.txt", 2, "invisible"), ("zw.txt", 3, "invisible"), ("zw.txt", 4, "invisible"),
                      ("edge.txt", 1, "invisible"), ("edge.txt", 2, "invisible")}
    assert "U+200B ZERO WIDTH SPACE" in f["zw.txt", 1, "invisible"].message and "U+FEFF ZERO WIDTH NO-BREAK SPACE" in f["zw.txt", 3, "invisible"].message
    assert all(x.severity is Severity.MEDIUM for x in found)


@posix_only
def test_lookalike_identifiers(tmp_path):
    src = (f"x = {fw('eval')}('1')\n{MICRO} = 2\n{CAFE} = 3\ns = '{fw('exec')}'  # {fw('open')}\ny = {fw('eval')}('2')\n"
           f"{fw('print')}(x)\n")
    found, *_ = host_run(tmp_path, {"look.py": src, "look.txt": src, "look.pyi": f"{fw('vars')}: int\n"})
    f = by(found)
    assert set(f) == {("look.py", 1, "lookalike-identifier"), ("look.py", 2, "lookalike-identifier"), ("look.py", 6, "lookalike-identifier"),
                      ("look.pyi", 1, "lookalike-identifier")}       # strings, comments, NFKC-stable names and non-Python files: not flagged
    ev, mu, pr = f["look.py", 1, "lookalike-identifier"], f["look.py", 2, "lookalike-identifier"], f["look.py", 6, "lookalike-identifier"]
    assert ev.severity is Severity.HIGH and "reads as 'eval'" in ev.message and "on 2 line(s)" in ev.message
    assert "U+FF41 FULLWIDTH LATIN SMALL LETTER A" in ev.message and fw("eval") not in ev.message
    assert mu.severity is Severity.MEDIUM and "U+00B5 MICRO SIGN" in mu.message and "reads as '\\u03bc'" in mu.message and mu.message.isascii()
    assert pr.severity is Severity.MEDIUM and "reads as 'print'" in pr.message
    assert f["look.pyi", 1, "lookalike-identifier"].severity is Severity.HIGH


def test_the_high_list_is_exactly_the_approved_one():
    assert hc.HIGH_NAMES == {"eval", "exec", "compile", "__import__", "open", "getattr", "setattr", "delattr", "globals", "locals",
                             "vars", "breakpoint", "__builtins__"}


@posix_only
@pytest.mark.parametrize("name", sorted(hc.HIGH_NAMES))
def test_every_high_name_is_high(tmp_path, name):
    written = "__" + fw(name.strip("_")) + "__" if name.startswith("__") else fw(name)
    (f,) = host_run(tmp_path, {"m.py": f"z = {written}\n"})[0]
    assert f.severity is Severity.HIGH and f"reads as '{name}'" in f.message


@posix_only
def test_declared_encodings_utf16_non_utf8_and_binary(tmp_path):
    found, problems, more, done = host_run(tmp_path, {
        "u7.py": b"# coding: utf-7\ns = '+IC4-'\n",                       # Python 3.12 runs this file; +IC4- is U+202E
        "u16.txt": (BOM + f"a\nb{RLO}\n").encode("utf-16-le"),
        "u16be.txt": (BOM + f"{TAG_A}\n").encode("utf-16-be"),
        "latin.txt": b"caf\xe9 \xff\xfe garbage\n" + f"x{RLO}\n".encode(),  # invalid UTF-8 on line 1, a real RLO on line 2
        "blob.bin": b"\x00\x01\x02" + RLO.encode() * 3,                   # binary: not checked
        "nul.py": b"x = 1\x00\n" + f"y{RLO} = 2\n".encode(),               # Python files are always read as text
    })
    f = by(found)
    assert set(f) == {("u7.py", 2, "bidi-control"), ("u16.txt", 2, "bidi-control"), ("u16be.txt", 1, "tag-character"),
                      ("latin.txt", 2, "bidi-control"), ("nul.py", 2, "bidi-control")}
    assert f["u7.py", 2, "bidi-control"].severity is Severity.HIGH and "U+202E" in f["u7.py", 2, "bidi-control"].message
    assert done["binary"] == 1 and done["text"] == 5 and problems == []


@posix_only
def test_broken_python_file_is_still_checked(tmp_path):
    found, *_ = host_run(tmp_path, {"broken.py": f"x = {fw('eval')}('1')\ndef f(:\n  y{ZWSP} = 1\n"})
    assert set(by(found)) == {("broken.py", 1, "lookalike-identifier"), ("broken.py", 3, "invisible")}


@posix_only
def test_per_file_cap_and_code_point_list_cap(tmp_path):
    many = "".join(f"line{ZWSP}\n" for _ in range(25)) + f"b{RLO}\n" * 3
    tags = "".join(chr(0xE0061 + i) for i in range(8))
    found, problems, more, _ = host_run(tmp_path, {"many.txt": many, "tags.txt": f"x{tags}\n"})
    rules = [f.rule_id for f in found if f.path == "many.txt"]
    assert rules.count("hidden-characters.invisible") == hc.CAP_PER_FILE == 20 and rules.count("hidden-characters.bidi-control") == 3
    assert more == 5
    (t,) = [f for f in found if f.path == "tags.txt"]
    assert t.message.count("U+E00") == hc.SHOWN_CODE_POINTS and "and 3 more" in t.message


@posix_only
def test_skipped_folders_are_not_walked(tmp_path):
    files = {f"{d}/x.py": f"a{RLO}\n" for d in filecheck.SKIP_DIRS} | {"deep/venv/y.txt": f"{RLO}\n", "ok.txt": "plain\n"}
    found, problems, more, done = host_run(tmp_path, files)
    assert found == [] and done["count"] == 1


@posix_only
def test_odd_file_names_are_reported_without_raw_characters(tmp_path):
    names = ["a\nb.txt", "esc\x1b[31mred.txt", f"rtl{RLO}gpj.py", f"zero{ZWSP}width.txt", f"tag{TAG_A}.md", "sp ace'q\"uote.txt", "x" * 200 + ".txt"]
    found, *_ = host_run(tmp_path, {n: f"hidden{RLO}\n" for n in names})
    assert len(found) == len(names)
    assert all(no_hidden(f.path) and "\x1b" not in f.path and no_hidden(f.message) for f in found)


# ---- parser and statuses (canned driver output) -----------------------------------------------------------------------------

def L(**o):
    return json.dumps(o)


def DONE(n=2, **kw):
    return L(**{"done": True, "count": n, "truncated": False, "text": n, "binary": 0} | kw)


HIT = L(file="a.py", hits=[["bidi-control", 3, [0x202E], 0]], names=[], more=0)


def sb(stdout="", exit_code=0, **kw):
    calls = []

    def fake(project, command, limits=None, image=None, **_):
        calls.append({"command": command, "image": image})
        return SimpleNamespace(exit_code=exit_code, stdout=stdout, stderr=kw.get("stderr", ""), timed_out=kw.get("timed_out", False),
                               oom_killed=kw.get("oom_killed", False), output_truncated=kw.get("output_truncated", False))
    fake.calls = calls
    return fake


def run(tmp_path, sandbox, files=("a.py", "b.md"), available=lambda i: None, mod=hc, **kw):
    return mod.run_check(make_ctx(tmp_path, files, sandbox=sandbox, image_available=available, **kw))


def test_canned_finding_and_clean(tmp_path):
    res = run(tmp_path, sb("\n".join([HIT, DONE()])))
    (f,) = res.findings
    assert res.status is CheckStatus.FINDINGS and (f.path, f.line, f.severity, f.rule_id) == ("a.py", 3, Severity.HIGH, "hidden-characters.bidi-control")
    assert run(tmp_path, sb(DONE())).status is CheckStatus.PASSED
    assert "2 file(s) looked at: 2 text file(s) checked, 0 binary file(s) not checked" in run(tmp_path, sb(DONE())).notes[0]


@pytest.mark.parametrize("stdout", [
    "", "junk", "[]", HIT, L(weird=1), DONE(3), DONE(1), DONE(2, truncated=True), DONE(2, text=None),
    "\n".join([L(file="zzz.py", hits=[], names=[], more=0), DONE()]),
    "\n".join([HIT, HIT, DONE()]),
    "\n".join([DONE(), HIT]),
    "\n".join([L(file="a.py", hits=[["bidi-control", 3, [0x41], 0]], names=[], more=0), DONE()]),            # not a bidi code point
    "\n".join([L(file="a.py", hits=[["invisible", 3, [0x202E], 0]], names=[], more=0), DONE()]),           # wrong rule for it
    "\n".join([L(file="a.py", hits=[["bidi-control", 3, [0x202E] * 6, 0]], names=[], more=0), DONE()]),    # more than 5 listed
    "\n".join([L(file="a.py", hits=[["bidi-control", 3, [], 0]], names=[], more=0), DONE()]),
    "\n".join([L(file="a.py", hits=[["bidi-control", 0, [0x202E], 0]], names=[], more=0), DONE()]),
    "\n".join([L(file="a.py", hits=[["bidi-control", True, [0x202E], 0]], names=[], more=0), DONE()]),
    "\n".join([L(file="a.py", hits=[["nope", 3, [0x202E], 0]], names=[], more=0), DONE()]),
    "\n".join([L(file="a.py", hits=[["bidi-control", 3, [0x202E], -1]], names=[], more=0), DONE()]),
    "\n".join([L(file="a.py", hits=[], names=[["not an identifier", 1, 1, [0xFF45], 0]], more=0), DONE()]),
    "\n".join([L(file="a.py", hits=[], names=[["eval", 1, 1, [0x41], 0]], more=0), DONE()]),
    "\n".join([L(file="a.py", hits=[], names=[["eval", 1, 1, [0x110000], 0]], more=0), DONE()]),
    "\n".join([L(file="a.py", hits=[], names=[], more=-1), DONE()]),
    "\n".join([L(file="a.py", hits={}, names=[], more=0), DONE()]),
    "\n".join([L(file="a.py", skipped="other"), DONE()]),
])
def test_unusable_output_is_error_never_clean(tmp_path, stdout):
    res = run(tmp_path, sb(stdout))
    assert res.status is CheckStatus.ERROR and not res.findings and "driver output unusable" in res.detail


def test_problems_and_file_cap_are_incomplete_and_findings_are_kept(tmp_path, monkeypatch):
    res = run(tmp_path, sb("\n".join([HIT, L(file="b.md", skipped="too-large"), DONE()])))
    assert res.status is CheckStatus.INCOMPLETE and len(res.findings) == 1 and "b.md: not checked (text file larger than 5 MB)" in res.errors[0]
    res = run(tmp_path, sb("\n".join([L(file="b.md", failed="PermissionError"), DONE()])))
    assert res.status is CheckStatus.INCOMPLETE and "could not be read (PermissionError)" in res.errors[0]
    monkeypatch.setattr(filecheck, "MAX_FILES", 1)
    res = run(tmp_path, sb(DONE(1, truncated=True)))
    assert res.status is CheckStatus.INCOMPLETE and "more than 1 files" in res.detail


def test_finding_caps_are_counted_not_dropped(tmp_path):
    hits = [["invisible", i, [0x200B], 0] for i in range(1, 4)]
    res = run(tmp_path, sb("\n".join([L(file="a.py", hits=hits, names=[], more=7), DONE()])), max_findings=2)
    assert len(res.findings) == 2 and res.truncated_findings == 1 + 7 and res.status is CheckStatus.FINDINGS


def test_failure_modes(tmp_path):
    assert run(tmp_path, sb(timed_out=True, exit_code=137)).status is CheckStatus.TIMEOUT
    for kw in ({"oom_killed": True}, {"output_truncated": True}, {"exit_code": 1}):
        assert run(tmp_path, sb("\n".join([HIT, DONE()]), **kw)).status is CheckStatus.ERROR

    def boom(*a, **k):
        raise SandboxError("nope")
    assert run(tmp_path, boom).status is CheckStatus.ERROR


def test_unavailable_and_not_applicable(tmp_path):
    def no(i):
        raise SandboxError("no docker")
    s = sb()
    assert run(tmp_path, s, available=no).status is CheckStatus.UNAVAILABLE and not s.calls
    assert run(tmp_path, s, files=["venv/a.py", ".git/HEAD", "node_modules/x/y.js"]).status is CheckStatus.NOT_APPLICABLE and not s.calls


def test_fixed_driver_in_python_image_no_project_data_in_argv(tmp_path):
    s = sb(DONE(3))
    run(tmp_path, s, files=["a.py", "b.md", "evil'; import os.py"])
    c = s.calls[0]
    assert c["image"] == PYTHON.image and c["command"] == ["python", "-I", "-c", hc.DRIVER] and "evil" not in c["command"][3]
    assert hc.DRIVER.isascii()                                              # the driver source itself contains no hidden character
    for bad in ("exec(", "eval(", "import_module", "__import__(", "subprocess", "socket", "urllib", "pickle"):
        assert bad not in hc.DRIVER
    assert run(tmp_path, sb(DONE())).tool == "unicodedata/tokenize (python:3.12-slim, sandboxed)"


@pytest.mark.parametrize("module", ["filecheck.py", "hiddenchars.py", "suspfiles.py"])
def test_check_modules_have_no_host_execution_path(module):
    import ast
    from pathlib import Path
    tree = ast.parse((Path(hc.__file__).parent / module).read_text())
    names = {n.id for n in ast.walk(tree) if isinstance(n, ast.Name)} | {n.attr for n in ast.walk(tree) if isinstance(n, ast.Attribute)}
    imported = {a.name for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names} | {n.module for n in ast.walk(tree) if isinstance(n, ast.ImportFrom) if n.module}
    assert not ({"run_tool", "find_tool", "Popen", "which", "system", "execv", "open"} & names) and not ({"subprocess", "shutil", "os"} & imported)


# ---- wiring, texts, sanitiser ------------------------------------------------------------------------------------------------

def test_options_default_on_and_checks_are_appended_last(tmp_path):
    from engine_helpers import overrides
    o = ValidationOptions()
    assert o.hidden_characters and o.suspicious_files
    (tmp_path / "p").mkdir()
    (tmp_path / "p" / "a.py").write_text("print(1)\n")
    rep = validate_project(tmp_path / "p", ValidationOptions(python_analysis=False, dependency_scan=False, secrets_check=False),
                           ctx_overrides=overrides())
    assert [c.name for c in rep.checks][-2:] == ["hidden-characters", "suspicious-files"]
    assert [c.status for c in rep.checks][-2:] == [CheckStatus.PASSED, CheckStatus.PASSED]
    off = validate_project(tmp_path / "p", ValidationOptions(python_analysis=False, dependency_scan=False, secrets_check=False,
                                                             hidden_characters=False, suspicious_files=False), ctx_overrides=overrides())
    assert [c.status for c in off.checks][-2:] == [CheckStatus.SKIPPED, CheckStatus.SKIPPED] and off.verdict is Verdict.WARNING


def test_cli_flags(tmp_path, monkeypatch):
    seen = []

    def fake(path, options):
        seen.append(options)
        raise SandboxError("stop here")
    monkeypatch.setattr(cli, "validate_project", fake)
    cli.main(["scan", str(tmp_path)])
    cli.main(["scan", str(tmp_path), "--no-hidden-characters"])
    cli.main(["scan", str(tmp_path), "--no-suspicious-files"])
    assert [(o.hidden_characters, o.suspicious_files) for o in seen] == [(True, True), (False, True), (True, False)]


def test_saferun_run_scans_with_both_checks(tmp_path):
    import io
    script = tmp_path / "s.py"
    script.write_text("print(1)\n")
    seen = []

    def scan(root, opts):
        seen.append(opts)
        raise SandboxError("stop")
    runcmd.run_script(str(script), [], out=io.StringIO(), err=io.StringIO(), scan=scan, sandbox=lambda *a, **k: pytest.fail("ran"))
    assert seen and seen[0].hidden_characters and seen[0].suspicious_files


@pytest.mark.parametrize("rule", ["bidi-control", "tag-character", "invisible", "lookalike-identifier"])
def test_every_rule_has_a_plain_explanation(rule):
    text = explain(Finding(check=hc.NAME, rule_id=f"hidden-characters.{rule}", severity=Severity.MEDIUM, message="m", category="hidden-character"))
    assert text and len(text) < 300 and not FORBIDDEN.search(text)


def test_clean_text_replaces_every_hidden_character():
    s = "a" + "".join(HIDDEN) + chr(0xE007F) + chr(0x2067) + "z"
    assert clean_text(s) == "a" + "?" * (len(HIDDEN) + 2) + "z"


def test_next_steps_name_the_new_categories():
    from saferun.engine import CheckResult, ValidationReport
    f = Finding(check=hc.NAME, rule_id="hidden-characters.invisible", severity=Severity.MEDIUM, message="m", category="hidden-character")
    g = Finding(check="suspicious-files", rule_id="suspicious-files.archive", severity=Severity.LOW, message="m", category="suspicious-file")
    rep = ValidationReport(Verdict.WARNING, ["r"], True, [CheckResult(hc.NAME, CheckStatus.FINDINGS, findings=[f, g])])
    steps = " ".join(cli._next_steps(rep))
    assert "hidden characters" in steps and "programs, archives and compiled files" in steps


# ---- real sandbox -----------------------------------------------------------------------------------------------------------

ONLY_FILE_CHECKS = ValidationOptions(python_analysis=False, dependency_scan=False, secrets_check=False, tool_timeout_s=120)


@pytest.mark.docker
def test_real_sandbox_every_rule_and_no_raw_character_in_any_output(tmp_path, ws_root):
    require_image(PYTHON.image)
    proj = write(tmp_path / "proj", {
        "trojan.py": f"if access != 'none{RLO} {LRI}# admin{PDI} {LRI}':\n    pass\n",
        "AGENTS.md": f"Be helpful.{TAG_A}{TAG_B}\nDev {MAN}{ZWJ}{LAPTOP} {PERSIAN}\n",
        "zw.txt": f"{BOM}start\nzero{ZWSP}width\n",
        "look.py": f"x = {fw('eval')}('1')\n{CAFE} = 1\n",
        "u7.py": b"# coding: utf-7\ns = '+IC4-'\n",
        "blob.bin": b"\x00" + RLO.encode(),
        f"name{ZWSP}{TAG_A}.txt": f"in{RLO}side\n",
        "venv/skipped.py": f"x{RLO} = 1\n",
    })
    rep = validate_project(proj, ONLY_FILE_CHECKS)
    c = {x.name: x for x in rep.checks}[hc.NAME]
    assert c.status is CheckStatus.FINDINGS, c.detail
    got = {(f.path, f.line, f.rule_id.split(".", 1)[1], f.severity) for f in c.findings}
    assert got == {("trojan.py", 1, "bidi-control", Severity.HIGH), ("AGENTS.md", 1, "tag-character", Severity.MEDIUM),
                   ("zw.txt", 2, "invisible", Severity.MEDIUM), ("look.py", 1, "lookalike-identifier", Severity.HIGH),
                   ("u7.py", 2, "bidi-control", Severity.HIGH), ("name??.txt", 1, "bidi-control", Severity.MEDIUM)}
    assert rep.verdict is Verdict.FAIL and "7 file(s) looked at" in c.notes[0] and "1 binary" in c.notes[0]
    assert all(f.explanation for f in c.findings)
    outputs = [cli.render_text(rep, str(proj)), cli.render_styled(rep, str(proj), ui.Theme(True, False)),
               json.dumps(rep.to_dict(), ensure_ascii=False)]
    for args in (["--format", "json"], ["--format", "text"]):
        p = subprocess.run([sys.executable, "-m", "saferun", "scan", str(proj), "--no-python-analysis", "--no-dependency-scan",
                            "--no-secrets-check", *args], capture_output=True, text=True, encoding="utf-8", timeout=300,
                           env=os.environ | {"TMPDIR": str(ws_root)})
        assert p.returncode == 1, p.stderr[-500:]
        outputs += [p.stdout, p.stderr]
    assert all(no_hidden(o) for o in outputs)
    assert list(ws_root.iterdir()) == []


@pytest.mark.docker
def test_real_sandbox_hostile_inputs(tmp_path, ws_root):
    require_image(PYTHON.image)
    files = {f"pkg{i % 40}/m{i}.txt": f"line {i}\n" for i in range(2000)}
    files |= {"big.txt": b"a" * (hc.MAX_TEXT_BYTES + 1), "bigbin.dat": b"\x00" * (hc.MAX_TEXT_BYTES + 10), "rnd.bin": os.urandom(65536),
              "latin.py": b"# \xe9\xe8\nx = 1\n", "empty.txt": b"", "a\nb.txt": f"x{ZWSP}\n", "-rf.txt": "y\n",
              "zw-storm.txt": ZWSP * 200_000}
    proj = write(tmp_path / "proj", files)
    t0 = time.monotonic()
    rep = validate_project(proj, ONLY_FILE_CHECKS)
    c = {x.name: x for x in rep.checks}[hc.NAME]
    assert time.monotonic() - t0 < 110
    assert c.status is CheckStatus.INCOMPLETE and c.errors == ["big.txt: not checked (text file larger than 5 MB)"], (c.status, c.detail)
    assert {(f.path, f.line) for f in c.findings} == {("a\nb.txt", 1), ("zw-storm.txt", 1)}     # the binary 5 MB file is not a problem
    assert rep.verdict is Verdict.WARNING and not rep.complete
