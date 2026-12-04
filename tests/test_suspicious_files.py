"""Check `suspicious-files`: executables, native libraries, content/name mismatches, archives, orphan .pyc and auto-run files.

Rule logic is tested by running the fixed driver on the host against temporary files (POSIX shortcut, see test_hidden_characters);
the real run in the python sandbox image is covered by the docker tests at the end.
"""
import bz2
import gzip
import io
import json
import lzma
import os
import struct
import tarfile
import time
import zipfile

import pytest

from conftest import require_image
from saferun.engine import CheckStatus, Severity, ValidationOptions, Verdict, filecheck, validate_project
from saferun.engine import suspfiles as sf
from saferun.engine.explain import explain
from saferun.engine.model import Finding
from saferun.sandbox import SandboxError
from saferun.sandbox.profiles import PYTHON
from test_explanations import FORBIDDEN
from test_hidden_characters import L, RLO, ZWSP, by, host_run, no_hidden, posix_only, run, sb, write

ELF = b"\x7fELF\x02\x01\x01" + b"\x00" * 57


def pe(header_at=128, size=256) -> bytes:
    b = bytearray(max(size, header_at + 4))
    b[0:2] = b"MZ"
    struct.pack_into("<I", b, 60, header_at)
    b[header_at:header_at + 4] = b"PE\x00\x00"
    return bytes(b)


def zip_bytes() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("__main__.py", "print(1)\n")
    return buf.getvalue()


def tar_bytes() -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.USTAR_FORMAT) as t:
        data = b"hello"
        info = tarfile.TarInfo("a.txt")
        info.size = len(data)
        t.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def rules(found):
    return {(f.path, f.rule_id.split(".", 1)[1]): f for f in found}


def srun(tmp_path, files):
    return host_run(tmp_path, files, mod=sf)


# ---- rules (driver on the host) ---------------------------------------------------------------------------------------------

@posix_only
def test_executables_by_content(tmp_path):
    found, problems, done = srun(tmp_path, {
        "prog": ELF, "tool.exe": pe(), "far.bin": pe(header_at=5000, size=5004), "app": b"\xcf\xfa\xed\xfe" + b"\x00" * 60,
        "app32": b"\xfe\xed\xfa\xce" + b"\x00" * 60, "fat": b"\xca\xfe\xba\xbe\x00\x00\x00\x02" + b"\x00" * 40,
        "notes.dat": b"MZ" + b"x" * 200,                                   # starts with MZ but has no PE header
        "A.class": b"\xca\xfe\xba\xbe\x00\x00\x00\x34" + b"\x00" * 40,     # Java class file, not a fat Mach-O
        "tiny": b"\x7fEL",
    })
    r = rules(found)
    assert set(r) == {("prog", "executable"), ("tool.exe", "executable"), ("far.bin", "executable"), ("app", "executable"),
                      ("app32", "executable"), ("fat", "executable")}
    assert "(ELF)" in r["prog", "executable"].message and "(PE)" in r["far.bin", "executable"].message
    assert "(Mach-O)" in r["fat", "executable"].message
    assert all(f.severity is Severity.MEDIUM and f.category == "suspicious-file" and f.line is None for f in found)
    assert problems == [] and done["count"] == 9


@posix_only
def test_native_libraries_by_name_or_content(tmp_path):
    found, *_ = srun(tmp_path, {"libx.so": b"text", "lib/liby.so.1.2": ELF, "w.dll": pe(), "m.dylib": b"x", "ext.cp312-win_amd64.pyd": b"x",
                                "my.solution": b"x", "so": b"x"})
    r = rules(found)
    assert set(r) == {("libx.so", "native-library"), ("lib/liby.so.1.2", "native-library"), ("w.dll", "native-library"),
                      ("m.dylib", "native-library"), ("ext.cp312-win_amd64.pyd", "native-library")}
    assert "by its file name" in r["libx.so", "native-library"].message and "(ELF content)" in r["lib/liby.so.1.2", "native-library"].message
    assert "(PE content)" in r["w.dll", "native-library"].message


@posix_only
def test_content_that_does_not_match_the_name(tmp_path):
    z = zip_bytes()
    found, *_ = srun(tmp_path, {"img.png": ELF, "notes.txt": pe(), "pic.JPG": z, "data.json": gzip.compress(b"{}"), "run.py": z,
                                "report.docx": z, "sheet.xlsx": z, "book.epub": z, "fake.docx": ELF})
    r = rules(found)
    assert set(r) == {("img.png", "extension-mismatch"), ("notes.txt", "extension-mismatch"), ("pic.JPG", "extension-mismatch"),
                      ("data.json", "extension-mismatch"), ("run.py", "extension-mismatch"), ("fake.docx", "extension-mismatch")}
    assert "an ELF program (Linux)" in r["img.png", "extension-mismatch"].message
    assert "a zip archive" in r["pic.JPG", "extension-mismatch"].message
    assert all(f.severity is Severity.MEDIUM for f in found)


@posix_only
def test_archives_by_content_or_name_are_low(tmp_path):
    found, *_ = srun(tmp_path, {
        "a.zip": zip_bytes(), "blob1": gzip.compress(b"x"), "blob2": bz2.compress(b"x"), "blob3": lzma.compress(b"x"),
        "blob4": b"7z\xbc\xaf\x27\x1c" + b"\x00" * 30, "blob5": b"Rar!\x1a\x07\x00" + b"\x00" * 30, "blob6": b"\x28\xb5\x2f\xfd" + b"\x00" * 8,
        "blob7": tar_bytes(), "empty.bz2": bz2.compress(b""), "pkg-1.0-py3-none-any.whl": b"not really", "src.tar.gz": b"",
        "app.pyz": zip_bytes(), "lib.jar": zip_bytes(), "BZh-notes.txt": b"BZh9 is how bzip2 data starts\n",
    })
    r = rules(found)
    expect = {"a.zip": "zip", "blob1": "gzip", "blob2": "bzip2", "blob3": "xz", "blob4": "7z", "blob5": "rar", "blob6": "zstd",
              "blob7": "tar", "empty.bz2": "bzip2", "pkg-1.0-py3-none-any.whl": None, "src.tar.gz": None, "app.pyz": "zip", "lib.jar": "zip"}
    assert set(r) == {(k, "archive") for k in expect}
    for k, kind in expect.items():
        f = r[k, "archive"]
        assert f.severity is Severity.LOW and (f"archive ({kind})" if kind else "archive (by its file name)") in f.message


@posix_only
def test_pyc_without_source_is_low(tmp_path):
    found, *_ = srun(tmp_path, {
        "pkg/m.py": "", "pkg/__pycache__/m.cpython-312.pyc": b"x", "pkg/__pycache__/m.cpython-312.opt-1.pyc": b"x",
        "pkg/__pycache__/gone.cpython-312.pyc": b"x", "old.py": "", "old.pyc": b"x", "orphan.pyc": b"x", "orphan.pyo": b"x",
        "gui.pyw": "", "__pycache__/gui.cpython-312.pyc": b"x", "pkg/__pycache__/__init__.cpython-312.pyc": b"x",
    })
    r = rules(found)
    assert set(r) == {("pkg/__pycache__/gone.cpython-312.pyc", "pyc-without-source"), ("orphan.pyc", "pyc-without-source"),
                      ("orphan.pyo", "pyc-without-source"), ("pkg/__pycache__/__init__.cpython-312.pyc", "pyc-without-source")}
    assert all(f.severity is Severity.LOW for f in found)


@posix_only
def test_files_python_runs_by_itself(tmp_path):
    found, *_ = srun(tmp_path, {"evil.pth": "import os\n", "sub/sitecustomize.py": "", "usercustomize.py": "", "SiteCustomize.py": "",
                                "custom.py": "", "pth.txt": ""})
    r = rules(found)
    assert set(r) == {("evil.pth", "python-autorun"), ("sub/sitecustomize.py", "python-autorun"), ("usercustomize.py", "python-autorun"),
                      ("SiteCustomize.py", "python-autorun")}
    assert ".pth file" in r["evil.pth", "python-autorun"].message and all(f.severity is Severity.MEDIUM for f in found)


@posix_only
def test_one_finding_per_file_from_the_content_group_plus_name_rules(tmp_path):
    found, *_ = srun(tmp_path, {"x.zip": ELF, "y.pyc": ELF, "z.pth": zip_bytes()})
    assert sorted((f.path, f.rule_id) for f in found) == [
        ("x.zip", "suspicious-files.executable"), ("y.pyc", "suspicious-files.executable"), ("y.pyc", "suspicious-files.pyc-without-source"),
        ("z.pth", "suspicious-files.archive"), ("z.pth", "suspicious-files.python-autorun")]


@posix_only
def test_skipped_folders_and_odd_names(tmp_path):
    files = {f"{d}/prog": ELF for d in filecheck.SKIP_DIRS} | {"a/venv/x.pth": "", "ok.txt": "plain\n"}
    files |= {n: ELF for n in ("a\nb", "esc\x1b[31m", f"rtl{RLO}gnp.exe", f"zw{ZWSP}", "sp ace'q\"uote", "x" * 200)}
    found, problems, done = srun(tmp_path, files)
    assert done["count"] == 7 and len(found) == 6 and all(f.rule_id == "suspicious-files.executable" for f in found)
    assert all(no_hidden(f.path) and "\x1b" not in f.path for f in found)


# ---- parser and statuses (canned driver output) -----------------------------------------------------------------------------

def DONE(n=2, **kw):
    return L(**{"done": True, "count": n, "truncated": False} | kw)


def srun_canned(tmp_path, stdout, **kw):
    return run(tmp_path, sb(stdout), mod=sf, **kw)


def test_canned_findings_and_clean(tmp_path):
    res = srun_canned(tmp_path, "\n".join([L(file="a.py", rules=[["python-autorun", None]]), L(file="b.md", rules=[["archive", "zip"]]), DONE()]))
    assert res.status is CheckStatus.FINDINGS and [(f.path, f.severity) for f in res.findings] == [("a.py", Severity.MEDIUM), ("b.md", Severity.LOW)]
    clean = srun_canned(tmp_path, DONE())
    assert clean.status is CheckStatus.PASSED and "2 file(s) checked by name and by their first 4096 bytes" in clean.notes[0]


@pytest.mark.parametrize("stdout", [
    "", "junk", DONE(3), DONE(2, truncated=True), DONE(2, count="2"),
    "\n".join([L(file="a.py", rules=[["executable", None]]), DONE()]),
    "\n".join([L(file="a.py", rules=[["archive", "ELF"]]), DONE()]),
    "\n".join([L(file="a.py", rules=[["extension-mismatch", None]]), DONE()]),
    "\n".join([L(file="a.py", rules=[["pyc-without-source", "zip"]]), DONE()]),
    "\n".join([L(file="a.py", rules=[["nope", None]]), DONE()]),
    "\n".join([L(file="a.py", rules=[["archive"]]), DONE()]),
    "\n".join([L(file="a.py", rules=[]), DONE()]),
    "\n".join([L(file="a.py", rules="archive"), DONE()]),
    "\n".join([L(file="a.py"), DONE()]),
    "\n".join([L(file="elsewhere", rules=[["archive", None]]), DONE()]),
])
def test_unusable_output_is_error_never_clean(tmp_path, stdout):
    res = srun_canned(tmp_path, stdout)
    assert res.status is CheckStatus.ERROR and not res.findings and "driver output unusable" in res.detail


def test_unreadable_file_is_incomplete_and_name_rules_are_kept(tmp_path):
    res = srun_canned(tmp_path, "\n".join([L(file="a.py", rules=[["python-autorun", None]], failed="PermissionError"), DONE()]))
    assert res.status is CheckStatus.INCOMPLETE and len(res.findings) == 1 and "a.py: could not be read (PermissionError)" in res.errors


def test_failure_modes_unavailable_and_argv(tmp_path):
    assert run(tmp_path, sb(timed_out=True, exit_code=137), mod=sf).status is CheckStatus.TIMEOUT
    assert run(tmp_path, sb(DONE(), exit_code=1), mod=sf).status is CheckStatus.ERROR

    def no(i):
        raise SandboxError("no docker")
    s = sb()
    assert run(tmp_path, s, available=no, mod=sf).status is CheckStatus.UNAVAILABLE and not s.calls
    s = sb(DONE(3))
    run(tmp_path, s, files=["a.py", "b.md", "evil'; import os.py"], mod=sf)
    assert s.calls[0]["image"] == PYTHON.image and s.calls[0]["command"] == ["python", "-I", "-c", sf.DRIVER]
    assert "evil" not in sf.DRIVER and sf.DRIVER.isascii()
    for bad in ("exec(", "eval(", "import_module", "__import__(", "subprocess", "socket", "zipfile", "tarfile", "extract"):
        assert bad not in sf.DRIVER
    assert run(tmp_path, sb(DONE()), mod=sf).tool == "file signatures (python:3.12-slim, sandboxed)"


@pytest.mark.parametrize("rule", ["executable", "native-library", "extension-mismatch", "archive", "pyc-without-source", "python-autorun"])
def test_every_rule_has_a_plain_explanation(rule):
    text = explain(Finding(check=sf.NAME, rule_id=f"suspicious-files.{rule}", severity=Severity.LOW, message="m", category="suspicious-file"))
    assert text and len(text) < 300 and not FORBIDDEN.search(text)


def test_severities_are_the_approved_ones():
    assert {k: v.value for k, v in sf._SEVERITY.items()} == {
        "native-library": "medium", "extension-mismatch": "medium", "executable": "medium", "archive": "low",
        "pyc-without-source": "low", "python-autorun": "medium"}


# ---- real sandbox -----------------------------------------------------------------------------------------------------------

ONLY_FILE_CHECKS = ValidationOptions(python_analysis=False, dependency_scan=False, secrets_check=False, tool_timeout_s=120)


@pytest.mark.docker
def test_real_sandbox_every_rule(tmp_path, ws_root):
    require_image(PYTHON.image)
    proj = write(tmp_path / "proj", {
        "main.py": "print(1)\n", "prog": ELF, "lib/libx.so": ELF, "img.png": pe(), "data.zip": zip_bytes(), "doc.docx": zip_bytes(),
        "pkg/m.py": "", "pkg/__pycache__/m.cpython-312.pyc": b"x", "old.pyc": b"x", "evil.pth": "import os\n",
        "sitecustomize.py": "open('/tmp/x', 'w')\n", ".git/hooks/prog": ELF, ".venv/lib/x.so": ELF, "notes.txt": "MZ notes\n",
        "big.bin": b"\x00" * (6 * 1024 * 1024),
    })
    rep = validate_project(proj, ONLY_FILE_CHECKS)
    c = {x.name: x for x in rep.checks}[sf.NAME]
    assert c.status is CheckStatus.FINDINGS, c.detail
    assert {(f.path, f.rule_id.split(".", 1)[1], f.severity) for f in c.findings} == {
        ("prog", "executable", Severity.MEDIUM), ("lib/libx.so", "native-library", Severity.MEDIUM),
        ("img.png", "extension-mismatch", Severity.MEDIUM), ("data.zip", "archive", Severity.LOW), ("old.pyc", "pyc-without-source", Severity.LOW),
        ("evil.pth", "python-autorun", Severity.MEDIUM), ("sitecustomize.py", "python-autorun", Severity.MEDIUM)}
    assert all(f.explanation for f in c.findings) and "13 file(s) checked" in c.notes[0]
    assert rep.verdict is Verdict.WARNING          # medium and low only
    assert list(ws_root.iterdir()) == []


@pytest.mark.docker
def test_real_sandbox_many_files_finish_in_bounds(tmp_path, ws_root):
    require_image(PYTHON.image)
    proj = write(tmp_path / "proj", {f"d{i % 50}/f{i}.txt": f"{i}\n" for i in range(3000)} | {"d0/x.exe": pe()})
    t0 = time.monotonic()
    c = {x.name: x for x in validate_project(proj, ONLY_FILE_CHECKS).checks}[sf.NAME]
    assert time.monotonic() - t0 < 110 and c.status is CheckStatus.FINDINGS and [f.path for f in c.findings] == ["d0/x.exe"]
