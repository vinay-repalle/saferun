"""`saferun run -`: the script is read from standard input, staged as stdin.py, and exactly those bytes are scanned and run (saferun/runcmd.py)."""
import hashlib
import io
import os
import stat
import sys
from types import SimpleNamespace

import pytest

from conftest import require_image
from saferun import cli, runcmd
from saferun.engine.model import CheckResult, CheckStatus, ValidationReport, Verdict
from saferun.sandbox.profiles import PYTHON


class Stdin(io.BytesIO):
    def __init__(self, data=b"", tty=False):
        super().__init__(data)
        self.tty = tty
        self.read_sizes = []

    def isatty(self):
        return self.tty

    def read(self, n=-1):
        self.read_sizes.append(n)
        return super().read(n)


class BrokenStdin(Stdin):
    def read(self, n=-1):
        raise OSError("input/output error")


def report(verdict=Verdict.PASS):
    return ValidationReport(verdict=verdict, reasons=[], complete=verdict is Verdict.PASS,
                            checks=[CheckResult("python-syntax", CheckStatus.PASSED)])


class Recorder:
    def __init__(self, exit_code=0):
        self.calls = []
        self.res = SimpleNamespace(exit_code=exit_code, stdout="out\n", stderr="", timed_out=False, oom_killed=False, output_truncated=False)

    def __call__(self, root, command, **kw):
        self.calls.append((root, command, kw, (root / command[2].removeprefix("/workspace/")).read_bytes()))
        return self.res


def go(stream, verdict=Verdict.PASS, args=(), **kw):
    seen = {}

    def scan(root, opts):
        seen["files"] = sorted(p.name for p in root.iterdir())
        seen["bytes"] = (root / runcmd.STDIN_NAME).read_bytes()
        seen["modes"] = (stat.S_IMODE(os.stat(root).st_mode), stat.S_IMODE(os.stat(root / runcmd.STDIN_NAME).st_mode))
        return report(verdict)

    rec, out, err = Recorder(), io.StringIO(), io.StringIO()
    rc = runcmd.run_script("-", list(args), out=out, err=err, scan=scan, sandbox=rec, stdin=stream, **kw)
    return rc, rec, seen, out.getvalue(), err.getvalue()


def never(*a, **k):
    pytest.fail("must not be called")


def test_the_bytes_scanned_are_the_bytes_run():
    data = b"# coding: latin-1\nprint('caf\xe9')\r\n\x00tail"
    rc, rec, seen, out, err = go(Stdin(data), args=["a b", "--flag"])
    assert rc == runcmd.EXIT_PASS and seen["files"] == [runcmd.STDIN_NAME] and seen["bytes"] == data
    root, command, kw, ran = rec.calls[0]
    assert ran == data and command == ["python", "-I", "/workspace/stdin.py", "a b", "--flag"] and kw["image"] == PYTHON.image
    assert f"read {len(data)} bytes from standard input (SHA-256 {hashlib.sha256(data).hexdigest()})" in err
    assert out == "out\n" and not root.exists()          # the private temporary folder is removed afterwards


@pytest.mark.skipif(os.name != "posix", reason="permission bits")
def test_staged_file_is_readable_by_the_sandbox_user():
    old = os.umask(0o077)                     # a strict umask must not hide the script from the sandbox user
    try:
        _, _, seen, _, _ = go(Stdin(b"pass\n"))
    finally:
        os.umask(old)
    assert seen["modes"] == (0o755, 0o644)


@pytest.mark.parametrize("verdict, code", [(Verdict.FAIL, runcmd.EXIT_FAIL), (Verdict.WARNING, runcmd.EXIT_WARNING)])
def test_a_refused_scan_never_runs(verdict, code):
    rc, rec, seen, _, err = go(Stdin(b"eval(input())\n"), verdict=verdict)
    assert rc == code and rec.calls == [] and seen["bytes"] == b"eval(input())\n" and "NOT run" in err


@pytest.mark.parametrize("stream, reason", [
    (Stdin(b"print(1)\n", tty=True), "standard input is a terminal"),
    (None, "no standard input"),
    (Stdin(b""), "it was empty"),
    (io.StringIO("print(1)\n"), "not a byte stream"),
    (BrokenStdin(b"x"), "could not read standard input"),
])
def test_refusals_scan_and_run_nothing(stream, reason):
    err = io.StringIO()
    rc = runcmd.run_script("-", [], out=io.StringIO(), err=err, scan=never, sandbox=never, stdin=stream)
    assert rc == runcmd.EXIT_USAGE and reason in err.getvalue() and "SHA-256" not in err.getvalue()


def test_project_dir_with_stdin_is_refused_before_reading(tmp_path):
    stream, err = Stdin(b"print(1)\n"), io.StringIO()
    rc = runcmd.run_script("-", [], project_dir=str(tmp_path), out=io.StringIO(), err=err, scan=never, sandbox=never, stdin=stream)
    assert rc == runcmd.EXIT_USAGE and "--project-dir cannot be used with -" in err.getvalue() and stream.read_sizes == []


def test_size_limit_reads_at_most_one_byte_too_many():
    stream, err = Stdin(b"#" * (runcmd.MAX_SCRIPT_BYTES + 100_000)), io.StringIO()
    rc = runcmd.run_script("-", [], out=io.StringIO(), err=err, scan=never, sandbox=never, stdin=stream)
    assert rc == runcmd.EXIT_USAGE and f"larger than {runcmd.MAX_SCRIPT_BYTES} bytes" in err.getvalue()
    assert stream.tell() == runcmd.MAX_SCRIPT_BYTES + 1


def test_exactly_the_limit_is_accepted():
    assert runcmd.read_script(Stdin(b"x" * 10), limit=10) == b"x" * 10
    with pytest.raises(runcmd.RunUsageError, match="larger than 10 bytes"):
        runcmd.read_script(Stdin(b"x" * 11), limit=10)
    rc, rec, seen, _, _ = go(Stdin(b"#" * runcmd.MAX_SCRIPT_BYTES))
    assert rc == runcmd.EXIT_PASS and len(seen["bytes"]) == runcmd.MAX_SCRIPT_BYTES and len(rec.calls) == 1


def test_short_reads_from_a_pipe_are_joined():
    class Trickle(Stdin):
        def read(self, n=-1):
            return super().read(min(n, 3))
    assert runcmd.read_script(Trickle(b"print('a long line')\n")) == b"print('a long line')\n"


def test_a_file_argument_never_reads_stdin(tmp_path):
    script = tmp_path / "s.py"
    script.write_bytes(b"print(1)\n")
    rec, err = Recorder(), io.StringIO()
    rc = runcmd.run_script(str(script), [], out=io.StringIO(), err=err, scan=lambda r, o: report(), sandbox=rec, stdin=Stdin(b"other"))
    assert rc == 0 and rec.calls[0][3] == b"print(1)\n" and "standard input" not in err.getvalue()


def test_parser_accepts_dash_and_script_arguments():
    a = cli.build_parser().parse_args(["run", "-", "x", "--flag"])
    assert a.script == "-" and a.script_args == ["x", "--flag"]
    a = cli.build_parser().parse_args(["run", "--timeout", "5", "-", "--", "--help"])
    assert a.script == "-" and a.script_args == ["--help"] and a.timeout == 5


def test_cli_passes_binary_stdin_and_labels_the_report(monkeypatch, capsys):
    buf = Stdin(b"print(1)\n")
    monkeypatch.setattr(sys, "stdin", SimpleNamespace(buffer=buf))
    seen = {}

    def fake(script, args, **kw):
        seen.update(kw, script=script, args=args)
        kw["out"].write(kw["render"](report()))
        return 0

    monkeypatch.setattr(runcmd, "run_script", fake)
    assert cli.main(["run", "--color", "never", "-", "--", "a"]) == 0
    assert seen["script"] == "-" and seen["args"] == ["a"] and seen["stdin"] is buf
    assert capsys.readouterr().out.startswith("SafeRun validation of <stdin>")


def test_cli_without_any_stdin_is_a_usage_error(monkeypatch, capsys):
    monkeypatch.setattr(sys, "stdin", None)
    assert cli.main(["run", "-"]) == runcmd.EXIT_USAGE
    assert "no standard input" in capsys.readouterr().err


@pytest.mark.docker
@pytest.mark.parametrize("script, code, expect_out", [
    (b"import sys\nprint('hello from', sys.argv[1])\n", runcmd.EXIT_PASS, "hello from stdin-arg\n"),
    (b"import sys\neval(sys.argv[1])\nprint('MUST_NOT' + '_RUN')\n", runcmd.EXIT_FAIL, ""),
])
def test_real_run_from_stdin(monkeypatch, capsys, ws_root, script, code, expect_out):
    from test_adversarial import BUILT
    require_image(PYTHON.image)
    if not BUILT:
        pytest.skip("needs the verified analyzer image (saferun init)")
    monkeypatch.setattr(sys, "stdin", SimpleNamespace(buffer=Stdin(script)))
    rc = cli.main(["run", "--color", "never", "-", "stdin-arg"])
    cap = capsys.readouterr()
    assert rc == code, cap.err
    assert cap.out.startswith("SafeRun validation of <stdin>") and cap.out.endswith(expect_out or "\n")
    assert "MUST_NOT_RUN" not in cap.out and f"SHA-256 {hashlib.sha256(script).hexdigest()}" in cap.err
    if code == runcmd.EXIT_FAIL:
        assert "saferun.python.dynamic-code-execution  stdin.py:2" in cap.out and "NOT run" in cap.err
