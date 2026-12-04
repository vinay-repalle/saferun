"""Validation engine: sanitized copy -> checks -> normalized report -> verdict."""
from __future__ import annotations

import os
import tempfile
from datetime import date
from dataclasses import dataclass, replace
from pathlib import Path

from ..sandbox import SensitivePolicy, WorkspaceLimits
from ..sandbox.workspace import create_workspace
from . import accept as accept_mod, hiddenchars, osv, pysyntax, secretscan, semgrep, suspfiles
from .context import CheckContext
from .explain import with_explanation
from .model import CheckResult, CheckStatus, Finding, Severity, ValidationReport, clean_text
from .verdict import compute_verdict

WORKSPACE_CHECK = "workspace-sensitive-files"


@dataclass(frozen=True)
class ValidationOptions:
    python_analysis: bool = True       # Semgrep
    python_syntax: bool = True         # compile() in the sandbox
    dependency_scan: bool = True
    secrets_check: bool = True         # gitleaks in the analyzer container: hardcoded secrets (values are never reported)
    hidden_characters: bool = True     # bidi/zero-width/tag characters and look-alike Python names, in the python sandbox image
    suspicious_files: bool = True      # executables, native libraries, archives, orphan .pyc, auto-run files, in the python sandbox image
    tool_timeout_s: float = 120.0      # per external tool / sandbox run
    osv_offline: bool = True           # kept for compatibility: OSV-Scanner always runs offline (no network) since Phase 5B
    osv_db_dir: Path | None = None     # offline OSV database directory (default: saferun.engine.osvdb.default_dir())
    osv_db_max_age_days: float = 30.0  # older (but valid) OSV data makes the dependency check INCOMPLETE, never clean
    workspace_limits: WorkspaceLimits | None = None
    sensitive_policy: SensitivePolicy | None = None
    accept: tuple = ()                 # accept.AcceptEntry items from --accept-file; only dependency findings can be accepted


def _list_files(root: Path) -> list[str]:
    out = []
    for dirpath, _dirs, names in os.walk(root, followlinks=False):
        d = Path(dirpath).relative_to(root).as_posix()
        out += [n if d == "." else f"{d}/{n}" for n in names]
    return sorted(out)


def _workspace_check(ws) -> CheckResult:
    """Withheld credential-like files become findings; the content was never read by any analyzer."""
    findings = []
    for w in ws.withheld:
        secret = w.reason.startswith(("private-key", "token:"))
        findings.append(Finding(
            check=WORKSPACE_CHECK, rule_id=f"withheld.{clean_text(w.reason, 60)}",
            severity=Severity.HIGH if secret else Severity.LOW, category="workspace",
            path=clean_text(w.path, 300),
            message=("credential-like file found in the project; it was withheld from analysis and the sandbox"
                     if secret else "file not readable by other users was withheld from analysis (not analysed)")))
    return CheckResult(WORKSPACE_CHECK, CheckStatus.FINDINGS if findings else CheckStatus.PASSED, findings=findings,
                       notes=["content of withheld files is never read by SafeRun analyzers"])


def _guarded(name: str, fn, ctx: CheckContext) -> CheckResult:
    """A crashing check is an ERROR result, never an absent (= clean) one."""
    try:
        return fn(ctx)
    except Exception as e:  # noqa: BLE001 - any bug must surface as an operational error
        return CheckResult(name, CheckStatus.ERROR, detail=clean_text(f"internal error: {type(e).__name__}: {e}"))


def validate_project(project_dir, options: ValidationOptions | None = None, *, ctx_overrides: dict | None = None
                     ) -> ValidationReport:
    """Validate the project at `project_dir`. Raises SandboxError if a safe copy cannot be made (no verdict
    is possible then). `ctx_overrides` replaces CheckContext fields (tool runner, sandbox runner) for tests."""
    opts = options or ValidationOptions()
    ws = create_workspace(Path(project_dir), opts.workspace_limits, opts.sensitive_policy)
    try:
        home = ws.root / "home"
        home.mkdir(mode=0o700)
        ctx = CheckContext(project=ws.project, home=home, files=_list_files(ws.project),
                           timeout_s=opts.tool_timeout_s, options={"osv_offline": True, "osv_db_dir": opts.osv_db_dir,
                                                   "osv_db_max_age_days": opts.osv_db_max_age_days})
        if ctx_overrides:
            ctx = replace(ctx, **ctx_overrides)
        checks = [_workspace_check(ws)]
        checks[0].analysis = False
        for enabled, name, mod in ((opts.python_syntax, pysyntax.NAME, pysyntax),
                                   (opts.python_analysis, semgrep.NAME, semgrep),
                                   (opts.dependency_scan, osv.NAME, osv),
                                   (opts.secrets_check, secretscan.NAME, secretscan),
                                   (opts.hidden_characters, hiddenchars.NAME, hiddenchars),
                                   (opts.suspicious_files, suspfiles.NAME, suspfiles)):
            if enabled:
                checks.append(_guarded(name, mod.run_check, ctx))
            else:
                checks.append(CheckResult(name, CheckStatus.SKIPPED, detail="disabled by options"))
        for c in checks:
            c.findings = [with_explanation(f) for f in c.findings]
        partial = []
        if ws.skipped:
            partial.append(f"{len(ws.skipped)} entr(y/ies) skipped (symlinks, special files or external hard links)")
        if ws.withheld:
            partial.append(f"{len(ws.withheld)} sensitive file(s) withheld")
        workspace = {"entries_scanned": ws.entries_scanned, "copied_files": ws.copied_files,
                     "copied_dirs": ws.copied_dirs, "copied_bytes": ws.copied_bytes,
                     "skipped": [{"path": clean_text(s.path, 300), "reason": s.reason} for s in ws.skipped],
                     "withheld": [{"path": clean_text(w.path, 300), "reason": clean_text(w.reason, 60)} for w in ws.withheld]}
        accepted, accept_notes = accept_mod.apply(checks, opts.accept, date.today()) if opts.accept else ([], [])
        verdict, reasons, complete = compute_verdict(checks, "; ".join(partial))
        if accepted:
            reasons.append(f"{len(accepted)} dependency finding(s) accepted via --accept-file: listed in the report, not counted here")
        return ValidationReport(verdict, reasons, complete, checks, workspace, accepted=accepted, accept_notes=accept_notes)
    finally:
        ws.cleanup()


def validate_dependencies(project_dir, options: ValidationOptions | None = None, extra_checks: tuple[CheckResult, ...] = ()
                          ) -> ValidationReport:
    """Only the dependency-vulnerability check, for `saferun run --install-deps`: `project_dir` holds a generated requirements.txt of
    the exact `name==version` pins pip installed. The other checks are left out (not reported as skipped: they have nothing to look at),
    `extra_checks` (the requested-name check) are added, and the verdict is computed over these checks with the normal rules."""
    opts = replace(options or ValidationOptions(), python_syntax=False, python_analysis=False, dependency_scan=True,
                   secrets_check=False, hidden_characters=False, suspicious_files=False, accept=())
    rep = validate_project(project_dir, opts)
    checks = [c for c in rep.checks if c.name in (WORKSPACE_CHECK, osv.NAME)] + list(extra_checks)
    verdict, reasons, complete = compute_verdict(checks)
    return ValidationReport(verdict, reasons, complete, checks, rep.workspace)
