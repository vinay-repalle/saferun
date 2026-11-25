"""SARIF 2.1.0 output of a scan report (`saferun scan PATH --format sarif`), for code scanning tools such as GitHub code scanning.

Built from the same `ValidationReport` as `--format json`; the verdict and the exit code are unchanged. What a SARIF viewer shows:
  * one result per finding (rule id, message, file and line); `level` and GitHub's `security-severity` follow SafeRun's severity;
  * findings accepted with --accept-file are listed as suppressed results (kind "external", the accept reason as justification);
  * checks that did not finish (incomplete, error, timeout, unavailable, skipped) are tool execution notifications, and the verdict,
    `complete` and the reasons are in the run's `properties.saferun`.
A viewer that lists results only (GitHub's alert list does) shows an incomplete scan as if it were clean: the verdict and exit code are
what count. Paths are relative to the scanned folder and URI-encoded; a path that is absolute or contains `..` gets no location, and a
finding without a file has no location either (GitHub needs one to display a result). Every text passes `clean_text` again.
"""
from __future__ import annotations

import json
import re
from urllib.parse import quote

from . import __version__
from .engine.model import CheckStatus, Finding, Severity, ValidationReport, clean_text

SARIF_VERSION = "2.1.0"
SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
INFORMATION_URI = "https://github.com/vinay-repalle/saferun"
OSV_URL = "https://osv.dev/vulnerability/"
HELP_LIMIT = 1000        # GitHub: shortDescription and fullDescription are limited to 1024 characters
MAX_TAGS = 10            # GitHub accepts 20 tags per rule and shows 10
_ADVISORY_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,99}")
_CWE = re.compile(r"CWE-(\d{1,6})\b", re.IGNORECASE)
_DRIVE = re.compile(r"[A-Za-z]:(/|$)")

LEVEL = {Severity.CRITICAL: "error", Severity.HIGH: "error", Severity.MEDIUM: "warning", Severity.UNKNOWN: "warning",
         Severity.LOW: "note", Severity.INFO: "note"}
# GitHub's properties.security-severity (a string, above 0.0 up to 10.0): over 9.0 critical, 7.0-8.9 high, 4.0-6.9 medium, 0.1-3.9 low
SECURITY_SEVERITY = {Severity.CRITICAL: "9.5", Severity.HIGH: "8.0", Severity.MEDIUM: "5.5", Severity.UNKNOWN: "5.5", Severity.LOW: "2.0"}
NOTIFY_LEVEL = {CheckStatus.ERROR: "error", CheckStatus.TIMEOUT: "error", CheckStatus.UNAVAILABLE: "error",
                CheckStatus.INCOMPLETE: "warning", CheckStatus.SKIPPED: "warning"}


def _t(value, limit: int = 500) -> str:
    return clean_text(value, limit)


def artifact_uri(path: str | None) -> str | None:
    """A relative, URI-encoded reference for a report path; None when there is no usable relative path."""
    if not path:
        return None
    p = _t(path, 1000).replace("\\", "/")
    parts = p.split("/")
    if p.startswith("/") or _DRIVE.match(p) or any(x in ("", ".", "..") for x in parts):
        return None
    return quote(p, safe="/")


def _location(f: Finding) -> list[dict]:
    uri = artifact_uri(f.path)
    if uri is None:
        return []
    phys: dict = {"artifactLocation": {"uri": uri, "uriBaseId": "%SRCROOT%"}}
    if isinstance(f.line, int) and f.line >= 1:
        region = {"startLine": f.line}
        if isinstance(f.end_line, int) and f.end_line > f.line:
            region["endLine"] = f.end_line
        phys["region"] = region
    return [{"physicalLocation": phys}]


def _properties(f: Finding) -> dict:
    p: dict = {"check": _t(f.check, 100), "category": _t(f.category, 100), "severity": f.severity.value}
    if f.package is not None:
        p["package"] = {k: _t(v, 200) for k, v in vars(f.package).items()}
    if f.vulnerability_ids:
        p["vulnerability_ids"] = [_t(i, 100) for i in f.vulnerability_ids]
    if f.fixed_versions:
        p["fixed_versions"] = [_t(v, 100) for v in f.fixed_versions]
    if f.fix_kind:
        p["fix_kind"] = _t(f.fix_kind, 20)
    return p


class _Rules:
    """One reportingDescriptor per rule id, in order of first appearance (results refer to them by index)."""

    def __init__(self):
        self.ids: list[str] = []
        self.pos: dict[str, int] = {}
        self.found: dict[str, list[Finding]] = {}

    def index(self, f: Finding) -> int:
        rid = _t(f.rule_id, 200)
        if rid not in self.pos:
            self.pos[rid] = len(self.ids)
            self.ids.append(rid)
            self.found[rid] = []
        self.found[rid].append(f)
        return self.pos[rid]

    def descriptors(self) -> list[dict]:
        return [self._descriptor(rid, self.found[rid]) for rid in self.ids]

    @staticmethod
    def _descriptor(rid: str, fs: list[Finding]) -> dict:
        worst = max(fs, key=lambda f: f.severity.rank).severity
        first = fs[0]
        messages = {_t(f.message) for f in fs}
        short = messages.pop() if len(messages) == 1 and "" not in messages else f"{_t(first.check, 100)}: {rid}"
        explanation = next((_t(f.explanation, HELP_LIMIT) for f in fs if f.explanation), "")
        tags = ["security"] + ([_t(first.category, 100)] if first.category else [])
        for f in fs:
            for c in f.cwe:
                m = _CWE.match(_t(c, 200).strip())
                if m and f"external/cwe/cwe-{int(m.group(1))}" not in tags and len(tags) < MAX_TAGS:
                    tags.append(f"external/cwe/cwe-{int(m.group(1))}")
        props: dict = {"tags": tags}
        if worst in SECURITY_SEVERITY:
            props["security-severity"] = SECURITY_SEVERITY[worst]
        d: dict = {"id": rid, "shortDescription": {"text": short}, "fullDescription": {"text": explanation or short},
                   "help": {"text": explanation or short}, "defaultConfiguration": {"level": LEVEL[worst]}, "properties": props}
        if first.category == "dependency" and _ADVISORY_ID.fullmatch(rid):     # a plain advisory id (GHSA-..., PYSEC-..., CVE-...)
            d["helpUri"] = OSV_URL + rid
        return d


def _result(f: Finding, rules: _Rules) -> dict:
    r: dict = {"ruleId": _t(f.rule_id, 200), "ruleIndex": rules.index(f), "level": LEVEL[f.severity],
               "message": {"text": _t(f.message) or _t(f.rule_id, 200)}, "properties": _properties(f)}
    loc = _location(f)
    if loc:
        r["locations"] = loc
    return r


def _notifications(report: ValidationReport) -> list[dict]:
    out = []
    for c in report.checks:
        if c.status in NOTIFY_LEVEL:
            text = f"check {_t(c.name, 100)} {c.status.value}" + (f": {_t(c.detail)}" if c.detail else "")
            out.append({"level": NOTIFY_LEVEL[c.status], "message": {"text": text},
                        "properties": {"check": _t(c.name, 100), "status": c.status.value}})
    return out


def to_sarif(report: ValidationReport) -> dict:
    rules = _Rules()
    results = [_result(f, rules) for f in report.findings]
    for a in report.accepted:
        r = _result(a.finding, rules)
        r["suppressions"] = [{"kind": "external", "status": "accepted", "justification": _t(a.entry.reason),
                              "properties": {"accepted_id": _t(a.entry.id, 200), "expires": a.entry.expires.isoformat()}}]
        results.append(r)
    saferun = {"schema_version": report.schema_version, "verdict": report.verdict.value, "complete": report.complete,
               "reasons": [_t(x) for x in report.reasons],
               "checks": [{"name": _t(c.name, 100), "status": c.status.value} for c in report.checks]}
    if report.accept_notes:
        saferun["accept_notes"] = [_t(x) for x in report.accept_notes]
    run = {
        "tool": {"driver": {"name": "SafeRun", "version": __version__,
                            "informationUri": INFORMATION_URI, "rules": rules.descriptors()}},
        # true: SafeRun produced its report (a scan that cannot produce one exits 70 and writes no SARIF); checks that did not
        # finish are listed as notifications and make properties.saferun.complete false
        "invocations": [{"executionSuccessful": True, "toolExecutionNotifications": _notifications(report)}],
        "results": results,
        "properties": {"saferun": saferun},
    }
    return {"$schema": SARIF_SCHEMA, "version": SARIF_VERSION, "runs": [run]}


def render_sarif(report: ValidationReport) -> str:
    return json.dumps(to_sarif(report), indent=2, sort_keys=True) + "\n"
