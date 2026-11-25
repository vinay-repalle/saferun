"""Check `hidden-characters`: invisible or look-alike characters in any text file, run INSIDE the python sandbox image.

Flags (rule ids `hidden-characters.*`):
  bidi-control          U+202A-U+202E, U+2066-U+2069 ("Trojan Source": text shown in a different order than it is read)
  tag-character         U+E0000-U+E007F (invisible; can hide text, e.g. instructions meant for AI tools)
  invisible             U+200B-U+200D, U+2060, and U+FEFF anywhere but the first character of a file. U+200C/U+200D between two
                        emoji or between two non-ASCII letters/marks are part of emoji sequences or of writing (Persian, Indic) and
                        are not flagged.
  lookalike-identifier  a Python name whose NFKC form differs from how it is written; Python runs the NFKC form, so a full-width
                        `eval` IS eval. Names that NFKC leaves unchanged (e.g. an accented `cafe`) are not flagged.
Severity: medium; HIGH for bidi or tag characters in a Python file (.py/.pyi) and for look-alike names that Python reads as one of
HIGH_NAMES. Reports name the code point (`U+202E RIGHT-TO-LEFT OVERRIDE`), file and line, never the character or the raw name: the
driver sends code point numbers, the host checks each one against its rule and looks the names up itself.
Python files are decoded with their declared encoding (Python 3.12 accepts e.g. `# coding: utf-7`, where U+202E is written `+IC4-`); other
files as UTF-8 (or UTF-16/32 when they start with a BOM), invalid bytes replaced. A file with a NUL byte in its first 8 KB and no
UTF-16/32 BOM is binary and not checked (Python files are always read as text). Text files over MAX_TEXT_BYTES are not checked
(INCOMPLETE). Line numbers count line feeds (LF).
"""
from __future__ import annotations

import unicodedata

from .context import CheckContext
from .filecheck import WALK, as_int, finish, read_lines, run_driver, targets
from .model import CheckResult, CheckStatus, Finding, Severity, clean_text

NAME = "hidden-characters"
MAX_TEXT_BYTES = 5 * 1024 * 1024    # per text file
CAP_PER_FILE = 20                   # findings per file and rule; the rest are counted as "not listed (cap reached)"
SHOWN_CODE_POINTS = 5               # code points named per finding, then "and N more"
PY_EXT = (".py", ".pyi")
HIGH_NAMES = frozenset({"eval", "exec", "compile", "__import__", "open", "getattr", "setattr", "delattr", "globals", "locals",
                        "vars", "breakpoint", "__builtins__"})

_BODY = r"""
import io, re, tokenize, unicodedata
MAXB, CAP, NCP = %d, %d, %d
HID = re.compile('[\u202a-\u202e\u2066-\u2069\u200b-\u200d\u2060\ufeff\U000e0000-\U000e007f]')
def rule_of(c):
    if 0x202a <= c <= 0x202e or 0x2066 <= c <= 0x2069:
        return 'bidi-control'
    if 0xe0000 <= c <= 0xe007f:
        return 'tag-character'
    return 'invisible'
def letter(ch):
    return not ch.isascii() and unicodedata.category(ch)[0] in 'LM'
def joined(t, i):
    if i == 0 or i + 1 >= len(t):
        return False
    b = t[i + 1]
    if letter(t[i - 1]) and letter(b):
        return True
    j = i - 1
    while j > 0 and (t[j] == '\ufe0f' or '\U0001f3fb' <= t[j] <= '\U0001f3ff'):
        j -= 1
    return unicodedata.category(t[j]) == 'So' and unicodedata.category(b) == 'So'
def binary(h):
    return h[:2] not in (b'\xff\xfe', b'\xfe\xff') and h[:4] != b'\x00\x00\xfe\xff' and b'\x00' in h[:8192]
def decode(raw, py):
    enc = 'utf-8'
    if py:
        try:
            enc = tokenize.detect_encoding(io.BytesIO(raw).readline)[0]
        except Exception:
            enc = 'utf-8'
        if enc == 'utf-8-sig':
            enc = 'utf-8'
    elif raw[:4] in (b'\xff\xfe\x00\x00', b'\x00\x00\xfe\xff'):
        enc = 'utf-32-le' if raw[0] == 0xff else 'utf-32-be'
    elif raw[:2] in (b'\xff\xfe', b'\xfe\xff'):
        enc = 'utf-16-le' if raw[0] == 0xff else 'utf-16-be'
    elif binary(raw):
        return None
    try:
        return raw.decode(enc, 'replace')
    except Exception:
        return raw.decode('utf-8', 'replace')
def cps(s):
    s = sorted(s)
    return s[:NCP], max(0, len(s) - NCP)
def chars(t):
    groups, per_rule, last_over, more = {}, {}, {}, 0
    line, last = 1, 0
    for m in HID.finditer(t):
        i = m.start()
        c = ord(t[i])
        if (c == 0xfeff and i == 0) or (c in (0x200c, 0x200d) and joined(t, i)):
            continue
        line += t.count('\n', last, i)
        last = i
        r = rule_of(c)
        k = (r, line)
        if k in groups:
            groups[k].add(c)
        elif per_rule.get(r, 0) < CAP:
            per_rule[r] = per_rule.get(r, 0) + 1
            groups[k] = {c}
        elif last_over.get(r) != line:
            last_over[r] = line
            more += 1
    return [[r, ln] + list(cps(s)) for (r, ln), s in groups.items()], more
def names(raw):
    found, over = {}, set()
    try:
        for tok in tokenize.tokenize(io.BytesIO(raw).readline):
            if tok.type != tokenize.NAME or tok.string.isascii():
                continue
            n = unicodedata.normalize('NFKC', tok.string)
            if n == tok.string:
                continue
            ln, e = tok.start[0], found.get(n)
            if e is not None:
                if ln != e[3]:
                    e[1] += 1
                    e[3] = ln
            elif len(found) < CAP:
                ch = {ord(x) for x in tok.string if unicodedata.normalize('NFKC', x) != x}
                found[n] = [ln, 1, ch or {ord(x) for x in tok.string if not x.isascii()}, ln]
            else:
                over.add(n)
    except Exception:
        pass
    return [[n, e[0], e[1]] + list(cps(e[2])) for n, e in found.items()], len(over)
ntext = nbin = 0
for p in files:
    rel = os.path.relpath(p, ROOT)
    py = rel.endswith(('.py', '.pyi'))
    try:
        with open(p, 'rb') as fh:
            raw = fh.read(8192)
            if not py and binary(raw):
                nbin += 1
                continue
            raw += fh.read(MAXB + 1 - len(raw))
    except (OSError, ValueError) as e:
        out({'file': rel, 'failed': type(e).__name__})
        continue
    if len(raw) > MAXB:
        out({'file': rel, 'skipped': 'too-large'})
        continue
    t = decode(raw, py)
    ntext += 1
    hits, more = chars(t)
    found, over = names(raw) if py and not t.isascii() else ([], 0)
    if hits or found or more or over:
        out({'file': rel, 'hits': hits, 'names': found, 'more': more + over})
out({'done': True, 'count': len(files), 'truncated': truncated, 'text': ntext, 'binary': nbin})
"""
DRIVER = WALK + _BODY % (MAX_TEXT_BYTES, CAP_PER_FILE, SHOWN_CODE_POINTS)

_RULES = {
    "bidi-control": (lambda c: 0x202A <= c <= 0x202E or 0x2066 <= c <= 0x2069, "bidirectional control character(s)"),
    "tag-character": (lambda c: 0xE0000 <= c <= 0xE007F, "invisible tag character(s)"),
    "invisible": (lambda c: c in (0x200B, 0x200C, 0x200D, 0x2060, 0xFEFF), "invisible character(s)"),
}


def code_point(c: int) -> str:
    """`U+202E RIGHT-TO-LEFT OVERRIDE`: the number and the Unicode name, never the character."""
    return f"U+{c:04X} " + (unicodedata.name(chr(c), "") or "(no Unicode name)")


def _cps(v, extra, ok) -> str:
    if (not isinstance(v, list) or not 0 < len(v) <= SHOWN_CODE_POINTS or as_int(extra) is None
            or not all(as_int(c) is not None and c <= 0x10FFFF and ok(c) for c in v)):
        raise ValueError("malformed code point list")
    return ", ".join(code_point(c) for c in v) + (f" and {extra} more" if extra else "")


def _shown(name: str) -> str:
    """How Python reads the name; non-ASCII letters escaped (`\\u03bc`) so the report stays plain ASCII text."""
    return "'" + (name if name.isascii() else name.encode("ascii", "backslashreplace").decode("ascii")) + "'"


def _findings(o: dict) -> tuple[list[Finding], int]:
    path, py = clean_text(o["file"], 300), o["file"].endswith(PY_EXT)
    hits, names, more = o.get("hits"), o.get("names"), as_int(o.get("more"))
    if not isinstance(hits, list) or not isinstance(names, list) or more is None:
        raise ValueError("malformed file entry")
    out = []
    for h in hits:
        if not (isinstance(h, list) and len(h) == 4 and h[0] in _RULES and as_int(h[1], 1) is not None):
            raise ValueError("malformed hit")
        ok, what = _RULES[h[0]]
        sev = Severity.HIGH if py and h[0] in ("bidi-control", "tag-character") else Severity.MEDIUM
        out.append(Finding(check=NAME, rule_id=f"{NAME}.{h[0]}", severity=sev, category="hidden-character", path=path, line=h[1],
                           message=clean_text(f"{what} on this line: {_cps(h[2], h[3], ok)}. The characters themselves are not shown")))
    for n in names:
        if not (isinstance(n, list) and len(n) == 5 and isinstance(n[0], str) and 0 < len(n[0]) <= 200 and n[0].isidentifier()
                and as_int(n[1], 1) is not None and as_int(n[2], 1) is not None):
            raise ValueError("malformed name entry")
        sev = Severity.HIGH if n[0] in HIGH_NAMES else Severity.MEDIUM
        out.append(Finding(check=NAME, rule_id=f"{NAME}.lookalike-identifier", severity=sev, category="hidden-character", path=path,
                           line=n[1], message=clean_text(
                               f"a name written with look-alike characters ({_cps(n[3], n[4], lambda c: c > 0x7F)}) "
                               f"that Python reads as {_shown(n[0])}; on {n[2]} line(s), the first is shown. The name as written is not shown")))
    return out, more


def parse_output(text: str, expected: list[str]) -> tuple[list[Finding], list[str], int, dict]:
    """(findings, per-file problems, findings not listed, completion marker). ValueError on malformed or incomplete output."""
    per_file, done = read_lines(text, expected)
    findings, problems, more = [], [], 0
    for o in per_file:
        f = clean_text(o["file"], 200)
        if "failed" in o:
            problems.append(f"{f}: could not be read ({clean_text(o['failed'], 40)})")
        elif o.get("skipped") == "too-large":
            problems.append(f"{f}: not checked (text file larger than {MAX_TEXT_BYTES // (1024 * 1024)} MB)")
        else:
            got, n = _findings(o)
            findings += got
            more += n
    if as_int(done.get("text")) is None or as_int(done.get("binary")) is None:
        raise ValueError("malformed completion marker")
    return findings, problems, more, done


def run_check(ctx: CheckContext) -> CheckResult:
    files = targets(ctx.files)
    if not files:
        return CheckResult(NAME, CheckStatus.NOT_APPLICABLE, detail="no files")
    res, stdout = run_driver(ctx, NAME, DRIVER, "unicodedata/tokenize", "hidden-character check")
    if stdout is None:
        return res
    try:
        findings, problems, more, done = parse_output(stdout, files)
    except ValueError as e:
        res.detail = clean_text(f"driver output unusable: {e}")
        return res
    res.notes = [f"{done['count']} file(s) looked at: {done['text']} text file(s) checked, {done['binary']} binary file(s) not checked; "
                 "nothing was imported or executed"]
    return finish(res, ctx, findings, problems, more, done["truncated"])
