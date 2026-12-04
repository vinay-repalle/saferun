"""Check `suspicious-files`: files that do not belong in a script project, run INSIDE the python sandbox image.

Each file is judged by its name and its first HEAD_BYTES bytes (plus 4 bytes at the PE header offset); nothing is opened as an archive,
imported or executed, so there is no file-size limit. Rule ids `suspicious-files.*`, at most one of the first four per file:
  native-library      .so (also .so.1.2), .dll, .dylib, .pyd by name, or ELF/PE/Mach-O content under such a name   medium
  extension-mismatch  ELF/PE/Mach-O or archive content under a name that claims a different type (image, text, data, document,
                      Python source); zip content in a zip-based office/e-book file (.docx, .xlsx, .epub ...) is normal   medium
  executable          ELF, PE (`MZ` with a real `PE\\0\\0` header) or Mach-O (thin or fat; Java .class files are not Mach-O)   medium
  archive             zip, gzip, bzip2, xz, 7z, rar, zstd or tar content, or an archive extension (.zip, .whl, .pyz ...)   low
and, independently:
  pyc-without-source  a .pyc/.pyo with no matching .py/.pyw (both `__pycache__/name.cpython-312.pyc` and old `name.pyc`)   low
  python-autorun      .pth, sitecustomize.py, usercustomize.py: Python runs them by itself at start-up when they are installed   medium
Archives and orphan .pyc files are low (owner decision): SafeRun cannot look inside them, but they are common in honest projects.
Low and medium both make the verdict WARNING.
"""
from __future__ import annotations

from .context import CheckContext
from .filecheck import WALK, as_int, finish, read_lines, run_driver, targets
from .model import CheckResult, CheckStatus, Finding, Severity, clean_text

NAME = "suspicious-files"
HEAD_BYTES = 4096
EXECUTABLE_KINDS = ("ELF", "PE", "Mach-O")
ARCHIVE_KINDS = ("zip", "gzip", "bzip2", "xz", "7z", "rar", "zstd", "tar")
LIBRARY_EXT = (".dll", ".dylib", ".pyd")           # and .so / .so.N.N, matched separately
ARCHIVE_EXT = (".zip", ".tar", ".gz", ".tgz", ".bz2", ".tbz2", ".xz", ".txz", ".7z", ".rar", ".zst", ".whl", ".egg", ".pyz")
ZIP_DOCUMENT_EXT = (".docx", ".xlsx", ".pptx", ".odt", ".ods", ".odp", ".epub")
DATA_EXT = (".png", ".jpg", ".jpeg", ".gif", ".bmp", ".ico", ".webp", ".tif", ".tiff", ".svg",
            ".txt", ".md", ".rst", ".csv", ".tsv", ".json", ".yaml", ".yml", ".toml", ".ini", ".cfg", ".conf", ".xml", ".html",
            ".htm", ".css", ".log", ".pdf", ".py", ".pyi", ".pyw",
            ".mp3", ".wav", ".ogg", ".mp4", ".mov", ".avi", ".webm",
            ".doc", ".xls", ".ppt") + ZIP_DOCUMENT_EXT
AUTORUN_NAMES = ("sitecustomize.py", "usercustomize.py")

_BODY = r"""
import re, struct
HEAD = %d
EXEC, LIB, ARCH_EXT, ZIP_DOCS, DATA, AUTO = %r, %r, %r, %r, %r, %r
SO = re.compile(r'\.so(\.[0-9]+)*$')
MACHO = (b'\xfe\xed\xfa\xce', b'\xfe\xed\xfa\xcf', b'\xce\xfa\xed\xfe', b'\xcf\xfa\xed\xfe')
def kind(fh, h):
    if h[:4] == b'\x7fELF':
        return 'ELF'
    if h[:2] == b'MZ' and len(h) >= 64:
        off = struct.unpack_from('<I', h, 60)[0]
        if off + 4 <= len(h):
            sig = h[off:off + 4]
        else:
            fh.seek(off)
            sig = fh.read(4)
        if sig == b'PE\x00\x00':
            return 'PE'
    if h[:4] in MACHO:
        return 'Mach-O'
    if h[:4] in (b'\xca\xfe\xba\xbe', b'\xca\xfe\xba\xbf') and len(h) >= 8 and 0 < struct.unpack_from('>I', h, 4)[0] < 20:
        return 'Mach-O'
    if h[:4] in (b'PK\x03\x04', b'PK\x05\x06', b'PK\x07\x08'):
        return 'zip'
    if h[:3] == b'\x1f\x8b\x08':
        return 'gzip'
    if h[:3] == b'BZh' and h[3:4] in b'123456789' and len(h) >= 10 and h[4:10] in (b'1AY&SY', b'\x17rE8P\x90'):
        return 'bzip2'
    if h[:6] == b'\xfd7zXZ\x00':
        return 'xz'
    if h[:6] == b'7z\xbc\xaf\x27\x1c':
        return '7z'
    if h[:6] == b'Rar!\x1a\x07':
        return 'rar'
    if h[:4] == b'\x28\xb5\x2f\xfd':
        return 'zstd'
    if h[257:262] == b'ustar':
        return 'tar'
    return None
rels = [os.path.relpath(p, ROOT) for p in files]
ALL = set(rels)
def has_source(rel):
    d, n = os.path.split(rel)
    if os.path.basename(d) == '__pycache__':
        d, stem = os.path.dirname(d), n.split('.')[0]
    else:
        stem = n[:-4]
    return any(os.path.join(d, stem + e) in ALL for e in ('.py', '.pyw'))
for p, rel in zip(files, rels):
    low = os.path.basename(rel).lower()
    ext = os.path.splitext(low)[1]
    lib = ext in LIB or SO.search(low) is not None
    rules = []
    if ext in ('.pyc', '.pyo') and not has_source(rel):
        rules.append(['pyc-without-source', None])
    if ext == '.pth' or low in AUTO:
        rules.append(['python-autorun', None])
    try:
        with open(p, 'rb') as fh:
            k = kind(fh, fh.read(HEAD))
    except (OSError, ValueError, OverflowError) as e:
        out({'file': rel, 'rules': rules, 'failed': type(e).__name__})
        continue
    if k in EXEC:
        rules.append(['native-library' if lib else 'extension-mismatch' if ext in DATA else 'executable', k])
    elif lib:
        rules.append(['native-library', None])
    elif k is not None:
        if not (k == 'zip' and ext in ZIP_DOCS):
            rules.append(['extension-mismatch' if ext in DATA else 'archive', k])
    elif ext in ARCH_EXT:
        rules.append(['archive', None])
    if rules:
        out({'file': rel, 'rules': rules})
out({'done': True, 'count': len(files), 'truncated': truncated})
"""
DRIVER = WALK + _BODY % (HEAD_BYTES, EXECUTABLE_KINDS, LIBRARY_EXT, ARCHIVE_EXT, ZIP_DOCUMENT_EXT, DATA_EXT, AUTORUN_NAMES)

_SEVERITY = {"native-library": Severity.MEDIUM, "extension-mismatch": Severity.MEDIUM, "executable": Severity.MEDIUM,
             "archive": Severity.LOW, "pyc-without-source": Severity.LOW, "python-autorun": Severity.MEDIUM}
_DETAILS = {"native-library": EXECUTABLE_KINDS + (None,), "extension-mismatch": EXECUTABLE_KINDS + ARCHIVE_KINDS,
            "executable": EXECUTABLE_KINDS, "archive": ARCHIVE_KINDS + (None,), "pyc-without-source": (None,), "python-autorun": (None,)}
_WHAT = {"ELF": "an ELF program (Linux)", "PE": "a PE program (Windows)", "Mach-O": "a Mach-O program (macOS)"}


def _what(kind: str) -> str:
    return _WHAT.get(kind) or f"a {kind} archive"


def _message(rule: str, kind: str | None, path: str) -> str:
    if rule == "native-library":
        how = f"{kind} content" if kind else "by its file name"
        return f"native library ({how}); Python can load it and run its machine code, which SafeRun cannot check"
    if rule == "extension-mismatch":
        return f"the content is {_what(kind)}, which does not match the file name"
    if rule == "executable":
        return f"compiled program ({kind}); SafeRun cannot check what it does"
    if rule == "archive":
        return (f"archive ({kind})" if kind else "archive (by its file name)") + "; SafeRun does not look inside archives"
    if rule == "pyc-without-source":
        return "compiled Python file with no matching .py source in the project; its code cannot be read or checked"
    if path.lower().endswith(".pth"):
        return ".pth file: Python runs its import lines at every start-up when it is in a site-packages folder"
    return "Python imports a file with this name by itself at start-up when it is on its path (before any script runs)"


def parse_output(text: str, expected: list[str]) -> tuple[list[Finding], list[str], dict]:
    """(findings, per-file problems, completion marker). ValueError on malformed or incomplete output."""
    per_file, done = read_lines(text, expected)
    findings, problems = [], []
    for o in per_file:
        rules = o.get("rules")
        if not isinstance(rules, list) or not (rules or "failed" in o):
            raise ValueError("malformed file entry")
        path = clean_text(o["file"], 300)
        for r in rules:
            if not (isinstance(r, list) and len(r) == 2 and r[0] in _DETAILS and r[1] in _DETAILS[r[0]]):
                raise ValueError("malformed rule entry")
            findings.append(Finding(check=NAME, rule_id=f"{NAME}.{r[0]}", severity=_SEVERITY[r[0]], category="suspicious-file",
                                    path=path, message=_message(r[0], r[1], o["file"])))
        if "failed" in o:
            problems.append(f"{clean_text(o['file'], 200)}: could not be read ({clean_text(o['failed'], 40)})")
    if as_int(done.get("count")) is None:
        raise ValueError("malformed completion marker")
    return findings, problems, done


def run_check(ctx: CheckContext) -> CheckResult:
    files = targets(ctx.files)
    if not files:
        return CheckResult(NAME, CheckStatus.NOT_APPLICABLE, detail="no files")
    res, stdout = run_driver(ctx, NAME, DRIVER, "file signatures", "suspicious-file check")
    if stdout is None:
        return res
    try:
        findings, problems, done = parse_output(stdout, files)
    except ValueError as e:
        res.detail = clean_text(f"driver output unusable: {e}")
        return res
    res.notes = [f"{done['count']} file(s) checked by name and by their first {HEAD_BYTES} bytes; "
                 "nothing was unpacked, imported or executed"]
    return finish(res, ctx, findings, problems, 0, done["truncated"])
