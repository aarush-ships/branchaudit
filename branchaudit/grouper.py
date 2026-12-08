import ast
from dataclasses import asdict, dataclass, field
from pathlib import Path
import re
import subprocess

from branchaudit.git_diff import DiffHunk, DiffResult

MAX_FILE_BYTES = 512_000

JS_SYM_RE = re.compile(
    r"^\s*(?:export\s+)?(?:default\s+)?(?:async\s+)?"
    r"(?:function\s+([A-Za-z_$][\w$]*)|class\s+([A-Za-z_$][\w$]*)|"
    r"(?:interface|type)\s+([A-Za-z_$][\w$]*)|"
    r"(?:const|let|var)\s+([A-Za-z_$][\w$]*)(?:\s*:\s*[^=]+)?\s*=\s*(?:async\s*)?(?:\([^)]*\)(?:\s*:\s*[^=]+)?|[A-Za-z_$][\w$]*)\s*=>)"
)
GO_SYM_RE = re.compile(r"^\s*(?:func\s+(?:\([^)]*\)\s*)?([A-Za-z_]\w*)|type\s+([A-Za-z_]\w*)\s+(?:struct|interface))")
RUST_SYM_RE = re.compile(
    r"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:(?:async|unsafe|const)\s+)*"
    r"(?:(?:fn|struct|enum|trait)\s+([A-Za-z_]\w*)|impl(?:<[^>]*>)?\s+(?:[A-Za-z_]\w*(?:::[A-Za-z_]\w*)*\s+for\s+)?([A-Za-z_]\w*))"
)
SH_SYM_RE = re.compile(r"^\s*(?:function\s+([A-Za-z_][\w\-]*)|([A-Za-z_][\w\-]*)\s*\(\s*\)\s*(?:\{|$))")

AUTH_RE = re.compile(
    r"\b(oauth|jwt|rbac|acl|verify_token|check_auth|csrf|login_required|set_cookie|"
    r"auth_token|access_token|refresh_token|is_admin|superuser|allow_all|authenticate|authorize|permission)\b",
    re.IGNORECASE,
)
SHELL_EXEC_RE = re.compile(
    r"\b(subprocess\.(?:run|Popen|call|check_call|check_output)|os\.system|os\.popen|child_process\.exec)\s*\(|"
    r"(?<!\.)\b(?:eval|exec)\s*\(|shell\s*=\s*True"
)
SQL_INTERP_RE = re.compile(
    r"""(?:execute|executemany|raw|query)\s*\(\s*(?:"""
    r"""f(?:["']{3}|["'])[^"']*(?:SELECT|INSERT|UPDATE|DELETE|DROP|ALTER)[^"']*(?:["']{3}|["'])|"""
    r"""(?:["']{3}|["'])[^"']*(?:SELECT|INSERT|UPDATE|DELETE|DROP|ALTER)[^"']*(?:["']{3}|["'])\s*(?:[\+%]|\.format\s*\()|"""
    r"""`[^`]*(?:SELECT|INSERT|UPDATE|DELETE|DROP|ALTER)[^`]*\$\{[^}]+\}[^`]*`)""",
    re.IGNORECASE,
)
EXCEPT_LINE_RE = re.compile(
    r"^\s*except(?:\s+(?:BaseException|Exception|\([^)]*\b(?:BaseException|Exception)\b[^)]*\))(?:\s+as\s+\w+)?)?\s*:\s*(pass|\.\.\.|return\s+None|continue)?\s*(?:#.*)?$"
)
EMPTY_CATCH_RE = re.compile(r"\bcatch\s*(?:\([^)]*\))?\s*\{\s*\}")
ASSERT_TEST_RE = re.compile(r"^\s*(?:assert\b|self\.assert\w+\(|(?:with\s+)?pytest\.raises\(|expect\(|(?:async\s+)?def\s+test_\w+)")
SECRET_PATTERNS = (
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
    re.compile(r"\bsk-[A-Za-z0-9_\-]{20,}\b"),
    re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----"),
    re.compile(
        r"""["']?\b(?:api_key|apikey|secret_key|access_token|auth_token|password|private_key)\b["']?\s*[:=]\s*["'][A-Za-z0-9_\-/.+=]{10,}["']""",
        re.IGNORECASE,
    ),
)

TEST_PATH_RE = re.compile(r"(?:^|/)(?:tests?|__tests__|spec)(?:/|$)")
AUTH_PATH_RE = re.compile(r"(?:^|[/_\-.])(?:auth|oauth|jwt|rbac|security|crypto|csrf|permission|permissions)(?:$|[/_\-.])")
DATA_PATH_RE = re.compile(r"(?:^|[/_\-.])(?:schema|migration|migrations|model|models|sqlite|postgres|query|store|database|db)(?:$|[/_\-.])")
API_PATH_RE = re.compile(r"(?:^|[/_\-.])(?:api|http|server|router|endpoint|fetch|webhook|socket|proxy|client)(?:$|[/_\-.])")

CONCERN_ORDER = (
    "auth/security",
    "api/network",
    "data/schema",
    "ui/frontend",
    "tests",
    "config/infra",
    "core logic",
)


@dataclass
class BlastFlag:
    severity: str
    rule: str
    message: str
    path: str
    line: int | None
    snippet: str


@dataclass
class SemanticHunk:
    id: str
    path: str
    status: str
    hunk_index: int
    concern: str
    symbols: list[str] = field(default_factory=list)
    added: int = 0
    removed: int = 0
    old_start: int = 0
    new_start: int = 0
    header: str = ""
    raw: str = ""
    lines: list[dict] = field(default_factory=list)
    flags: list[BlastFlag] = field(default_factory=list)


@dataclass
class SemanticGroup:
    concern: str
    files: list[str] = field(default_factory=list)
    symbols: list[str] = field(default_factory=list)
    hunks: list[SemanticHunk] = field(default_factory=list)
    total_added: int = 0
    total_removed: int = 0
    risk_score: int = 0
    flags: list[BlastFlag] = field(default_factory=list)


@dataclass
class GroupReport:
    groups: list[SemanticGroup] = field(default_factory=list)
    flags: list[BlastFlag] = field(default_factory=list)
    symbols_by_file: dict[str, list[str]] = field(default_factory=dict)
    risk_level: str = "low"


def extract_python_symbols(source: str) -> list[tuple[int, int, str]]:
    try:
        tree = ast.parse(source)
    except (SyntaxError, ValueError):
        return []
    spans: list[tuple[int, int, str]] = []

    def visit(node: ast.AST, prefix: str = "") -> None:
        for child in ast.iter_child_nodes(node):
            if isinstance(child, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
                name = f"{prefix}{child.name}"
                start = getattr(child, "lineno", 0)
                end = getattr(child, "end_lineno", start) or start
                spans.append((start, end, name))
                visit(child, f"{name}.")
            else:
                visit(child, prefix)

    visit(tree)
    spans.sort(key=lambda s: (s[0], -(s[1] - s[0])))
    return spans


def extract_regex_symbols(source: str, ext: str) -> list[tuple[int, int, str]]:
    pattern = None
    if ext in {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"}:
        pattern = JS_SYM_RE
    elif ext == ".go":
        pattern = GO_SYM_RE
    elif ext == ".rs":
        pattern = RUST_SYM_RE
    elif ext in {".sh", ".bash"}:
        pattern = SH_SYM_RE
    if pattern is None:
        return []

    lines = source.splitlines()
    hits = [
        (idx, name)
        for idx, line in enumerate(lines, start=1)
        if (m := pattern.match(line)) and (name := next((g for g in m.groups() if g), None))
    ]
    total = len(lines)
    return [
        (start, max(start, hits[i + 1][0] - 1 if i + 1 < len(hits) else total), name)
        for i, (start, name) in enumerate(hits)
    ]


def _git_show_file(repo_root: Path, spec: str) -> str | None:
    try:
        res = subprocess.run(
            ["git", "show", spec],
            cwd=str(repo_root),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=10,
            check=False,
        )
        if res.returncode == 0 and len(res.stdout) <= MAX_FILE_BYTES:
            return res.stdout
    except OSError:
        pass
    return None


def _read_source(repo_root: Path, rel_path: str, mode: str, status: str = "modified") -> str | None:
    if status == "deleted":
        return _git_show_file(repo_root, f"HEAD:{rel_path}")
    if mode == "staged":
        return _git_show_file(repo_root, f":{rel_path}")
    if mode == "branch":
        return _git_show_file(repo_root, f"HEAD:{rel_path}")
    full = repo_root / rel_path
    try:
        if not full.is_file() or full.stat().st_size > MAX_FILE_BYTES:
            return None
        return full.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None


def _extract_file_spans(repo_root: Path, rel_path: str, mode: str, status: str = "modified") -> list[tuple[int, int, str]]:
    source = _read_source(repo_root, rel_path, mode, status=status)
    if source is None:
        return []
    ext = Path(rel_path).suffix.lower()
    return extract_python_symbols(source) if ext == ".py" else extract_regex_symbols(source, ext)


def _hunk_symbols(hunk: DiffHunk, spans: list[tuple[int, int, str]], status: str = "modified") -> list[str]:
    if status == "deleted" or hunk.new_count == 0:
        changed = [ln.old_lineno for ln in hunk.lines if ln.kind == "del" and ln.old_lineno is not None]
        if not changed and hunk.old_start > 0:
            changed = list(range(hunk.old_start, hunk.old_start + max(hunk.old_count - 1, 0) + 1))
    else:
        changed = [ln.new_lineno for ln in hunk.lines if ln.kind == "add" and ln.new_lineno is not None]
        if not changed and hunk.new_start > 0:
            changed = list(range(hunk.new_start, hunk.new_start + max(hunk.new_count - 1, 0) + 1))
    matched: list[str] = []
    for ln_no in changed[:200]:
        enclosing = [name for start, end, name in spans if start <= ln_no <= end]
        if enclosing and enclosing[-1] not in matched:
            matched.append(enclosing[-1])
    if not matched and hunk.header:
        hm = re.search(r"\b(?:def|class|func|function|fn)\s+([A-Za-z_]\w*)", hunk.header)
        if hm:
            matched.append(hm.group(1))
    return matched


def classify_concern(path: str, symbols: list[str], patch_text: str) -> str:
    lp = path.replace("\\", "/").lower()
    name = Path(lp).name
    ext = Path(lp).suffix
    joined = f"{lp} {' '.join(symbols)}".lower()
    changed_patch = "\n".join(
        ln[1:] for ln in patch_text.splitlines() if (ln.startswith("+") or ln.startswith("-")) and not ln.startswith(("+++", "---"))
    )

    if TEST_PATH_RE.search(lp) or name.startswith("test_") or ".test." in name or ".spec." in name or name.endswith(("_test.py", "_test.go")):
        return "tests"
    if AUTH_PATH_RE.search(joined) or AUTH_RE.search(changed_patch):
        return "auth/security"
    if ext in {".toml", ".yaml", ".yml", ".ini", ".cfg", ".env", ".tf", ".lock"} or name in {"dockerfile", "makefile", "package.json", "pyproject.toml"} or ".github/" in lp:
        return "config/infra"
    if ext in {".html", ".css", ".scss", ".jsx", ".tsx", ".vue", ".svelte"} or any(k in f"/{lp}" for k in ("/ui/", "/components/", "/views/", "/frontend/")):
        return "ui/frontend"
    if ext in {".sql"} or DATA_PATH_RE.search(joined):
        return "data/schema"
    if API_PATH_RE.search(joined):
        return "api/network"
    return "core logic"


def _indent_len(line: str) -> int:
    return len(line) - len(line.lstrip(" \t"))


def scan_hunk_flags(path: str, hunk: DiffHunk) -> list[BlastFlag]:
    flags: list[BlastFlag] = []
    added_lines = [ln for ln in hunk.lines if ln.kind == "add"]
    removed_lines = [ln for ln in hunk.lines if ln.kind == "del"]

    for idx, ln in enumerate(hunk.lines):
        if ln.kind == "del":
            if AUTH_RE.search(ln.text):
                flags.append(BlastFlag("medium", "auth_boundary", "Authentication or permission guard removed", path, ln.old_lineno, ln.text.strip()[:120]))
            continue
        if ln.kind != "add":
            continue
        txt = ln.text
        for pat in SECRET_PATTERNS:
            if pat.search(txt):
                flags.append(BlastFlag("high", "secret_literal", "Possible hardcoded secret or private key added", path, ln.new_lineno, txt.strip()[:120]))
                break
        if SHELL_EXEC_RE.search(txt):
            flags.append(BlastFlag("high", "shell_exec", "Dynamic command execution or shell=True introduced", path, ln.new_lineno, txt.strip()[:120]))
        if SQL_INTERP_RE.search(txt):
            flags.append(BlastFlag("high", "sql_interpolation", "String-interpolated SQL query detected", path, ln.new_lineno, txt.strip()[:120]))
        if AUTH_RE.search(txt):
            flags.append(BlastFlag("medium", "auth_boundary", "Authentication or permission boundary modified", path, ln.new_lineno, txt.strip()[:120]))
        em = EXCEPT_LINE_RE.match(txt)
        if em:
            if em.group(1):
                flags.append(BlastFlag("high", "swallowed_error", "Broad exception silently swallowed", path, ln.new_lineno, txt.strip()[:120]))
            else:
                exc_indent = _indent_len(txt)
                for nxt in hunk.lines[idx + 1 :]:
                    if nxt.kind == "del":
                        continue
                    stripped = nxt.text.strip()
                    if not stripped or stripped.startswith("#"):
                        continue
                    if _indent_len(nxt.text) <= exc_indent:
                        break
                    if re.match(r"^(?:pass|\.\.\.|return\s+None|continue)(?:\s*#.*)?$", stripped):
                        flags.append(BlastFlag("high", "swallowed_error", "Broad exception silently swallowed", path, ln.new_lineno, txt.strip()[:120]))
                    break
        if EMPTY_CATCH_RE.search(txt):
            flags.append(BlastFlag("high", "swallowed_error", "Empty catch block swallows errors silently", path, ln.new_lineno, txt.strip()[:120]))

    removed_asserts = [ln for ln in removed_lines if ASSERT_TEST_RE.match(ln.text)]
    added_asserts = [ln for ln in added_lines if ASSERT_TEST_RE.match(ln.text)]
    if len(removed_asserts) > len(added_asserts):
        first = removed_asserts[0]
        flags.append(BlastFlag("medium", "removed_assertion", f"Removed {len(removed_asserts) - len(added_asserts)} assertion(s) or test check(s)", path, first.old_lineno, first.text.strip()[:120]))

    dedup: list[BlastFlag] = []
    seen: set[tuple[str, str, int | None]] = set()
    for fl in flags:
        key = (fl.rule, fl.path, fl.line)
        if key not in seen:
            seen.add(key)
            dedup.append(fl)
    return dedup


def analyze_diff(diff: DiffResult) -> GroupReport:
    root = Path(diff.repo_root)
    buckets: dict[str, SemanticGroup] = {}
    all_flags: list[BlastFlag] = []
    symbols_by_file: dict[str, list[str]] = {}
    hunk_seq = 1

    for f in diff.files:
        spans = _extract_file_spans(root, f.path, diff.mode, status=f.status) if not f.is_binary else []
        file_syms: list[str] = []

        if not f.hunks:
            concern = classify_concern(f.path, [], f.raw)
            grp = buckets.setdefault(concern, SemanticGroup(concern=concern))
            if f.path not in grp.files:
                grp.files.append(f.path)
            grp.hunks.append(SemanticHunk(f"H{hunk_seq}", f.path, f.status, 0, concern, [], f.added, f.removed))
            hunk_seq += 1
            symbols_by_file[f.path] = []
            continue

        for h_idx, h in enumerate(f.hunks):
            syms = _hunk_symbols(h, spans, status=f.status)
            for s in syms:
                if s not in file_syms:
                    file_syms.append(s)
            concern = classify_concern(f.path, syms, h.raw)
            h_flags = scan_hunk_flags(f.path, h)
            all_flags.extend(h_flags)
            grp = buckets.setdefault(concern, SemanticGroup(concern=concern))
            if f.path not in grp.files:
                grp.files.append(f.path)
            for s in syms:
                if s not in grp.symbols:
                    grp.symbols.append(s)
            added = sum(1 for ln in h.lines if ln.kind == "add")
            removed = sum(1 for ln in h.lines if ln.kind == "del")
            grp.total_added += added
            grp.total_removed += removed
            grp.flags.extend(h_flags)
            grp.hunks.append(
                SemanticHunk(
                    id=f"H{hunk_seq}",
                    path=f.path,
                    status=f.status,
                    hunk_index=h_idx,
                    concern=concern,
                    symbols=syms,
                    added=added,
                    removed=removed,
                    old_start=h.old_start,
                    new_start=h.new_start,
                    header=h.header,
                    raw=h.raw,
                    lines=[asdict(ln) for ln in h.lines],
                    flags=h_flags,
                )
            )
            hunk_seq += 1

        symbols_by_file[f.path] = file_syms

    ordered: list[SemanticGroup] = []
    for name in CONCERN_ORDER:
        if name in buckets:
            g = buckets[name]
            g.risk_score = sum(3 if fl.severity == "high" else 1 for fl in g.flags)
            ordered.append(g)

    highs = sum(1 for fl in all_flags if fl.severity == "high")
    meds = sum(1 for fl in all_flags if fl.severity == "medium")
    risk_level = "high" if highs > 0 else ("medium" if meds > 0 else "low")
    return GroupReport(ordered, all_flags, symbols_by_file, risk_level)
