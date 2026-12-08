from dataclasses import dataclass, field
from pathlib import Path
import re
import subprocess

HUNK_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@(.*)$")
BINARY_RE = re.compile(r"^Binary files (.+) and (.+) differ$")
MAX_DIFF_BYTES = 4_000_000
EMPTY_TREE_SHA = "4b825dc642cb6eb9a060e54bf8d69288fbee4904"
IGNORED_LOCKFILES = {"package-lock.json", "yarn.lock", "pnpm-lock.yaml", "Cargo.lock", "poetry.lock"}


@dataclass
class DiffLine:
    kind: str
    old_lineno: int | None
    new_lineno: int | None
    text: str


@dataclass
class DiffHunk:
    old_start: int
    old_count: int
    new_start: int
    new_count: int
    header: str
    lines: list[DiffLine] = field(default_factory=list)
    raw: str = ""


@dataclass
class FileDiff:
    path: str
    old_path: str | None
    status: str
    is_binary: bool
    added: int
    removed: int
    hunks: list[DiffHunk] = field(default_factory=list)
    raw: str = ""


@dataclass
class DiffResult:
    repo_root: str
    mode: str
    base_ref: str | None
    branch: str
    files: list[FileDiff] = field(default_factory=list)
    total_added: int = 0
    total_removed: int = 0
    empty_repo: bool = False
    truncated: bool = False
    error: str | None = None


def _run_git(args: list[str], cwd: Path, timeout: int = 30) -> subprocess.CompletedProcess[str]:
    cmd = [
        "git",
        "-c", "core.quotepath=false",
        "-c", "diff.noprefix=false",
        "-c", "diff.mnemonicPrefix=false",
        *args,
    ]
    try:
        return subprocess.run(
            cmd,
            cwd=str(cwd),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
        )
    except (FileNotFoundError, NotADirectoryError, PermissionError, subprocess.TimeoutExpired, OSError) as exc:
        return subprocess.CompletedProcess(cmd, 127, "", str(exc))


def find_repo_root(cwd: str | Path) -> Path:
    start = Path(cwd).resolve()
    res = _run_git(["rev-parse", "--show-toplevel"], start)
    if res.returncode == 0 and res.stdout.strip():
        return Path(res.stdout.strip()).resolve()
    return start


def has_commits(repo_root: Path) -> bool:
    return _run_git(["rev-parse", "--verify", "HEAD"], repo_root).returncode == 0


def get_current_branch(repo_root: Path) -> str:
    res = _run_git(["symbolic-ref", "--short", "HEAD"], repo_root)
    if res.returncode == 0 and res.stdout.strip():
        return res.stdout.strip()
    rev = _run_git(["rev-parse", "--short", "HEAD"], repo_root)
    if rev.returncode == 0 and rev.stdout.strip():
        return f"detached@{rev.stdout.strip()}"
    return "unborn"


def detect_default_base(repo_root: Path) -> str:
    for ref in ("origin/main", "origin/master", "main", "master"):
        if _run_git(["rev-parse", "--verify", "--quiet", ref], repo_root).returncode == 0:
            return ref
    return "HEAD"


def _unquote_git_path(raw: str) -> str:
    s = raw.rstrip("\r\n")
    if len(s) >= 2 and s[0] == '"' and s[-1] == '"':
        inner = s[1:-1]
        out: list[str] = []
        i = 0
        while i < len(inner):
            ch = inner[i]
            if ch == "\\" and i + 1 < len(inner):
                nxt = inner[i + 1]
                esc = {"n": "\n", "t": "\t", "r": "\r", "\\": "\\", '"': '"'}
                if nxt in esc:
                    out.append(esc[nxt])
                    i += 2
                    continue
            out.append(ch)
            i += 1
        return "".join(out)
    return s


def _strip_diff_prefix(path_str: str, prefix: str) -> str:
    raw = path_str.rstrip("\r\n")
    if not (len(raw) >= 2 and raw[0] == '"'):
        raw = raw.split("\t", 1)[0]
    cleaned = _unquote_git_path(raw)
    return cleaned[len(prefix) :] if cleaned.startswith(prefix) else cleaned


def _split_quoted_tokens(rest: str) -> tuple[str, str] | None:
    if rest.startswith('"'):
        i = 1
        esc = False
        while i < len(rest):
            c = rest[i]
            if esc:
                esc = False
            elif c == "\\":
                esc = True
            elif c == '"':
                first = rest[: i + 1]
                rem = rest[i + 1 :]
                if rem.startswith(" "):
                    return first, rem[1:]
                return None
            i += 1
        return None
    if rest.endswith('"'):
        marker = ' "b/'
        idx = rest.find(marker)
        if idx != -1:
            return rest[:idx], rest[idx + 1 :]
    if rest.startswith("a/"):
        body = rest[2:]
        if len(body) >= 3 and (len(body) - 3) % 2 == 0:
            mid = (len(body) - 3) // 2
            if body[mid : mid + 3] == " b/" and body[:mid] == body[mid + 3 :]:
                p = body[:mid]
                return f"a/{p}", f"b/{p}"
        idx = rest.rfind(" b/")
        if idx != -1:
            return rest[:idx], rest[idx + 1 :]
    return None


def _parse_diff_header(line: str) -> tuple[str | None, str | None]:
    if not line.startswith("diff --git "):
        return None, None
    toks = _split_quoted_tokens(line[11:].rstrip("\r\n"))
    if not toks:
        return None, None
    return _strip_diff_prefix(toks[0], "a/"), _strip_diff_prefix(toks[1], "b/")


def _parse_file_block(block_lines: list[str]) -> FileDiff | None:
    if not block_lines:
        return None
    old_path, new_path = _parse_diff_header(block_lines[0])
    status = "modified"
    is_binary = False
    rename_from: str | None = None
    rename_to: str | None = None
    hunks: list[DiffHunk] = []
    cur_hunk: DiffHunk | None = None
    cur_hunk_raw: list[str] = []
    old_ln = 0
    new_ln = 0

    for line in block_lines[1:]:
        if cur_hunk is None:
            if line.startswith("new file mode "):
                status = "added"
                continue
            if line.startswith("deleted file mode "):
                status = "deleted"
                continue
            if line.startswith("rename from "):
                rename_from = _unquote_git_path(line[12:])
                status = "renamed"
                continue
            if line.startswith("rename to "):
                rename_to = _unquote_git_path(line[10:])
                status = "renamed"
                continue
            if line == "GIT binary patch":
                is_binary = True
                continue
            bm = BINARY_RE.match(line)
            if bm:
                is_binary = True
                left_tok = bm.group(1)
                right_tok = bm.group(2)
                if left_tok == "/dev/null":
                    old_path = None
                else:
                    old_path = _strip_diff_prefix(left_tok, "a/")
                if right_tok == "/dev/null":
                    new_path = None
                else:
                    new_path = _strip_diff_prefix(right_tok, "b/")
                continue
            if line.startswith("--- "):
                val = line[4:].rstrip("\r\n")
                if val == "/dev/null":
                    status = "added"
                    old_path = None
                else:
                    old_path = _strip_diff_prefix(val, "a/")
                continue
            if line.startswith("+++ "):
                val = line[4:].rstrip("\r\n")
                if val == "/dev/null":
                    status = "deleted"
                    new_path = None
                else:
                    new_path = _strip_diff_prefix(val, "b/")
                continue

        hm = HUNK_RE.match(line)
        if hm:
            if cur_hunk is not None:
                cur_hunk.raw = "\n".join(cur_hunk_raw)
                hunks.append(cur_hunk)
            old_start = int(hm.group(1))
            old_count = int(hm.group(2)) if hm.group(2) is not None else 1
            new_start = int(hm.group(3))
            new_count = int(hm.group(4)) if hm.group(4) is not None else 1
            cur_hunk = DiffHunk(old_start, old_count, new_start, new_count, hm.group(5).strip())
            cur_hunk_raw = [line]
            old_ln = old_start
            new_ln = new_start
            continue

        if cur_hunk is not None:
            cur_hunk_raw.append(line)
            if line.startswith("+"):
                cur_hunk.lines.append(DiffLine("add", None, new_ln, line[1:]))
                new_ln += 1
            elif line.startswith("-"):
                cur_hunk.lines.append(DiffLine("del", old_ln, None, line[1:]))
                old_ln += 1
            elif line.startswith(" "):
                cur_hunk.lines.append(DiffLine("context", old_ln, new_ln, line[1:]))
                old_ln += 1
                new_ln += 1

    if cur_hunk is not None:
        cur_hunk.raw = "\n".join(cur_hunk_raw)
        hunks.append(cur_hunk)

    if rename_from is not None:
        old_path = rename_from
    if rename_to is not None:
        new_path = rename_to

    final_path = new_path or old_path or ""
    if not final_path or Path(final_path).name in IGNORED_LOCKFILES:
        return None
    if is_binary and status == "modified":
        status = "binary"

    added = sum(1 for h in hunks for ln in h.lines if ln.kind == "add")
    removed = sum(1 for h in hunks for ln in h.lines if ln.kind == "del")
    return FileDiff(final_path, old_path if old_path != final_path else None, status, is_binary, added, removed, hunks)


def parse_unified_diff(raw_diff: str) -> list[FileDiff]:
    if not raw_diff:
        return []
    blocks: list[list[str]] = []
    cur: list[str] = []
    for line in raw_diff.splitlines():
        if line.startswith("diff --git "):
            if cur:
                blocks.append(cur)
            cur = [line]
        elif cur:
            cur.append(line)
    if cur:
        blocks.append(cur)
    return [p for blk in blocks if (p := _parse_file_block(blk)) is not None]


def _collect_untracked(repo_root: Path) -> list[FileDiff]:
    res = _run_git(["ls-files", "--others", "--exclude-standard", "-z"], repo_root)
    if res.returncode != 0 or not res.stdout:
        return []
    out: list[FileDiff] = []
    for rel in res.stdout.split("\0"):
        if not rel:
            continue
        p_rel = Path(rel)
        if p_rel.name in IGNORED_LOCKFILES or "__pycache__" in p_rel.parts or p_rel.suffix in (".pyc", ".pyo"):
            continue
        full = repo_root / rel
        try:
            if not full.is_file() or full.is_symlink() or full.stat().st_size > 256_000:
                continue
            raw_bytes = full.read_bytes()
        except OSError:
            continue
        if b"\x00" in raw_bytes[:1024]:
            out.append(FileDiff(rel, None, "binary", True, 0, 0, []))
            continue
        lines = raw_bytes.decode("utf-8", errors="replace").splitlines()
        diff_lines = [DiffLine("add", None, i, txt) for i, txt in enumerate(lines, start=1)]
        raw_hunk = "\n".join([f"@@ -0,0 +1,{len(lines)} @@", *[f"+{txt}" for txt in lines]])
        hunk = DiffHunk(0, 0, 1, len(lines), "", diff_lines, raw_hunk)
        out.append(FileDiff(rel, None, "added", False, len(lines), 0, [hunk]))
        if len(out) >= 20:
            break
    return out


def _empty_tree_sha(repo_root: Path) -> str:
    res = _run_git(["hash-object", "-t", "tree", "/dev/null"], repo_root)
    if res.returncode == 0 and res.stdout.strip():
        return res.stdout.strip()
    return EMPTY_TREE_SHA


def collect_diff(repo: str | Path = ".", mode: str = "all", base: str | None = None) -> DiffResult:
    root = find_repo_root(repo)
    check = _run_git(["rev-parse", "--is-inside-work-tree"], root)
    if check.returncode != 0 or check.stdout.strip().lower() != "true":
        return DiffResult(str(root), mode, base, "none", error=check.stderr.strip() or "Not inside a git work tree")

    commits = has_commits(root)
    branch = get_current_branch(root)
    resolved_base = base

    if mode == "staged":
        cmd = ["diff", "--cached", "-M", "--no-color", "--unified=3"]
    elif mode == "branch":
        if not commits:
            return DiffResult(str(root), mode, resolved_base, branch, empty_repo=True)
        resolved_base = base or detect_default_base(root)
        cmd = ["diff", "-M", "--no-color", "--unified=3", f"{resolved_base}...HEAD"]
    elif mode == "all":
        if commits:
            cmd = ["diff", "HEAD", "-M", "--no-color", "--unified=3"]
        else:
            cmd = ["diff", _empty_tree_sha(root), "-M", "--no-color", "--unified=3"]
    else:
        cmd = ["diff", "-M", "--no-color", "--unified=3"]

    res = _run_git(cmd, root)
    if res.returncode not in (0, 1):
        return DiffResult(str(root), mode, resolved_base, branch, empty_repo=not commits, error=res.stderr.strip() or f"git diff exited with code {res.returncode}")

    stdout = res.stdout
    truncated = len(stdout) > MAX_DIFF_BYTES
    if truncated:
        stdout = stdout[:MAX_DIFF_BYTES]

    files = parse_unified_diff(stdout)
    if mode in ("all", "working"):
        seen = {f.path for f in files}
        for uf in _collect_untracked(root):
            if uf.path not in seen:
                files.append(uf)

    return DiffResult(
        repo_root=str(root),
        mode=mode,
        base_ref=resolved_base,
        branch=branch,
        files=files,
        total_added=sum(f.added for f in files),
        total_removed=sum(f.removed for f in files),
        empty_repo=not commits,
        truncated=truncated,
    )
