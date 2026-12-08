from dataclasses import dataclass, field
import os
from pathlib import Path
import re
import stat

from branchaudit.git_diff import FileDiff

CHECKBOX_RE = re.compile(r"^\s*[-*]\s+\[([ xX/])\]\s+(.+)$")
BULLET_RE = re.compile(r"^\s*(?:[-*]|\d+\.)\s+(.+)$")
HEADING_RE = re.compile(r"^\s{0,3}#{1,6}\s+(.+)$")
FENCE_OPEN_RE = re.compile(r"^\s{0,3}(`{3,}|~{3,})(.*)$")
TOKEN_RE = re.compile(r"[a-zA-Z0-9_]{3,}")
STOP_TOKENS = {
    "the", "and", "for", "with", "from", "that", "this", "into", "when",
    "file", "files", "code", "test", "tests", "init", "main", "index",
    "src", "app", "lib", "utils",
}
DEFAULT_PLAN_FILES = ("PLAN.md", "AGENTS.md", "CLAUDE.md", "artifacts/planner/task.md")
DEFAULT_PLAN_DIRS = (".claude", ".cursor")
MAX_PLAN_BYTES = 512_000


@dataclass
class IntentItem:
    id: str
    text: str
    status: str
    source: str
    line: int
    section: str
    matched_files: list[str] = field(default_factory=list)


@dataclass
class IntentReport:
    sources: list[str] = field(default_factory=list)
    items: list[IntentItem] = field(default_factory=list)
    file_matches: dict[str, list[str]] = field(default_factory=dict)
    unmatched_files: list[str] = field(default_factory=list)
    unfulfilled_items: list[str] = field(default_factory=list)
    truncated: bool = False


def discover_plan_files(repo_root: Path, explicit_plan: str | None = None) -> list[Path]:
    try:
        root_resolved = repo_root.resolve()
    except (OSError, RuntimeError):
        root_resolved = repo_root
    found: list[Path] = []
    seen: set[Path] = set()

    def add_path(p: Path, require_inside: bool = True) -> bool:
        if p.is_symlink():
            return False
        try:
            resolved = p.resolve()
            st = resolved.stat()
        except (OSError, RuntimeError):
            return False
        if not stat.S_ISREG(st.st_mode) or resolved in seen:
            return False
        if require_inside and not resolved.is_relative_to(root_resolved):
            return False
        seen.add(resolved)
        found.append(resolved)
        return True

    if explicit_plan:
        ep = Path(explicit_plan)
        if not ep.is_absolute():
            ep = root_resolved / ep
        if ep.is_symlink():
            raise ValueError(f"refusing symlinked plan file: {explicit_plan}")
        try:
            resolved = ep.resolve()
            st = resolved.stat()
        except (OSError, RuntimeError) as err:
            raise FileNotFoundError(f"plan file not found: {explicit_plan}") from err
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"plan path is not a regular file: {explicit_plan}")
        return [resolved]

    for rel in DEFAULT_PLAN_FILES:
        add_path(root_resolved / rel)

    for rel_dir in DEFAULT_PLAN_DIRS:
        base_dir = root_resolved / rel_dir
        if not base_dir.is_dir() or base_dir.is_symlink():
            continue
        for cur_root, dirs, files in os.walk(base_dir, followlinks=False):
            dirs[:] = sorted(d for d in dirs if not (Path(cur_root) / d).is_symlink())[:20]
            for fname in sorted(files):
                if len(found) >= 12:
                    return found
                fp = Path(cur_root) / fname
                if fp.suffix.lower() in {".md", ".txt", ".mdc"}:
                    add_path(fp)

    return found


def _rel_str(path: Path, repo_root: Path) -> str:
    try:
        return path.resolve().relative_to(repo_root.resolve()).as_posix()
    except (ValueError, OSError, RuntimeError):
        return path.name


def _read_plan_text(pf: Path) -> tuple[str, bool]:
    with pf.open("rb") as handle:
        raw = handle.read(MAX_PLAN_BYTES + 1)
    truncated = len(raw) > MAX_PLAN_BYTES
    if truncated:
        raw = raw[:MAX_PLAN_BYTES]
        cut = raw.rfind(b"\n")
        if cut > 0:
            raw = raw[:cut]
    return raw.decode("utf-8", errors="replace"), truncated


def extract_intent_items(plan_files: list[Path], repo_root: Path) -> list[IntentItem]:
    items, _ = _extract_intent_with_flag(plan_files, repo_root)
    return items


def _extract_intent_with_flag(plan_files: list[Path], repo_root: Path) -> tuple[list[IntentItem], bool]:
    items: list[IntentItem] = []
    any_truncated = False
    idx = 1

    for pf in plan_files:
        try:
            text, was_trunc = _read_plan_text(pf)
        except OSError:
            continue
        if was_trunc:
            any_truncated = True
        rel = _rel_str(pf, repo_root)
        section = "General"
        checkboxes: list[tuple[str, str, int, str]] = []
        bullets: list[tuple[str, str, int, str]] = []
        fence_char = ""
        fence_len = 0

        for lineno, raw in enumerate(text.splitlines(), start=1):
            if fence_char:
                close_m = re.match(rf"^\s{{0,3}}{re.escape(fence_char)}{{{fence_len},}}\s*$", raw)
                if close_m:
                    fence_char = ""
                    fence_len = 0
                continue
            fm = FENCE_OPEN_RE.match(raw)
            if fm:
                marker = fm.group(1)
                rest = fm.group(2)
                if marker[0] == "`" and "`" in rest:
                    continue
                fence_char = marker[0]
                fence_len = len(marker)
                continue
            hm = HEADING_RE.match(raw)
            if hm:
                section = hm.group(1).strip()
                continue
            cm = CHECKBOX_RE.match(raw)
            if cm:
                mark = cm.group(1)
                status = "done" if mark in ("x", "X") else ("in_progress" if mark == "/" else "todo")
                checkboxes.append((cm.group(2).strip(), status, lineno, section))
                continue
            bm = BULLET_RE.match(raw)
            if bm and len(bm.group(1).strip()) >= 8:
                bullets.append((bm.group(1).strip(), "objective", lineno, section))

        chosen = checkboxes if checkboxes else bullets[:25]
        for txt, status, lineno, sec in chosen:
            items.append(IntentItem(f"I{idx}", txt, status, rel, lineno, sec))
            idx += 1

    return items, any_truncated


def _tokenize(text: str) -> set[str]:
    out: set[str] = set()
    for raw in TOKEN_RE.findall(text.lower()):
        for part in raw.split("_"):
            if len(part) >= 3 and part not in STOP_TOKENS:
                out.add(part)
    return out


def _match_score(item: IntentItem, file_path: str, symbols: list[str]) -> int:
    haystack = f"{item.section} {item.text}".lower()
    norm_path = file_path.replace("\\", "/").lower()
    p = Path(norm_path)
    score = 0
    if norm_path in haystack:
        score += 10
    if p.name in haystack:
        score += 7
    if len(p.stem) >= 3 and p.stem not in STOP_TOKENS and re.search(rf"\b{re.escape(p.stem)}\b", haystack):
        score += 5
    for sym in symbols:
        leaf = sym.split(".")[-1].lower()
        if len(leaf) >= 3 and re.search(rf"\b{re.escape(leaf)}\b", haystack):
            score += 4
    overlap = _tokenize(haystack) & (_tokenize(norm_path) | _tokenize(" ".join(symbols)))
    return score + min(len(overlap), 3) * 2


def pair_intent(
    repo_root: Path,
    files: list[FileDiff],
    symbols_by_file: dict[str, list[str]] | None = None,
    explicit_plan: str | None = None,
) -> IntentReport:
    plan_files = discover_plan_files(repo_root, explicit_plan)
    sources = [_rel_str(p, repo_root) for p in plan_files]
    items, truncated = _extract_intent_with_flag(plan_files, repo_root)
    sym_map = symbols_by_file or {}
    file_matches: dict[str, list[str]] = {}
    unmatched: list[str] = []

    for f in files:
        syms = sym_map.get(f.path, [])
        scored = sorted(
            ((sc, item) for item in items if (sc := _match_score(item, f.path, syms)) >= 4),
            key=lambda pair: pair[0],
            reverse=True,
        )
        matched_ids: list[str] = []
        for _, item in scored[:3]:
            matched_ids.append(item.id)
            if f.path not in item.matched_files:
                item.matched_files.append(f.path)
        file_matches[f.path] = matched_ids
        if not matched_ids:
            unmatched.append(f.path)

    unfulfilled = [i.id for i in items if i.status in ("todo", "in_progress") and not i.matched_files]
    return IntentReport(sources, items, file_matches, unmatched, unfulfilled, truncated)
