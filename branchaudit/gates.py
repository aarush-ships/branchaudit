from dataclasses import dataclass
import json
import os
from pathlib import Path
import shlex
import shutil
import signal
import subprocess
import sys
import time

MAX_OUTPUT_CHARS = 12_000


@dataclass
class GateResult:
    name: str
    command: list[str]
    status: str
    exit_code: int
    duration_ms: int
    output: str


def _safe_rel(path: str) -> str:
    return f"./{path}" if path.startswith("-") else path


def _safe_changed_py(repo_root: Path, changed_files: list[str] | None) -> list[str]:
    root = repo_root.resolve()
    out: list[str] = []
    for f in changed_files or []:
        if not f.endswith(".py"):
            continue
        try:
            cand = (root / f).resolve()
            if cand.is_relative_to(root) and cand.is_file():
                out.append(_safe_rel(cand.relative_to(root).as_posix()))
        except (OSError, RuntimeError, ValueError):
            continue
    return out


def detect_gates(repo_root: Path, changed_files: list[str] | None = None) -> list[tuple[str, list[str]]]:
    gates: list[tuple[str, list[str]]] = []
    changed_py = _safe_changed_py(repo_root, changed_files)
    if changed_py:
        syntax_script = "import pathlib, sys; [compile(pathlib.Path(p).read_text(encoding='utf-8'), p, 'exec') for p in sys.argv[1:]]"
        gates.append(("py_compile", [sys.executable, "-B", "-c", syntax_script, *changed_py[:40]]))

    pytest_bin = shutil.which("pytest")
    if pytest_bin and ((repo_root / "pytest.ini").is_file() or (repo_root / "tests").is_dir() or (repo_root / "pyproject.toml").is_file()):
        gates.append(("pytest", [pytest_bin, "-q"]))
    elif (repo_root / "tests").is_dir():
        gates.append(("unittest", [sys.executable, "-B", "-m", "unittest", "discover", "-s", "tests"]))

    ruff_bin = shutil.which("ruff")
    if ruff_bin and (changed_py or (repo_root / "pyproject.toml").is_file()):
        target = changed_py[:40] if changed_py else ["."]
        gates.append(("ruff", [ruff_bin, "check", "--", *target]))

    pkg_json = repo_root / "package.json"
    npm_bin = shutil.which("npm")
    if pkg_json.is_file() and npm_bin:
        try:
            data = json.loads(pkg_json.read_text(encoding="utf-8"))
            scripts = data.get("scripts", {}) if isinstance(data, dict) else {}
            if isinstance(scripts, dict) and "test" in scripts:
                gates.append(("npm test", [npm_bin, "test", "--silent"]))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError):
            pass

    return gates


def _decode_stream(val: str | bytes | None) -> str:
    if val is None:
        return ""
    if isinstance(val, bytes):
        return val.decode("utf-8", errors="replace")
    return val


def run_gate(name: str, cmd: list[str], repo_root: Path, timeout: int = 60) -> GateResult:
    t0 = time.monotonic()
    if not cmd:
        return GateResult(name, cmd, "fail", 127, 0, "Empty command")
    env = {**os.environ, "CI": "true", "NO_COLOR": "1", "PYTHONDONTWRITEBYTECODE": "1"}
    use_pg = os.name == "posix"
    proc: subprocess.Popen[bytes] | None = None
    try:
        proc = subprocess.Popen(
            cmd,
            cwd=str(repo_root),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=env,
            start_new_session=use_pg,
        )
        raw_out, raw_err = proc.communicate(timeout=timeout)
        dur = int((time.monotonic() - t0) * 1000)
        stdout = _decode_stream(raw_out)
        stderr = _decode_stream(raw_err)
        combined = (stdout + ("\n" if stdout and stderr else "") + stderr).strip()
        if len(combined) > MAX_OUTPUT_CHARS:
            combined = combined[:MAX_OUTPUT_CHARS] + "\n...[truncated]"
        if name == "pytest" and proc.returncode == 5:
            return GateResult(name, cmd, "skip", 5, dur, combined or "No tests collected")
        return GateResult(name, cmd, "pass" if proc.returncode == 0 else "fail", int(proc.returncode or 0), dur, combined)
    except subprocess.TimeoutExpired as exc:
        if proc is not None:
            try:
                if use_pg:
                    os.killpg(proc.pid, signal.SIGKILL)
                else:
                    proc.kill()
            except OSError:
                pass
            try:
                tail_out, tail_err = proc.communicate(timeout=2)
            except (subprocess.TimeoutExpired, OSError):
                tail_out, tail_err = b"", b""
        else:
            tail_out, tail_err = b"", b""
        dur = int((time.monotonic() - t0) * 1000)
        part_out = _decode_stream(exc.stdout) or _decode_stream(tail_out)
        part_err = _decode_stream(exc.stderr) or _decode_stream(tail_err)
        combined = (part_out + ("\n" if part_out and part_err else "") + part_err).strip()
        msg = f"Timed out after {timeout}s" + (f"\n{combined[:2000]}" if combined else "")
        return GateResult(name, cmd, "fail", 124, dur, msg)
    except (OSError, ValueError) as exc:
        dur = int((time.monotonic() - t0) * 1000)
        return GateResult(name, cmd, "fail", 127, dur, str(exc))


def run_all_gates(
    repo_root: Path,
    changed_files: list[str] | None = None,
    custom_commands: list[str] | None = None,
    timeout: int = 60,
) -> list[GateResult]:
    results: list[GateResult] = []
    specs: list[tuple[str, list[str]]] = []
    if custom_commands:
        use_posix = os.name != "nt"
        for raw in custom_commands:
            try:
                parts = shlex.split(raw, posix=use_posix)
            except ValueError as exc:
                results.append(GateResult(raw, [], "fail", 2, 0, f"Invalid command syntax: {exc}"))
                continue
            if parts:
                exe = shutil.which(parts[0]) or parts[0]
                specs.append((parts[0], [exe, *parts[1:]]))
            else:
                results.append(GateResult(raw, [], "fail", 127, 0, "Empty command"))
    else:
        specs = detect_gates(repo_root, changed_files)

    for name, cmd in specs:
        results.append(run_gate(name, cmd, repo_root, timeout=timeout))
    return results
