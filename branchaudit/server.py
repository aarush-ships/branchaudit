from dataclasses import asdict
import hmac
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import secrets
import socket
import threading
from typing import Any
from urllib.parse import urlparse

from branchaudit.crosscheck import run_crosscheck
from branchaudit.gates import run_all_gates
from branchaudit.git_diff import collect_diff
from branchaudit.grouper import analyze_diff
from branchaudit.intent import IntentReport, pair_intent

MAX_BODY_BYTES = 262_144


class _PayloadTooLargeError(Exception):
    pass


class _IPv6ThreadingHTTPServer(ThreadingHTTPServer):
    address_family = socket.AF_INET6


def build_review_payload(
    repo: str | Path = ".",
    mode: str = "all",
    base: str | None = None,
    plan_path: str | None = None,
) -> dict[str, Any]:
    diff = collect_diff(repo=repo, mode=mode, base=base)
    grouped = analyze_diff(diff)
    error = diff.error
    try:
        intent = pair_intent(Path(diff.repo_root), diff.files, grouped.symbols_by_file, explicit_plan=plan_path)
    except (FileNotFoundError, ValueError, OSError) as err:
        intent = IntentReport()
        error = error or str(err)
    g_dict = asdict(grouped)
    return {
        "repo_root": diff.repo_root,
        "branch": diff.branch,
        "base_ref": diff.base_ref or "HEAD",
        "mode": diff.mode,
        "total_added": diff.total_added,
        "total_removed": diff.total_removed,
        "truncated": diff.truncated,
        "risk_level": grouped.risk_level,
        "error": error,
        "intent": asdict(intent),
        "groups": g_dict["groups"],
        "flags": g_dict["flags"],
        "files": [f.path for f in diff.files],
    }


def render_review_markdown(
    payload: dict[str, Any],
    gates: list[dict[str, Any]] | None = None,
    checked_intent: list[str] | None = None,
    crosschecks: dict[str, dict[str, Any]] | None = None,
    signed_off: bool = False,
) -> str:
    checked_set = set(checked_intent or [])
    lines = [
        f"# Pre-Push Review: {payload.get('branch', 'unknown')} vs {payload.get('base_ref', 'HEAD')}",
        "",
        f"- Risk level: **{payload.get('risk_level', 'low')}**",
        f"- Sign-off status: **{'Signed off & locked' if signed_off else 'Pending sign-off'}**",
        f"- Diff totals: +{payload.get('total_added', 0)} / -{payload.get('total_removed', 0)} across {len(payload.get('files', []))} files",
    ]
    if payload.get("truncated"):
        lines.append("- Warning: **Diff exceeded 4 MB and was truncated**")

    intent_items = (payload.get("intent") or {}).get("items", [])
    if intent_items:
        lines.extend(["", "## Agent Intent Verification"])
        for item in intent_items:
            done = item["id"] in checked_set or item.get("status") == "done"
            mark = "x" if done else " "
            files_str = ", ".join(item.get("matched_files", [])) or "unmatched"
            lines.append(f"- [{mark}] **{item['id']}**: {item['text']} (`{files_str}`)")

    lines.extend(["", "## Blast-Radius Flags"])
    flags = payload.get("flags", [])
    if flags:
        for fl in flags:
            lines.append(f"- [{fl['severity']}] `{fl['path']}:{fl.get('line') or '-'}` ({fl['rule']}): {fl['message']}")
    else:
        lines.append("- None detected.")

    lines.extend(["", "## Concern Groups"])
    for grp in payload.get("groups", []):
        syms = ", ".join(grp.get("symbols", [])[:8]) or "module-level"
        lines.append(f"- **{grp['concern']}**: {len(grp.get('hunks', []))} hunk(s), +{grp['total_added']}/-{grp['total_removed']} ({syms})")

    if gates:
        lines.extend(["", "## Mechanical Verification Gates"])
        for g in gates:
            lines.append(f"- `{g['name']}`: **{g['status']}** ({g['duration_ms']} ms)")

    if crosschecks:
        lines.extend(["", "## Independent Cross-Check Verdicts"])
        for hunk_id, res in crosschecks.items():
            lines.append(f"- `{hunk_id}` ({res.get('model', 'dry-run')}): **{res.get('status', 'unknown')}** — {str(res.get('output', '')).splitlines()[0] if res.get('output') else 'no output'}")

    return "\n".join(lines) + "\n"


def _content_security_policy(nonce: str = "") -> str:
    """Strict CSP. The UI's inline <script>/<style> run only with the per-response nonce."""
    src = f"'nonce-{nonce}'" if nonce else "'none'"
    return (
        "default-src 'none'; "
        f"script-src {src}; "
        f"style-src {src}; "
        "img-src 'self' data:; "
        "connect-src 'self'; "
        "base-uri 'none'; "
        "form-action 'none'; "
        "frame-ancestors 'none'"
    )


def run_server(
    repo: str | Path = ".",
    mode: str = "all",
    base: str | None = None,
    plan_path: str | None = None,
    host: str = "127.0.0.1",
    port: int = 4712,
) -> tuple[ThreadingHTTPServer, str]:
    if host not in ("127.0.0.1", "::1", "localhost"):
        raise ValueError("branchaudit ui must bind strictly to localhost")
    token = secrets.token_urlsafe(24)
    ui_path = Path(__file__).parent / "ui" / "index.html"
    gates_lock = threading.Lock()
    gates_seq = 0
    last_gates: list[dict[str, Any]] = []

    class Handler(BaseHTTPRequestHandler):
        timeout = 10

        def log_message(self, format: str, *args: Any) -> None:
            return

        def _valid_host(self) -> bool:
            hdr = self.headers.get("Host", "").strip()
            if not hdr:
                return False
            try:
                parsed = urlparse(f"http://{hdr}")
                port_val = parsed.port
            except ValueError:
                return False
            if parsed.username is not None or parsed.password is not None:
                return False
            if parsed.path or parsed.params or parsed.query or parsed.fragment:
                return False
            # Require the exact bound port: a portless Host is what a DNS-rebinding page on :80 sends.
            return parsed.hostname in ("127.0.0.1", "localhost", "::1") and port_val == self.server.server_port

        def _valid_origin(self) -> bool:
            sfs = self.headers.get("Sec-Fetch-Site", "").strip().lower()
            if sfs and sfs not in ("same-origin", "none"):
                return False
            origin = self.headers.get("Origin", "").strip()
            if not origin:
                return not bool(sfs) or sfs in ("same-origin", "none")
            try:
                parsed = urlparse(origin)
                port_val = parsed.port
            except ValueError:
                return False
            if parsed.username is not None or parsed.password is not None:
                return False
            if parsed.path or parsed.params or parsed.query or parsed.fragment:
                return False
            return (
                parsed.scheme == "http"
                and parsed.hostname in ("127.0.0.1", "localhost", "::1")
                and port_val == self.server.server_port
            )

        def _valid_token(self) -> bool:
            got = self.headers.get("X-BranchAudit-Token", "")
            return bool(got) and hmac.compare_digest(got, token)

        _csp_nonce = ""

        def _security_headers(self) -> None:
            self.send_header("Content-Security-Policy", _content_security_policy(self._csp_nonce))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")

        def _send_json(self, code: int, data: Any) -> None:
            raw = json.dumps(data, ensure_ascii=False).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self._security_headers()
            self.end_headers()
            self.wfile.write(raw)

        def _read_json(self) -> dict[str, Any]:
            if self.headers.get("Transfer-Encoding"):
                raise ValueError("chunked transfer-encoding not supported")
            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError as err:
                raise ValueError("invalid content-length") from err
            if length < 0:
                raise ValueError("invalid content-length")
            if length > MAX_BODY_BYTES:
                raise _PayloadTooLargeError("payload too large")
            if length == 0:
                return {}
            raw = self.rfile.read(length)
            if len(raw) != length:
                raise ValueError("incomplete request body")
            try:
                parsed = json.loads(raw.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as err:
                raise ValueError("invalid json payload") from err
            if not isinstance(parsed, dict):
                raise ValueError("expected json object")
            return parsed

        def do_GET(self) -> None:
            try:
                if not self._valid_host():
                    self._send_json(HTTPStatus.FORBIDDEN, {"error": "invalid host"})
                    return
                path = urlparse(self.path).path
                if path in ("/", "/index.html"):
                    if not ui_path.is_file():
                        self._send_json(HTTPStatus.NOT_FOUND, {"error": "ui not found"})
                        return
                    html = ui_path.read_text(encoding="utf-8")
                    injected = html.replace(
                        '<meta name="branchaudit-token" content="">',
                        f'<meta name="branchaudit-token" content="{token}">',
                        1,
                    )
                    nonce = secrets.token_urlsafe(18)
                    injected = injected.replace("<script>", f'<script nonce="{nonce}">').replace(
                        "<style>", f'<style nonce="{nonce}">'
                    )
                    self._csp_nonce = nonce
                    raw = injected.encode("utf-8")
                    self.send_response(HTTPStatus.OK)
                    self.send_header("Content-Type", "text/html; charset=utf-8")
                    self.send_header("Content-Length", str(len(raw)))
                    self._security_headers()
                    self.end_headers()
                    self.wfile.write(raw)
                    return

                if not self._valid_token():
                    self._send_json(HTTPStatus.UNAUTHORIZED, {"error": "missing or invalid token"})
                    return

                if path == "/api/review":
                    payload = build_review_payload(repo, mode, base, plan_path)
                    with gates_lock:
                        payload["gates"] = list(last_gates)
                    self._send_json(HTTPStatus.OK, payload)
                    return

                if path == "/api/export-markdown":
                    payload = build_review_payload(repo, mode, base, plan_path)
                    with gates_lock:
                        snap = list(last_gates)
                    self._send_json(HTTPStatus.OK, {"markdown": render_review_markdown(payload, snap)})
                    return

                self._send_json(HTTPStatus.NOT_FOUND, {"error": "not found"})
            except (BrokenPipeError, ConnectionResetError):
                return
            except Exception:
                self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": "internal server error"})

        def do_POST(self) -> None:
            nonlocal gates_seq
            try:
                if not self._valid_host() or not self._valid_origin():
                    self._send_json(HTTPStatus.FORBIDDEN, {"error": "invalid host or origin"})
                    return
                if not self._valid_token():
                    self._send_json(HTTPStatus.UNAUTHORIZED, {"error": "missing or invalid token"})
                    return
                path = urlparse(self.path).path
                try:
                    body = self._read_json()
                except _PayloadTooLargeError as err:
                    self._send_json(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, {"error": str(err)})
                    return
                except ValueError as err:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(err)})
                    return

                if path == "/api/run-gates":
                    with gates_lock:
                        gates_seq += 1
                        my_seq = gates_seq
                    payload = build_review_payload(repo, mode, base, plan_path)
                    results = [asdict(r) for r in run_all_gates(Path(payload["repo_root"]), payload["files"])]
                    with gates_lock:
                        if my_seq == gates_seq:
                            last_gates[:] = results
                    self._send_json(HTTPStatus.OK, {"gates": results})
                    return

                if path == "/api/crosscheck":
                    model = str(body.get("model", "dry-run"))
                    file_path = str(body.get("path", "unknown"))
                    symbols = [str(s) for s in body.get("symbols", [])] if isinstance(body.get("symbols"), list) else []
                    intent_lines = [str(s) for s in body.get("intent", [])] if isinstance(body.get("intent"), list) else []
                    diff_text = str(body.get("diff", ""))
                    flags = [str(s) for s in body.get("flags", [])] if isinstance(body.get("flags"), list) else []
                    res = run_crosscheck(model, file_path, symbols, intent_lines, diff_text, flags, dry_run=(model == "dry-run"))
                    self._send_json(HTTPStatus.OK, asdict(res))
                    return

                if path == "/api/export-markdown":
                    payload = build_review_payload(repo, mode, base, plan_path)
                    with gates_lock:
                        snap = list(last_gates)
                    checked = [str(x) for x in body.get("checked_intent", [])] if isinstance(body.get("checked_intent"), list) else []
                    cc = body.get("crosschecks") if isinstance(body.get("crosschecks"), dict) else {}
                    signed = bool(body.get("signed_off", False))
                    md = render_review_markdown(payload, snap, checked_intent=checked, crosschecks=cc, signed_off=signed)
                    self._send_json(HTTPStatus.OK, {"markdown": md})
                    return

                self._send_json(HTTPStatus.NOT_FOUND, {"error": "not found"})
            except (BrokenPipeError, ConnectionResetError):
                return
            except Exception:
                self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": "internal server error"})

    server_cls = _IPv6ThreadingHTTPServer if host == "::1" else ThreadingHTTPServer
    srv = server_cls((host, port), Handler)
    return srv, token
