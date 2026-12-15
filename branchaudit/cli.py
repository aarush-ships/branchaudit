import argparse
from dataclasses import asdict
import json
from pathlib import Path
import sys

from branchaudit.crosscheck import run_crosscheck
from branchaudit.gates import run_all_gates
from branchaudit.server import build_review_payload, render_review_markdown, run_server


def _positive_int(raw: str) -> int:
    val = int(raw)
    if val < 1:
        raise argparse.ArgumentTypeError("value must be >= 1")
    return val


def _valid_port(raw: str) -> int:
    val = int(raw)
    if not (0 <= val <= 65535):
        raise argparse.ArgumentTypeError("port must be between 0 and 65535")
    return val


def _build_parser() -> argparse.ArgumentParser:
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--repo", default=argparse.SUPPRESS)
    common.add_argument("--mode", choices=["working", "staged", "branch", "all"], default=argparse.SUPPRESS)
    common.add_argument("--base", default=argparse.SUPPRESS)
    common.add_argument("--plan", default=argparse.SUPPRESS)

    p = argparse.ArgumentParser(prog="branchaudit")
    p.add_argument("--repo", default=".")
    p.add_argument("--mode", choices=["working", "staged", "branch", "all"], default="all")
    p.add_argument("--base", default=None)
    p.add_argument("--plan", default=None)
    sub = p.add_subparsers(dest="cmd", required=True)

    p_rev = sub.add_parser("review", parents=[common])
    p_rev.add_argument("--json", action="store_true")
    p_rev.add_argument("--with-gates", action="store_true")

    p_gates = sub.add_parser("gates", parents=[common])
    p_gates.add_argument("--gate", action="append", default=[])
    p_gates.add_argument("--timeout", type=_positive_int, default=60)
    p_gates.add_argument("--json", action="store_true")

    p_cc = sub.add_parser("crosscheck", parents=[common])
    p_cc.add_argument("--model", default="dry-run")
    p_cc.add_argument("--hunk", default=None)
    p_cc.add_argument("--dry-run", action="store_true")

    p_exp = sub.add_parser("export", parents=[common])
    p_exp.add_argument("--with-gates", action="store_true")
    p_exp.add_argument("--format", choices=["md", "json"], default="md")
    p_exp.add_argument("--out", type=Path)

    p_ui = sub.add_parser("ui", parents=[common])
    p_ui.add_argument("--port", type=_valid_port, default=4712)
    return p


def _print_review(payload: dict, gates: list[dict]) -> None:
    print(f"branchaudit | {payload['branch']} vs {payload['base_ref']} | risk: {payload['risk_level']}")
    print(f"diff: +{payload['total_added']} / -{payload['total_removed']} across {len(payload['files'])} file(s)")
    if payload.get("error"):
        print(f"error: {payload['error']}", file=sys.stderr)
        return
    if not payload["files"]:
        print("Working tree clean — nothing to review")
    else:
        if payload["intent"]["sources"]:
            print(f"intent sources: {', '.join(payload['intent']['sources'])} ({len(payload['intent']['items'])} items)")
        for grp in payload["groups"]:
            syms = ", ".join(grp["symbols"][:6]) or "module"
            print(f"  [{grp['concern']}] {len(grp['hunks'])} hunk(s) +{grp['total_added']}/-{grp['total_removed']} ({syms})")
        if payload["flags"]:
            print("blast-radius flags:")
            for fl in payload["flags"]:
                print(f"  - [{fl['severity']}] {fl['path']}:{fl['line'] or '-'} {fl['rule']}: {fl['message']}")
    if gates:
        print("mechanical gates:")
        for g in gates:
            print(f"  - {g['name']}: {g['status']} ({g['duration_ms']}ms)")


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    payload = build_review_payload(args.repo, args.mode, args.base, args.plan)

    if payload.get("error") and args.cmd != "ui":
        if getattr(args, "json", False) or getattr(args, "format", "") == "json":
            print(json.dumps(payload, indent=2))
        else:
            print(f"branchaudit: {payload['error']}", file=sys.stderr)
        return 1

    if args.cmd == "review":
        gates = [asdict(r) for r in run_all_gates(Path(payload["repo_root"]), payload["files"])] if args.with_gates else []
        if args.json:
            payload["gates"] = gates
            print(json.dumps(payload, indent=2))
        else:
            _print_review(payload, gates)
        return 1 if any(g["status"] == "fail" for g in gates) else 0

    if args.cmd == "gates":
        results = [asdict(r) for r in run_all_gates(Path(payload["repo_root"]), payload["files"], args.gate or None, args.timeout)]
        if args.json:
            print(json.dumps(results, indent=2))
        else:
            for g in results:
                print(f"[{g['status']}] {g['name']} ({g['duration_ms']}ms)")
                if g["output"]:
                    print(g["output"])
        return 1 if any(g["status"] == "fail" for g in results) else 0

    if args.cmd == "crosscheck":
        hunks = [h for grp in payload["groups"] for h in grp["hunks"]]
        if not hunks:
            print("no diff hunks to cross-check", file=sys.stderr)
            return 1
        if args.hunk:
            chosen = next((h for h in hunks if h["id"] == args.hunk), None)
            if chosen is None:
                print(f"branchaudit: unknown hunk id: {args.hunk}", file=sys.stderr)
                return 1
        else:
            chosen = hunks[0]
        intent_lines = [i["text"] for i in payload["intent"]["items"]]
        flag_lines = [f"[{fl['severity']}] {fl['rule']}: {fl['message']}" for fl in chosen.get("flags", [])]
        res = run_crosscheck(args.model, chosen["path"], chosen["symbols"], intent_lines, chosen["raw"], flag_lines, dry_run=args.dry_run)
        print(json.dumps(asdict(res), indent=2))
        return 0 if res.status in ("ok", "dry_run", "warn") else 1

    if args.cmd == "export":
        gates = [asdict(r) for r in run_all_gates(Path(payload["repo_root"]), payload["files"])] if args.with_gates else []
        if args.format == "json":
            payload["gates"] = gates
            out_text = json.dumps(payload, indent=2) + "\n"
        else:
            out_text = render_review_markdown(payload, gates=gates or None)
        if args.out:
            args.out.write_text(out_text, encoding="utf-8")
        else:
            print(out_text, end="")
        return 1 if any(g["status"] == "fail" for g in gates) else 0

    if args.cmd == "ui":
        try:
            srv, _ = run_server(args.repo, args.mode, args.base, args.plan, host="127.0.0.1", port=args.port)
        except OSError as err:
            print(f"branchaudit: failed to bind ui server: {err}", file=sys.stderr)
            return 1
        print(f"branchaudit ui listening on http://127.0.0.1:{srv.server_port}", flush=True)
        try:
            srv.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            srv.server_close()
        return 0

    return 1
