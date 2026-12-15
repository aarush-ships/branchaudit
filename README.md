<p align="center"><img src="docs/logo.svg" width="112" height="112" alt="BranchAudit logo"></p>

<h1 align="center">BranchAudit <code>branchaudit</code></h1>

<p align="center"><strong>Review AI-written code before you push. Pairs your plan with your diff, flags risky changes and runs your checks, all on your own machine.</strong></p>

<p align="center">
  <a href="https://github.com/aarush-ships/branchaudit/actions/workflows/ci.yml"><img alt="CI" src="https://img.shields.io/github/actions/workflow/status/aarush-ships/branchaudit/ci.yml?branch=main&color=1D4ED8&style=flat-square&label=CI"></a>
  <a href="https://github.com/aarush-ships/branchaudit/releases"><img alt="Release" src="https://img.shields.io/github/v/release/aarush-ships/branchaudit?color=1D4ED8&style=flat-square"></a>
  <a href="https://www.python.org/"><img alt="Python 3.11+" src="https://img.shields.io/badge/python-3.11%2B-1D4ED8?style=flat-square"></a>
  <a href="#install"><img alt="Zero dependencies" src="https://img.shields.io/badge/dependencies-zero-1D4ED8?style=flat-square"></a>
  <a href="#local-workbench"><img alt="Localhost only" src="https://img.shields.io/badge/localhost-127.0.0.1%20only-1D4ED8?style=flat-square"></a>
  <a href="#install"><img alt="Platforms" src="https://img.shields.io/badge/platforms-macOS%20%7C%20Windows%20%7C%20Linux-1D4ED8?style=flat-square"></a>
  <a href="LICENSE"><img alt="License: MIT" src="https://img.shields.io/badge/license-MIT-1D4ED8?style=flat-square"></a>
</p>

<p align="center"><a href="#live-screenshots">Screenshots</a> · <a href="#see-what-it-actually-does-60-second-demo">Quick demo</a> · <a href="#install">Install</a> · <a href="#everyday-commands">Commands</a> · <a href="SECURITY.md">Security</a></p>

---

**BranchAudit** helps you review AI-written code locally before you run `git push`. No cloud upload, no extra API keys, and zero external Python packages.

When an AI coding agent edits 10 files at once, raw `git diff` is hard to read and easy to skim past. BranchAudit fixes that in four steps:

1. **Pairs your plan with your diff:** Reads `PLAN.md`, `AGENTS.md`, or `CLAUDE.md` and matches each goal to the files that actually changed.
2. **Groups by meaning, not alphabet:** Uses Python AST and language parsers to group hunks by concern (`auth/security`, `api/network`, `data/schema`, `tests`) and flags risky patterns (removed auth checks, swallowed errors, hardcoded secrets, SQL interpolation, deleted test assertions).
3. **Runs real checks first:** Runs syntax checks, `pytest` / `unittest`, `ruff`, or `npm test` before you spend time reading lines by hand.
4. **Cross-checks with a second local AI:** Generates a prompt-injection-fenced review prompt you can send straight to `claude`, `codex`, `ollama`, or `gemini` on your machine.

---

## Live Screenshots

### 1. Full 3-Pane Review Workbench (Plan, Grouped Diffs, Gates & Cross-Check)
![BranchAudit Live Workbench](docs/screenshots/workbench.png)

### 2. Blast-Radius Flags Filter & Hardened Cross-Check Prompt
![BranchAudit Blast-Radius Flags](docs/screenshots/flags-and-prompt.png)

---

## See What It Actually Does (60-Second Demo)

### Step 1: Review your current branch in the terminal
```bash
branchaudit review --with-gates
```
Example output:
```text
branchaudit | feat/refresh-token-rotation vs HEAD | risk: high
diff: +8 / -5 across 3 file(s)
intent sources: PLAN.md (3 items)
  [auth/security] 1 hunk(s) +1/-1 (verify_refresh_token)
  [api/network] 1 hunk(s) +5/-2 (sync_session)
  [tests] 1 hunk(s) +2/-2 (TestTokens.test_unknown_kid_rejected)
blast-radius flags:
  - [medium] src/auth/tokens.py:4 auth_boundary: Authentication or permission boundary modified
  - [high] src/api/session_sync.py:4 swallowed_error: Broad exception silently swallowed
mechanical gates:
  - py_compile: pass (38ms)
  - unittest: pass (94ms)
```

> [!WARNING]
> **Gates run the repository's own code.** `--with-gates`, `branchaudit gates` and the UI's gate button execute commands such as `pytest` or `python -m unittest` inside the repo, with your full environment (tokens, SSH agent, cloud credentials). Only run gates on branches you trust, or inside a container or VM. The review itself, flags and diff grouping are static and heuristic: they point you at risky hunks but are not a security check and do not prove a change is safe.

### Step 2: Open the local 3-pane web workbench
```bash
branchaudit ui
```
Open `http://127.0.0.1:4712` in your browser. Check off verified plan items, filter to risky hunks (`f`), search symbols (`/`), run mechanical gates, sign off & lock your review, and copy or download a PR-ready Markdown summary.

### Step 3: Export a PR-ready review summary from the terminal
```bash
branchaudit export --with-gates --out pr-review.md
```

---

## Install

Requires **Python 3.11 or newer** and **Git**. Zero external `pip` dependencies.

```bash
pip install git+https://github.com/aarush-ships/branchaudit.git
```

Or work from a local clone:

```bash
git clone https://github.com/aarush-ships/branchaudit.git
cd branchaudit
pip install -e .
```

Run the built-in test suite:
```bash
python3 -m unittest discover -s tests -v
```

---

## Everyday Commands

| Command | What it does |
| --- | --- |
| `branchaudit review [--mode all\|working\|staged\|branch]` | Prints grouped hunks, intent matches, and blast-radius flags |
| `branchaudit review --with-gates --json` | Runs mechanical checks and outputs machine-readable JSON |
| `branchaudit gates [--gate "pytest -q"]` | Runs auto-detected or custom verification commands |
| `branchaudit crosscheck --model dry-run\|ollama\|claude\|codex\|gemini` | Builds or runs a fenced second-model review on a hunk |
| `branchaudit export [--with-gates] [--format md\|json] [--out file]` | Exports a complete PR-ready review summary (exits 1 if any gate fails, like `review --with-gates`) |
| `branchaudit ui [--port 4712]` | Opens the local 3-pane workbench on `127.0.0.1` |

---

## Local Workbench

- Binds strictly to `127.0.0.1` (or `::1`) with a random per-launch session token (`X-BranchAudit-Token`), strict `Host`/`Origin` checks (the `Host` header must name the exact bound port) and a nonce-based `Content-Security-Policy`.
- The `gemini` cross-check preset runs with `--approval-mode default` (no auto-approved tools) in an empty temp directory, but Gemini CLI has no read-only sandbox by default. Results are marked `warn` unless you set `GEMINI_SANDBOX` (for example `docker`).
- Press `?` inside the UI anytime for keyboard shortcuts (`j`/`k` jump hunks, `/` search files/symbols, `f` toggle blast-radius flags only, `1-3` jump panes).

---

## Contributing

Issues and pull requests are welcome. Please run the test suite before opening a PR. To report a security problem privately, see [SECURITY.md](SECURITY.md).

---

## License

MIT — see [LICENSE](LICENSE).

<!-- more-from-aarush-ships -->

---

<p align="center">
  Built by <a href="https://github.com/aarush-ships"><strong>Aarush Gupta</strong></a> · <a href="https://github.com/aarush-ships?tab=repositories">See all projects</a>
</p>

<p align="center"><sub><strong>Developer tools:</strong> <a href="https://github.com/aarush-ships/mcpfort">MCP Fort</a> · <a href="https://github.com/aarush-ships/jlc-lint">jlc-lint</a><br><strong>Android apps:</strong> <a href="https://github.com/aarush-ships/monoalarm">MonoAlarm</a> · <a href="https://github.com/aarush-ships/monofocus">MonoFocus</a> · <a href="https://github.com/aarush-ships/MonoSpend">MonoSpend</a> · <a href="https://github.com/aarush-ships/shrinkjet">ShrinkJet</a> · <a href="https://github.com/aarush-ships/SplitSheet">SplitSheet</a><br><strong>Self-hosted:</strong> <a href="https://github.com/aarush-ships/partigo">PartiGo</a></sub></p>
