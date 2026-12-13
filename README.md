# mcpreap

**Safely find and kill orphaned MCP server processes leaking gigabytes of RAM — without touching your active Claude Code, Cursor, or Windsurf sessions.**

Zero external dependencies. Single-file Python 3.9+ CLI. Works on **macOS, Linux, and Windows**.

[中文文档](README.zh-CN.md)

---

## 3-Second Demo

Unlike `pkill -f mcp` (which kills your live IDE sessions), `mcpreap` walks the live OS process tree to **prove** a process's parent is dead before touching it, and runs in **dry-run mode by default**.

```text
$ mcpreap --demo
mcpreap [DEMO] v0.1.0 — Orphaned MCP Server Reaper

STATUS  PID    SERVER                 RAM       AGE      PROOF
-----------------------------------------------------------------------------------------------
ORPHAN  18412  mcp-server-playwright  500.0 MB   19h 0m  Reparented to PID 1 (parent exited)
ORPHAN  18419  playwright             388.7 MB  18h 59m  Ancestor PID 18412 reparented to PID 1
ORPHAN  22104  postgres               240.2 MB  11h 26m  Reparented to PID 1 (parent exited)
ORPHAN  27890  mcp-server-fetch       164.1 MB   5h 25m  Parent PID 99102 no longer exists
ORPHAN  31044  github                 127.9 MB   3h 16m  Reparented to PID 1 (parent exited)
ACTIVE   4250  filesystem              92.0 MB   3h 59m  Protected under Cursor (PID 4200)
ACTIVE   5120  mcp_server_git          60.9 MB  59m 50s  Protected under claude (PID 5100)

SUMMARY  5 orphaned MCP processes leaking 1.39 GB (2 active protected)
Dry-run mode. Run `mcpreap --demo --kill --yes` to terminate orphaned processes.
```

```text
$ mcpreap --demo --kill --yes
...
SUMMARY  5 orphaned MCP processes leaking 1.39 GB (2 active protected)
REAPED   5/5 orphan(s) terminated, reclaimed 1.39 GB.
```

---

## Quick Start (10 Seconds)

**Zero-install (run directly with Python 3.9+):**

```bash
curl -sO https://raw.githubusercontent.com/maile456/mcpreap/main/mcpreap.py
python3 mcpreap.py --demo      # 1-second offline demo
python3 mcpreap.py             # safe dry-run scan of your machine
python3 mcpreap.py --kill      # reap confirmed orphans (asks before killing)
```

**Or install as a CLI (`uvx` / `pipx` / `pip`):**

```bash
uvx --from git+https://github.com/maile456/mcpreap mcpreap
# or
pip install git+https://github.com/maile456/mcpreap
```

---

## Honest Boundaries

- **Local `stdio` MCP processes only.** Does not manage remote HTTP/SSE MCP servers or detached Docker daemon containers.
- **Process-tree heuristic.** Identifies MCP servers via your local MCP client configs (`~/.claude.json`, `~/.cursor/mcp.json`, Claude Desktop, Windsurf, Codex, VS Code, Gemini CLI — strictly ignoring `env` secrets) plus built-in MCP command-line signatures (`@modelcontextprotocol/*`, `mcp-server*`, `fastmcp`, `mcp-remote`, `mcp-proxy`).
- **Dry-run by default.** `mcpreap` never terminates a process unless you pass `--kill`. Even with `--kill`, it prompts unless you pass `--yes`.

---

## Common Usage

| Command | What it does |
| :--- | :--- |
| `mcpreap` | Dry-run scan; exits `0` if clean, `2` if orphans found |
| `mcpreap --all` | Show both orphaned and active (protected) MCP processes |
| `mcpreap --kill` | Prompt and terminate confirmed orphans (`SIGTERM` -> `SIGKILL`, children first) |
| `mcpreap --kill --yes --min-age 15` | Cron-safe: reap orphans running at least 15 minutes without prompting |
| `mcpreap --watch 60` | Re-scan every 60 seconds (combine with `--kill --yes` for a foreground watchdog) |
| `mcpreap --json` | Machine-readable JSON output for status bars, scripts, or hooks |
| `mcpreap --demo` | Offline simulation showing active vs. orphaned MCP processes |

---

## How It Works

1. **Auto-discovers your configured MCP servers** from standard client config paths (read-only; never reads `env` values).
2. **Snapshots the OS process table** using native tools only (`ps` on macOS/Linux, `Get-CimInstance Win32_Process` on Windows — zero `pip` packages).
3. **Proves orphan status** by walking each MCP process's parent chain:
   - Reaches a live host (`Cursor`, `claude`, `code`, `windsurf`, `codex`, `zed`, or your terminal shell) -> **ACTIVE (protected)**.
   - Parent PID exited, or reparented to PID 1 (`launchd` / `init` / `systemd`), or child of an orphaned `npx`/`uvx` wrapper -> **ORPHAN**.
4. **Reaps children before parents** so wrapper processes don't respawn workers during cleanup.

## Development & Tests

```bash
python3 -m unittest discover -s tests -v
```

## License

MIT
