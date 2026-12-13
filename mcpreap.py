#!/usr/bin/env python3
"""mcpreap — Zero-dependency cross-platform reaper for orphaned MCP server processes.

Finds leaked stdio MCP server processes left behind by crashed or reloaded
AI coding tools (Claude Code, Cursor, Claude Desktop, Windsurf, Codex, VS Code),
proves they are orphaned via the live OS process tree, protects active sessions,
and safely reclaims wasted RAM.
"""

from __future__ import annotations

import argparse
import dataclasses
import datetime as dt
import json
import os
import re
import signal
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Callable, Iterable, Literal, Sequence

__version__ = "0.1.0"

Status = Literal["orphan", "active"]

# Executables that are host apps / shells / terminals, NOT MCP servers themselves.
HOST_EXECUTABLES = frozenset({
    "claude",
    "claude.exe",
    "cursor",
    "cursor.exe",
    "code",
    "code.exe",
    "code-insiders",
    "windsurf",
    "windsurf.exe",
    "codex",
    "codex.exe",
    "antigravity",
    "antigravity.exe",
    "zed",
    "zed.exe",
    "electron",
    "electron.exe",
    "bash",
    "zsh",
    "fish",
    "sh",
    "dash",
    "tcsh",
    "csh",
    "tmux",
    "screen",
    "pwsh",
    "pwsh.exe",
    "powershell",
    "powershell.exe",
    "cmd",
    "cmd.exe",
    "windowsterminal.exe",
    "wt.exe",
    "conhost.exe",
    "openconsole.exe",
    "iterm2",
    "terminal",
    "wezterm-gui",
    "alacritty",
    "kitty",
    "ghostty",
    "gnome-terminal-server",
    "konsole",
    "sshd",
    "login",
})

# Init / service manager roots that adopt orphaned child processes on POSIX.
ORPHAN_ADOPTER_NAMES = frozenset({
    "init",
    "launchd",
    "systemd",
    "tini",
    "dumb-init",
})

# High-precision built-in MCP server command-line signatures.
BUILTIN_MCP_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("official-mcp", re.compile(r"@modelcontextprotocol/[\w.-]+", re.IGNORECASE)),
    ("mcp-server", re.compile(r"(?:^|[\s/\\@])(mcp[-_]server(?:[-_][\w.-]+)?|[\w.-]+[-_]mcp[-_]server)(?:[\s'\"/\\]|$)", re.IGNORECASE)),
    ("fastmcp", re.compile(r"(?:^|[\s/\\])fastmcp(?:[\s'\"/\\]|$)", re.IGNORECASE)),
    ("mcp-proxy", re.compile(r"(?:^|[\s/\\@])(mcp-remote|mcp-proxy|supergateway)(?:[\s'\"/\\]|$)", re.IGNORECASE)),
    ("pkg-mcp", re.compile(r"(?:^|[\s/\\])(?:npx|uvx|bunx|pnpx|node|python3?|deno)(?:\.exe)?\s+.*?(?:@[\w.-]+/)?([\w.-]*mcp[\w.-]*)(?:@[\w.-]+)?(?:\s|$)", re.IGNORECASE)),
)

# Processes that should never be flagged as MCP servers even if a path contains "mcp".
SELF_OR_EXCLUDE_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\bmcpreap\b", re.IGNORECASE),
    re.compile(r"\bmcp[-_]?xray\b", re.IGNORECASE),
    re.compile(r"\b(?:pytest|unittest)\b", re.IGNORECASE),
)

# Runtime wrappers whose binary name is generic (we must match on script/package args).
GENERIC_RUNTIMES = frozenset({
    "node",
    "node.exe",
    "npx",
    "npx.cmd",
    "npm",
    "npm.cmd",
    "bun",
    "bunx",
    "deno",
    "python",
    "python3",
    "python.exe",
    "pythonw.exe",
    "uv",
    "uvx",
    "uv.exe",
    "uvx.exe",
    "docker",
    "docker.exe",
    "sh",
    "bash",
    "cmd",
    "cmd.exe",
    "powershell",
    "powershell.exe",
    "pwsh",
    "pwsh.exe",
})


@dataclasses.dataclass(frozen=True)
class ProcessInfo:
    pid: int
    ppid: int
    name: str
    cmdline: str
    rss_kb: int
    elapsed_sec: float | None = None


@dataclasses.dataclass(frozen=True)
class ConfiguredServer:
    name: str
    command: str
    args: tuple[str, ...]
    source: str

    def match_tokens(self) -> tuple[str, ...]:
        """Return distinctive tokens from command + args to match running processes."""
        tokens: list[str] = []
        cmd_base = os.path.basename(self.command).lower()
        if cmd_base and cmd_base not in GENERIC_RUNTIMES:
            tokens.append(self.command)
            tokens.append(cmd_base)
        for arg in self.args:
            stripped = arg.strip()
            if not stripped or stripped.startswith("-"):
                continue
            if len(stripped) < 4:
                continue
            tokens.append(stripped)
        return tuple(dict.fromkeys(tokens))


@dataclasses.dataclass(frozen=True)
class MCPFinding:
    proc: ProcessInfo
    status: Status
    reason: str
    matched_by: str
    server_name: str
    ancestry_depth: int = 0


@dataclasses.dataclass(frozen=True)
class ReapResult:
    pid: int
    server_name: str
    rss_kb: int
    killed: bool
    method: str
    error: str | None = None


# ---------------------------------------------------------------------------
# Config Auto-Discovery (strictly ignores env vars / secrets)
# ---------------------------------------------------------------------------

def default_config_paths(home: Path | None = None, cwd: Path | None = None) -> list[Path]:
    """Return standard MCP client configuration paths across macOS, Linux, and Windows."""
    h = home or Path.home()
    c = cwd or Path.cwd()
    paths = [
        h / ".claude.json",
        h / ".claude" / "settings.json",
        h / ".cursor" / "mcp.json",
        h / ".codeium" / "windsurf" / "mcp_config.json",
        h / ".codex" / "config.json",
        h / ".gemini" / "settings.json",
        h / ".config" / "Claude" / "claude_desktop_config.json",
        h / "Library" / "Application Support" / "Claude" / "claude_desktop_config.json",
        c / ".mcp.json",
        c / ".cursor" / "mcp.json",
        c / ".vscode" / "mcp.json",
    ]
    appdata = os.environ.get("APPDATA")
    if appdata:
        paths.append(Path(appdata) / "Claude" / "claude_desktop_config.json")
        paths.append(Path(appdata) / "Cursor" / "User" / "globalStorage" / "mcp.json")
    return paths


def parse_mcp_config_dict(data: Any, source: str) -> list[ConfiguredServer]:
    """Extract stdio MCP server definitions from a parsed JSON config object."""
    if not isinstance(data, dict):
        return []

    servers: list[ConfiguredServer] = []
    containers: list[Any] = []
    for key in ("mcpServers", "servers"):
        if isinstance(data.get(key), dict):
            containers.append(data[key])

    # Claude Code ~/.claude.json can also store per-project mcpServers under "projects".
    projects = data.get("projects")
    if isinstance(projects, dict):
        for proj_cfg in projects.values():
            if isinstance(proj_cfg, dict) and isinstance(proj_cfg.get("mcpServers"), dict):
                containers.append(proj_cfg["mcpServers"])

    for mapping in containers:
        for name, cfg in mapping.items():
            if not isinstance(cfg, dict):
                continue
            cmd = cfg.get("command")
            if not isinstance(cmd, str) or not cmd.strip():
                continue
            raw_args = cfg.get("args", [])
            args = tuple(str(a) for a in raw_args) if isinstance(raw_args, list) else ()
            servers.append(ConfiguredServer(
                name=str(name),
                command=cmd.strip(),
                args=args,
                source=source,
            ))
    return servers


def discover_configured_servers(paths: Iterable[Path] | None = None) -> list[ConfiguredServer]:
    """Read local MCP client configs to improve matching accuracy. Never reads env values."""
    discovered: list[ConfiguredServer] = []
    seen_keys: set[tuple[str, str, tuple[str, ...]]] = set()
    for path in (paths if paths is not None else default_config_paths()):
        try:
            if not path.is_file():
                continue
            raw = path.read_text(encoding="utf-8", errors="replace")
            data = json.loads(raw)
        except (OSError, ValueError):
            continue
        for srv in parse_mcp_config_dict(data, source=path.name):
            dedup = (srv.name, srv.command, srv.args)
            if dedup not in seen_keys:
                seen_keys.add(dedup)
                discovered.append(srv)
    return discovered


# ---------------------------------------------------------------------------
# Cross-Platform Process Listing & Parsing
# ---------------------------------------------------------------------------

def parse_etime_to_seconds(etime: str) -> float | None:
    """Parse POSIX ps etime format ([[DD-]HH:]MM:SS) into seconds."""
    s = etime.strip()
    if not s:
        return None
    days = 0
    if "-" in s:
        day_part, s = s.split("-", 1)
        try:
            days = int(day_part)
        except ValueError:
            return None
    parts = s.split(":")
    try:
        nums = [int(p) for p in parts]
    except ValueError:
        return None
    if len(nums) == 2:
        hours, mins, secs = 0, nums[0], nums[1]
    elif len(nums) == 3:
        hours, mins, secs = nums[0], nums[1], nums[2]
    else:
        return None
    return float(days * 86400 + hours * 3600 + mins * 60 + secs)


def parse_posix_ps_output(output: str) -> list[ProcessInfo]:
    """Parse output from `ps -eo pid=,ppid=,rss=,etime=,comm=,args=`."""
    procs: list[ProcessInfo] = []
    for line in output.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        parts = stripped.split(None, 5)
        if len(parts) < 5:
            continue
        try:
            pid = int(parts[0])
            ppid = int(parts[1])
            rss_kb = int(parts[2])
        except ValueError:
            continue
        elapsed = parse_etime_to_seconds(parts[3])
        name = os.path.basename(parts[4])
        cmdline = parts[5] if len(parts) >= 6 else parts[4]
        procs.append(ProcessInfo(
            pid=pid,
            ppid=ppid,
            name=name,
            cmdline=cmdline,
            rss_kb=max(0, rss_kb),
            elapsed_sec=elapsed,
        ))
    return procs


def _parse_windows_creation_date(value: Any, now_ts: float) -> float | None:
    """Parse PowerShell JSON CreationDate (/Date(ms)/ or ISO-8601) into elapsed seconds."""
    if not value:
        return None
    if isinstance(value, str):
        m = re.search(r"/Date\((\d+)\)/", value)
        if m:
            created_ts = int(m.group(1)) / 1000.0
            return max(0.0, now_ts - created_ts)
        try:
            parsed = dt.datetime.fromisoformat(value.replace("Z", "+00:00"))
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=dt.timezone.utc)
            return max(0.0, now_ts - parsed.timestamp())
        except ValueError:
            return None
    return None


def parse_windows_cim_json(raw_json: str, now_ts: float | None = None) -> list[ProcessInfo]:
    """Parse JSON emitted by PowerShell Get-CimInstance Win32_Process."""
    text = raw_json.strip()
    if not text:
        return []
    try:
        payload = json.loads(text)
    except ValueError:
        return []
    items = payload if isinstance(payload, list) else [payload]
    now = now_ts if now_ts is not None else time.time()
    procs: list[ProcessInfo] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        try:
            pid = int(item.get("ProcessId"))
            ppid = int(item.get("ParentProcessId", 0))
        except (TypeError, ValueError):
            continue
        name = str(item.get("Name") or "")
        cmdline = str(item.get("CommandLine") or name)
        ws = item.get("WorkingSetSize") or 0
        try:
            rss_kb = max(0, int(ws) // 1024)
        except (TypeError, ValueError):
            rss_kb = 0
        elapsed = _parse_windows_creation_date(item.get("CreationDate"), now)
        procs.append(ProcessInfo(
            pid=pid,
            ppid=ppid,
            name=name,
            cmdline=cmdline,
            rss_kb=rss_kb,
            elapsed_sec=elapsed,
        ))
    return procs


def list_processes() -> list[ProcessInfo]:
    """Capture a snapshot of running OS processes using only stdlib + native OS tools."""
    if sys.platform == "win32":
        ps_cmd = (
            "Get-CimInstance Win32_Process | "
            "Select-Object ProcessId,ParentProcessId,Name,CommandLine,WorkingSetSize,CreationDate | "
            "ConvertTo-Json -Compress -Depth 2"
        )
        for shell in ("pwsh", "powershell"):
            try:
                res = subprocess.run(
                    [shell, "-NoProfile", "-NonInteractive", "-Command", ps_cmd],
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=15,
                    check=False,
                )
                if res.returncode == 0 and res.stdout.strip():
                    return parse_windows_cim_json(res.stdout)
            except FileNotFoundError:
                continue
        raise RuntimeError("Could not query Windows processes via PowerShell Get-CimInstance.")

    # POSIX (macOS / Linux)
    res = subprocess.run(
        ["ps", "-eo", "pid=,ppid=,rss=,etime=,comm=,args="],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=15,
        check=False,
    )
    if res.returncode != 0:
        raise RuntimeError(f"ps failed (exit {res.returncode}): {res.stderr.strip()}")
    return parse_posix_ps_output(res.stdout)


# ---------------------------------------------------------------------------
# MCP Classification & Process-Tree Orphan Proof
# ---------------------------------------------------------------------------

def _extract_server_name(cmdline: str, fallback: str) -> str:
    """Derive a clean, human-readable MCP server label from a command line."""
    m = re.search(r"@[\w.-]+/([\w.-]+)", cmdline)
    if m:
        return m.group(1)
    m = re.search(r"([\w.-]*mcp[\w.-]*)", cmdline, re.IGNORECASE)
    if m:
        candidate = os.path.basename(m.group(1)).rstrip("'\"")
        if candidate and candidate.lower() not in ("mcp", "mcpreap"):
            return candidate
    return fallback


def match_mcp_process(
    proc: ProcessInfo,
    configured: Sequence[ConfiguredServer],
    self_pid: int | None = None,
) -> tuple[str, str] | None:
    """Return (server_name, matched_by) if `proc` is an MCP server, else None."""
    if self_pid is not None and proc.pid == self_pid:
        return None
    if proc.pid <= 1:
        return None

    name_lower = proc.name.lower()
    if name_lower in HOST_EXECUTABLES:
        return None

    cmdline = proc.cmdline.strip()
    if not cmdline:
        return None

    for excl in SELF_OR_EXCLUDE_PATTERNS:
        if excl.search(cmdline):
            return None

    cmdline_lower = cmdline.lower()

    # Layer 1: Exact match against user's configured MCP servers
    for srv in configured:
        tokens = srv.match_tokens()
        if not tokens:
            continue
        if any(tok.lower() in cmdline_lower for tok in tokens):
            return (srv.name, f"config:{srv.source}")

    # Layer 2: Built-in high-precision MCP signatures
    for label, pattern in BUILTIN_MCP_PATTERNS:
        if pattern.search(cmdline):
            return (_extract_server_name(cmdline, proc.name), f"sig:{label}")

    return None


def classify_orphan_status(
    proc: ProcessInfo,
    pid_map: dict[int, ProcessInfo],
    mcp_pids: set[int],
) -> tuple[Status, str, int]:
    """Walk the OS process tree upward to prove whether `proc` is orphaned or active.

    Returns (status, human_reason, ancestry_depth_within_mcp_subtree).
    """
    current = proc
    visited: set[int] = {current.pid}
    mcp_depth = 0
    steps = 0

    while steps < 64:
        steps += 1
        ppid = current.ppid

        # Reparented to PID 0/1 (POSIX init / launchd)
        if ppid <= 1:
            if current.pid == proc.pid:
                return ("orphan", f"Reparented to PID {ppid} (parent exited)", mcp_depth)
            return ("orphan", f"Ancestor PID {current.pid} reparented to PID {ppid}", mcp_depth)

        parent = pid_map.get(ppid)
        if parent is None:
            if current.pid == proc.pid:
                return ("orphan", f"Parent PID {ppid} no longer exists", mcp_depth)
            return ("orphan", f"Ancestor PID {current.pid} lost parent PID {ppid}", mcp_depth)

        if parent.pid in visited:
            return ("orphan", f"Broken parent cycle at PID {parent.pid}", mcp_depth)
        visited.add(parent.pid)

        parent_name = parent.name.lower()

        # Adopted directly by launchd / systemd / init
        if parent_name in ORPHAN_ADOPTER_NAMES:
            if current.pid == proc.pid:
                return ("orphan", f"Adopted by {parent.name} (PID {parent.pid})", mcp_depth)
            return ("orphan", f"Ancestor PID {current.pid} adopted by {parent.name}", mcp_depth)

        # Reached a live host IDE / coding agent / terminal session -> PROTECTED
        if parent_name in HOST_EXECUTABLES:
            return ("active", f"Protected under {parent.name} (PID {parent.pid})", mcp_depth)

        if parent.pid in mcp_pids:
            mcp_depth += 1

        current = parent

    return ("active", f"Alive under PID {current.pid} ({current.name})", mcp_depth)


def scan_processes(
    procs: Sequence[ProcessInfo],
    configured: Sequence[ConfiguredServer] = (),
    self_pid: int | None = None,
    min_age_sec: float = 0.0,
) -> list[MCPFinding]:
    """Identify all MCP server processes and classify each as orphan or active."""
    pid_map = {p.pid: p for p in procs}
    matched: list[tuple[ProcessInfo, str, str]] = []
    mcp_pids: set[int] = set()

    for proc in procs:
        hit = match_mcp_process(proc, configured, self_pid=self_pid)
        if hit is not None:
            server_name, matched_by = hit
            matched.append((proc, server_name, matched_by))
            mcp_pids.add(proc.pid)

    findings: list[MCPFinding] = []
    for proc, server_name, matched_by in matched:
        status, reason, depth = classify_orphan_status(proc, pid_map, mcp_pids)
        if status == "orphan" and min_age_sec > 0:
            if proc.elapsed_sec is not None and proc.elapsed_sec < min_age_sec:
                status = "active"
                reason = f"Below --min-age threshold ({format_age(proc.elapsed_sec)})"
        findings.append(MCPFinding(
            proc=proc,
            status=status,
            reason=reason,
            matched_by=matched_by,
            server_name=server_name,
            ancestry_depth=depth,
        ))

    # Sort: orphans first, then highest RAM descending
    findings.sort(key=lambda f: (0 if f.status == "orphan" else 1, -f.proc.rss_kb, f.proc.pid))
    return findings


# ---------------------------------------------------------------------------
# Safe Process Reaping
# ---------------------------------------------------------------------------

def _is_pid_alive(pid: int) -> bool:
    if sys.platform == "win32":
        res = subprocess.run(
            ["tasklist", "/FI", f"PID eq {pid}", "/NH"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        return str(pid) in res.stdout
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


def _terminate_pid(pid: int, grace_sec: float = 2.0) -> tuple[bool, str, str | None]:
    """Gracefully terminate a single PID, escalating to force kill if needed."""
    if sys.platform == "win32":
        res = subprocess.run(
            ["taskkill", "/PID", str(pid)],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        if res.returncode == 0:
            return (True, "taskkill", None)
        # Escalate to /F if graceful close wasn't accepted by console process
        res_f = subprocess.run(
            ["taskkill", "/F", "/PID", str(pid)],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        if res_f.returncode == 0:
            return (True, "taskkill /F", None)
        err = (res_f.stderr or res_f.stdout).strip() or f"exit {res_f.returncode}"
        return (False, "taskkill /F", err)

    # POSIX: SIGTERM -> wait -> SIGKILL
    try:
        os.kill(pid, signal.SIGTERM)
    except ProcessLookupError:
        return (True, "already-exited", None)
    except PermissionError as exc:
        return (False, "SIGTERM", str(exc))

    deadline = time.monotonic() + max(0.0, grace_sec)
    while time.monotonic() < deadline:
        if not _is_pid_alive(pid):
            return (True, "SIGTERM", None)
        time.sleep(0.1)

    try:
        os.kill(pid, signal.SIGKILL)
        return (True, "SIGKILL", None)
    except ProcessLookupError:
        return (True, "SIGTERM", None)
    except PermissionError as exc:
        return (False, "SIGKILL", str(exc))


def reap_orphans(
    findings: Sequence[MCPFinding],
    grace_sec: float = 2.0,
    killer: Callable[[int, float], tuple[bool, str, str | None]] = _terminate_pid,
) -> list[ReapResult]:
    """Terminate ONLY confirmed orphan findings, children before parents."""
    orphans = [f for f in findings if f.status == "orphan"]
    # Kill deepest children first so wrapper processes (npx/uvx) don't respawn them
    orphans.sort(key=lambda f: (-f.ancestry_depth, -f.proc.rss_kb))

    results: list[ReapResult] = []
    for item in orphans:
        ok, method, err = killer(item.proc.pid, grace_sec)
        results.append(ReapResult(
            pid=item.proc.pid,
            server_name=item.server_name,
            rss_kb=item.proc.rss_kb,
            killed=ok,
            method=method,
            error=err,
        ))
    return results


# ---------------------------------------------------------------------------
# Built-in 10-Second Offline Demo Scenario
# ---------------------------------------------------------------------------

def build_demo_snapshot() -> tuple[list[ProcessInfo], list[ConfiguredServer]]:
    """Build a realistic multi-client MCP leak snapshot for `mcpreap --demo`."""
    procs = [
        # Live host processes
        ProcessInfo(1, 0, "launchd", "/sbin/launchd", 12000, 86400 * 4),
        ProcessInfo(4200, 1, "Cursor", "/Applications/Cursor.app/Contents/MacOS/Cursor", 420000, 14400),
        ProcessInfo(5100, 1, "claude", "claude --continue", 185000, 3600),
        # Active (PROTECTED) MCP servers attached to live Cursor & Claude Code
        ProcessInfo(4250, 4200, "node", "node /usr/local/bin/npx -y @modelcontextprotocol/server-filesystem /Users/dev/app", 94200, 14390),
        ProcessInfo(5120, 5100, "python3", "python3 -m mcp_server_git --repository /Users/dev/app", 62400, 3590),
        # Orphaned MCP servers left behind after terminal closes / window reloads
        ProcessInfo(18412, 1, "node", "node /Users/dev/.npm/_npx/a1b2/node_modules/.bin/mcp-server-playwright --headless", 512000, 68400),
        ProcessInfo(18419, 18412, "node", "node /Users/dev/.npm/_npx/a1b2/node_modules/@playwright/mcp/cli.js", 398000, 68395),
        ProcessInfo(22104, 1, "node", "node /Users/dev/.npm/_npx/c3d4/node_modules/.bin/mcp-server-postgres postgres://localhost/dev", 246000, 41200),
        ProcessInfo(27890, 99102, "python3", "uvx mcp-server-fetch --user-agent dev", 168000, 19500),
        ProcessInfo(31044, 1, "node", "npx -y @modelcontextprotocol/server-github", 131000, 11800),
    ]
    configured = [
        ConfiguredServer("playwright", "npx", ("-y", "@playwright/mcp"), "mcp.json"),
        ConfiguredServer("postgres", "npx", ("-y", "mcp-server-postgres"), "mcp.json"),
        ConfiguredServer("filesystem", "npx", ("-y", "@modelcontextprotocol/server-filesystem"), ".claude.json"),
        ConfiguredServer("github", "npx", ("-y", "@modelcontextprotocol/server-github"), ".claude.json"),
    ]
    return procs, configured


# ---------------------------------------------------------------------------
# Formatting & CLI
# ---------------------------------------------------------------------------

def format_ram(rss_kb: int) -> str:
    mb = rss_kb / 1024.0
    if mb >= 1024.0:
        return f"{mb / 1024.0:.2f} GB"
    return f"{mb:.1f} MB"


def format_age(seconds: float | None) -> str:
    if seconds is None:
        return "-"
    s = int(max(0, seconds))
    days, rem = divmod(s, 86400)
    hours, rem = divmod(rem, 3600)
    mins, secs = divmod(rem, 60)
    if days > 0:
        return f"{days}d {hours}h"
    if hours > 0:
        return f"{hours}h {mins}m"
    if mins > 0:
        return f"{mins}m {secs}s"
    return f"{secs}s"


class _Palette:
    def __init__(self, enabled: bool) -> None:
        self.enabled = enabled

    def wrap(self, code: str, text: str) -> str:
        if not self.enabled:
            return text
        return f"\033[{code}m{text}\033[0m"

    def red(self, t: str) -> str: return self.wrap("1;31", t)
    def green(self, t: str) -> str: return self.wrap("1;32", t)
    def yellow(self, t: str) -> str: return self.wrap("1;33", t)
    def cyan(self, t: str) -> str: return self.wrap("1;36", t)
    def dim(self, t: str) -> str: return self.wrap("2", t)
    def bold(self, t: str) -> str: return self.wrap("1", t)


def render_table(
    findings: Sequence[MCPFinding],
    show_active: bool,
    color: bool,
    is_demo: bool = False,
) -> str:
    pal = _Palette(color)
    orphans = [f for f in findings if f.status == "orphan"]
    actives = [f for f in findings if f.status == "active"]
    visible = list(findings) if show_active else list(orphans)

    lines: list[str] = []
    banner = "mcpreap" + (" [DEMO]" if is_demo else "")
    lines.append(pal.bold(banner) + pal.dim(f" v{__version__} — Orphaned MCP Server Reaper"))

    if not visible:
        if actives:
            lines.append(
                pal.green("OK")
                + f"  0 orphaned MCP processes found ({len(actives)} active session"
                + ("s" if len(actives) != 1 else "")
                + " protected). Use --all to list active servers."
            )
        else:
            lines.append(pal.green("OK") + "  0 MCP server processes found.")
        return "\n".join(lines)

    headers = ("STATUS", "PID", "SERVER", "RAM", "AGE", "PROOF")
    rows: list[tuple[str, str, str, str, str, str]] = []
    for f in visible:
        rows.append((
            "ORPHAN" if f.status == "orphan" else "ACTIVE",
            str(f.proc.pid),
            f.server_name[:26],
            format_ram(f.proc.rss_kb),
            format_age(f.proc.elapsed_sec),
            f.reason,
        ))

    widths = [
        max(len(headers[i]), *(len(r[i]) for r in rows))
        for i in range(len(headers))
    ]

    header_line = "  ".join(headers[i].ljust(widths[i]) for i in range(len(headers)))
    lines.append("")
    lines.append(pal.dim(header_line))
    lines.append(pal.dim("-" * len(header_line)))

    for raw in rows:
        status_str = raw[0].ljust(widths[0])
        styled_status = pal.red(status_str) if raw[0] == "ORPHAN" else pal.green(status_str)
        pid_str = raw[1].rjust(widths[1])
        srv_str = raw[2].ljust(widths[2])
        ram_str = raw[3].rjust(widths[3])
        age_str = raw[4].rjust(widths[4])
        proof_str = pal.dim(raw[5])
        lines.append(f"{styled_status}  {pid_str}  {srv_str}  {ram_str}  {age_str}  {proof_str}")

    total_orphan_kb = sum(f.proc.rss_kb for f in orphans)
    lines.append("")
    if orphans:
        lines.append(
            pal.yellow("SUMMARY")
            + f"  {len(orphans)} orphaned MCP process"
            + ("es" if len(orphans) != 1 else "")
            + f" leaking {pal.red(format_ram(total_orphan_kb))}"
            + f" ({len(actives)} active protected)"
        )
    else:
        lines.append(
            pal.green("SUMMARY")
            + f"  0 orphans found ({len(actives)} active MCP process"
            + ("es" if len(actives) != 1 else "")
            + " protected)"
        )
    return "\n".join(lines)


def findings_to_json(
    findings: Sequence[MCPFinding],
    reap_results: Sequence[ReapResult] | None = None,
    is_demo: bool = False,
) -> str:
    orphans = [f for f in findings if f.status == "orphan"]
    actives = [f for f in findings if f.status == "active"]
    payload: dict[str, Any] = {
        "version": __version__,
        "demo": is_demo,
        "summary": {
            "orphan_count": len(orphans),
            "active_count": len(actives),
            "reclaimable_kb": sum(f.proc.rss_kb for f in orphans),
            "reclaimable_human": format_ram(sum(f.proc.rss_kb for f in orphans)),
        },
        "findings": [
            {
                "pid": f.proc.pid,
                "ppid": f.proc.ppid,
                "name": f.proc.name,
                "server": f.server_name,
                "status": f.status,
                "rss_kb": f.proc.rss_kb,
                "ram_human": format_ram(f.proc.rss_kb),
                "age_sec": f.proc.elapsed_sec,
                "reason": f.reason,
                "matched_by": f.matched_by,
                "cmdline": f.proc.cmdline,
            }
            for f in findings
        ],
    }
    if reap_results is not None:
        payload["reaped"] = [dataclasses.asdict(r) for r in reap_results]
    return json.dumps(payload, indent=2)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="mcpreap",
        description="Safely detect and reap orphaned MCP server processes leaking RAM.",
    )
    parser.add_argument(
        "--kill",
        action="store_true",
        help="Terminate confirmed orphaned MCP processes (dry-run by default).",
    )
    parser.add_argument(
        "-y", "--yes",
        action="store_true",
        help="Skip interactive confirmation when used with --kill.",
    )
    parser.add_argument(
        "--all",
        action="store_true",
        help="Also display active (protected) MCP processes in the table.",
    )
    parser.add_argument(
        "--min-age",
        type=float,
        default=0.0,
        metavar="MINUTES",
        help="Only target orphans running for at least MINUTES (default: 0).",
    )
    parser.add_argument(
        "--grace",
        type=float,
        default=2.0,
        metavar="SECONDS",
        help="Seconds to wait after SIGTERM before SIGKILL (default: 2.0).",
    )
    parser.add_argument(
        "--watch",
        type=float,
        default=0.0,
        metavar="SECONDS",
        help="Repeat scan every SECONDS until interrupted (Ctrl+C).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Output machine-readable JSON.",
    )
    parser.add_argument(
        "--no-color",
        action="store_true",
        help="Disable ANSI color output.",
    )
    parser.add_argument(
        "--demo",
        action="store_true",
        help="Run a 1-second offline simulation with realistic leaked MCP processes.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    return parser


def _run_once(args: argparse.Namespace) -> int:
    use_color = (
        not args.no_color
        and not args.json
        and not os.environ.get("NO_COLOR")
        and sys.stdout.isatty()
    )

    if args.demo:
        procs, configured = build_demo_snapshot()
        self_pid = -1
        show_active = True
    else:
        configured = discover_configured_servers()
        procs = list_processes()
        self_pid = os.getpid()
        show_active = args.all

    findings = scan_processes(
        procs,
        configured=configured,
        self_pid=self_pid,
        min_age_sec=max(0.0, args.min_age) * 60.0,
    )
    orphans = [f for f in findings if f.status == "orphan"]

    reap_results: list[ReapResult] | None = None
    if args.kill and orphans:
        proceed = args.yes
        if not proceed:
            if not args.json:
                print(render_table(findings, show_active=show_active, color=use_color, is_demo=args.demo))
                total_ram = format_ram(sum(f.proc.rss_kb for f in orphans))
                try:
                    ans = input(f"\nReap {len(orphans)} orphaned MCP process(es) and reclaim {total_ram}? [y/N] ").strip().lower()
                except EOFError:
                    ans = ""
                proceed = ans in ("y", "yes")
            else:
                proceed = False

        if proceed:
            if args.demo:
                reap_results = reap_orphans(
                    findings,
                    grace_sec=args.grace,
                    killer=lambda pid, _g: (True, "SIGTERM (demo)", None),
                )
            else:
                reap_results = reap_orphans(findings, grace_sec=args.grace)
        elif not args.json:
            print("Aborted. No processes were terminated.")
            return 2

    if args.json:
        print(findings_to_json(findings, reap_results=reap_results, is_demo=args.demo))
    else:
        if not (args.kill and orphans and not args.yes):
            print(render_table(findings, show_active=show_active, color=use_color, is_demo=args.demo))
        if reap_results is not None:
            pal = _Palette(use_color)
            killed_ok = [r for r in reap_results if r.killed]
            failed = [r for r in reap_results if not r.killed]
            reclaimed = format_ram(sum(r.rss_kb for r in killed_ok))
            print(
                pal.green("REAPED")
                + f"   {len(killed_ok)}/{len(reap_results)} orphan(s) terminated, reclaimed {pal.green(reclaimed)}."
            )
            for fail in failed:
                print(pal.red("FAILED") + f"   PID {fail.pid} ({fail.server_name}): {fail.error}")
        elif orphans and not args.kill:
            hint = "mcpreap --demo --kill --yes" if args.demo else "mcpreap --kill"
            print(f"Dry-run mode. Run `{hint}` to terminate orphaned processes.")

    if reap_results is not None:
        return 0 if all(r.killed for r in reap_results) else 1
    return 2 if orphans else 0


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.watch and args.watch > 0:
        try:
            while True:
                _run_once(args)
                time.sleep(args.watch)
        except KeyboardInterrupt:
            return 0
    return _run_once(args)


if __name__ == "__main__":
    raise SystemExit(main())
