"""Comprehensive unit and CLI tests for mcpreap (stdlib unittest only)."""

from __future__ import annotations

import contextlib
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import mcpreap  # noqa: E402


class TestParsing(unittest.TestCase):
    def test_parse_etime_formats(self) -> None:
        self.assertEqual(mcpreap.parse_etime_to_seconds("00:45"), 45.0)
        self.assertEqual(mcpreap.parse_etime_to_seconds("12:34"), 754.0)
        self.assertEqual(mcpreap.parse_etime_to_seconds("02:10:05"), 7805.0)
        self.assertEqual(mcpreap.parse_etime_to_seconds("3-01:00:00"), 3 * 86400 + 3600)
        self.assertIsNone(mcpreap.parse_etime_to_seconds(""))
        self.assertIsNone(mcpreap.parse_etime_to_seconds("bad"))

    def test_parse_posix_ps_output(self) -> None:
        sample = """
          1     0   12000 4-00:00:00 /sbin/launchd /sbin/launchd
       4200     1  420000   04:00:00 Cursor /Applications/Cursor.app/Contents/MacOS/Cursor
      18412     1  512000 1-02:30:00 node node /usr/local/bin/mcp-server-playwright --headless
      invalid line should be ignored
        """
        procs = mcpreap.parse_posix_ps_output(sample)
        self.assertEqual(len(procs), 3)
        self.assertEqual(procs[2].pid, 18412)
        self.assertEqual(procs[2].ppid, 1)
        self.assertEqual(procs[2].rss_kb, 512000)
        self.assertEqual(procs[2].name, "node")
        self.assertIn("mcp-server-playwright", procs[2].cmdline)
        self.assertEqual(procs[2].elapsed_sec, 86400 + 2 * 3600 + 30 * 60)

    def test_parse_windows_cim_json_list_and_single(self) -> None:
        now = 1_700_000_000.0
        created_ms = int((now - 600) * 1000)
        payload = json.dumps([
            {
                "ProcessId": 9001,
                "ParentProcessId": 8888,
                "Name": "node.exe",
                "CommandLine": "node.exe C:\\Users\\dev\\mcp-server-postgres\\index.js",
                "WorkingSetSize": 104857600,
                "CreationDate": f"/Date({created_ms})/",
            },
            {
                "ProcessId": 9002,
                "ParentProcessId": 4,
                "Name": "System",
                "CommandLine": None,
                "WorkingSetSize": 4096,
                "CreationDate": "2023-11-14T22:03:20Z",
            },
        ])
        procs = mcpreap.parse_windows_cim_json(payload, now_ts=now)
        self.assertEqual(len(procs), 2)
        self.assertEqual(procs[0].pid, 9001)
        self.assertEqual(procs[0].rss_kb, 102400)
        self.assertAlmostEqual(procs[0].elapsed_sec or 0.0, 600.0, delta=1.0)
        self.assertEqual(procs[1].cmdline, "System")

        # Single-object JSON (PowerShell emits object instead of array when count == 1)
        single = json.dumps({
            "ProcessId": 77,
            "ParentProcessId": 12,
            "Name": "python.exe",
            "CommandLine": "python.exe -m fastmcp",
            "WorkingSetSize": 2048000,
            "CreationDate": None,
        })
        procs_single = mcpreap.parse_windows_cim_json(single, now_ts=now)
        self.assertEqual(len(procs_single), 1)
        self.assertEqual(procs_single[0].pid, 77)


class TestConfigDiscovery(unittest.TestCase):
    def test_discover_configs_and_ignore_invalid(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            claude_cfg = root / ".claude.json"
            claude_cfg.write_text(json.dumps({
                "mcpServers": {
                    "github": {
                        "command": "npx",
                        "args": ["-y", "@modelcontextprotocol/server-github"],
                        "env": {"DEMO_API_TOKEN": "dummy_token_should_never_be_stored"},
                    }
                },
                "projects": {
                    "/repo": {
                        "mcpServers": {
                            "custom-db": {
                                "command": "python3",
                                "args": ["/opt/tools/my_internal_db_bridge.py"],
                            }
                        }
                    }
                },
            }), encoding="utf-8")

            vscode_cfg = root / "mcp.json"
            vscode_cfg.write_text(json.dumps({
                "servers": {
                    "fetch": {"command": "uvx", "args": ["mcp-server-fetch"]}
                }
            }), encoding="utf-8")

            broken_cfg = root / "broken.json"
            broken_cfg.write_text("{not valid json", encoding="utf-8")

            servers = mcpreap.discover_configured_servers([
                claude_cfg,
                vscode_cfg,
                broken_cfg,
                root / "missing.json",
            ])
            names = {s.name for s in servers}
            self.assertEqual(names, {"github", "custom-db", "fetch"})
            # Ensure secrets from env are never captured in ConfiguredServer
            serialized = repr(servers)
            self.assertNotIn("dummy_token", serialized)


class TestOrphanClassificationAndReap(unittest.TestCase):
    def test_distinguishes_active_vs_orphans_and_nested_children(self) -> None:
        procs = [
            mcpreap.ProcessInfo(1, 0, "launchd", "/sbin/launchd", 10000, 99999),
            mcpreap.ProcessInfo(100, 1, "Cursor", "/Applications/Cursor", 300000, 5000),
            # Active MCP server under Cursor -> MUST BE PROTECTED
            mcpreap.ProcessInfo(101, 100, "node", "npx -y @modelcontextprotocol/server-filesystem /tmp", 80000, 4900),
            # Unrelated node app -> MUST NOT BE MATCHED
            mcpreap.ProcessInfo(102, 1, "node", "node server.js --port 3000", 50000, 4900),
            # mcpreap itself -> MUST NOT BE MATCHED
            mcpreap.ProcessInfo(103, 1, "python3", "python3 mcpreap.py --kill", 20000, 1),
            # Orphaned wrapper (PPID 1) + its child MCP worker -> BOTH ORPHAN
            mcpreap.ProcessInfo(200, 1, "node", "npx -y @modelcontextprotocol/server-postgres", 40000, 3600),
            mcpreap.ProcessInfo(201, 200, "node", "node /cache/mcp-server-postgres/dist/index.js", 220000, 3599),
            # Windows-style dead parent PID (99999 does not exist)
            mcpreap.ProcessInfo(300, 99999, "python.exe", "python.exe /opt/my_custom_bridge.py", 150000, 1800),
        ]
        configured = [
            mcpreap.ConfiguredServer("custom-bridge", "python.exe", ("/opt/my_custom_bridge.py",), "mcp.json"),
        ]

        findings = mcpreap.scan_processes(procs, configured=configured, self_pid=103)
        by_pid = {f.proc.pid: f for f in findings}

        self.assertNotIn(102, by_pid)
        self.assertNotIn(103, by_pid)
        self.assertEqual(by_pid[101].status, "active")
        self.assertEqual(by_pid[200].status, "orphan")
        self.assertEqual(by_pid[201].status, "orphan")
        self.assertGreater(by_pid[201].ancestry_depth, by_pid[200].ancestry_depth)
        self.assertEqual(by_pid[300].status, "orphan")
        self.assertEqual(by_pid[300].server_name, "custom-bridge")
        self.assertIn("99999", by_pid[300].reason)

        # Reaping must kill children BEFORE parents and NEVER touch active PID 101
        killed_order: list[int] = []

        def fake_killer(pid: int, _grace: float) -> tuple[bool, str, str | None]:
            killed_order.append(pid)
            return (True, "SIGTERM", None)

        results = mcpreap.reap_orphans(findings, killer=fake_killer)
        self.assertEqual(len(results), 3)
        self.assertNotIn(101, killed_order)
        self.assertLess(killed_order.index(201), killed_order.index(200))

    def test_min_age_filter(self) -> None:
        procs = [
            mcpreap.ProcessInfo(1, 0, "init", "/sbin/init", 1000, 99999),
            mcpreap.ProcessInfo(50, 1, "node", "npx -y @modelcontextprotocol/server-github", 90000, 120),
            mcpreap.ProcessInfo(51, 1, "node", "npx -y @modelcontextprotocol/server-fetch", 90000, 3600),
        ]
        findings = mcpreap.scan_processes(procs, min_age_sec=600)
        by_pid = {f.proc.pid: f for f in findings}
        self.assertEqual(by_pid[50].status, "active")
        self.assertIn("--min-age", by_pid[50].reason)
        self.assertEqual(by_pid[51].status, "orphan")

    def test_parent_cycle_protection(self) -> None:
        procs = [
            mcpreap.ProcessInfo(10, 11, "node", "npx -y @modelcontextprotocol/server-a", 50000, 500),
            mcpreap.ProcessInfo(11, 10, "node", "npx -y @modelcontextprotocol/server-b", 50000, 500),
        ]
        findings = mcpreap.scan_processes(procs)
        self.assertEqual(len(findings), 2)
        self.assertTrue(all(f.status == "orphan" for f in findings))


class TestCLIEndToEnd(unittest.TestCase):
    def _run_cli(self, argv: list[str]) -> tuple[int, str]:
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            code = mcpreap.main(argv)
        return code, buf.getvalue()

    def test_demo_dry_run_and_exit_code(self) -> None:
        code, out = self._run_cli(["--demo", "--no-color"])
        self.assertEqual(code, 2)
        self.assertIn("mcpreap [DEMO]", out)
        self.assertIn("ORPHAN", out)
        self.assertIn("ACTIVE", out)
        self.assertIn("Dry-run mode", out)

    def test_demo_kill_yes_and_json(self) -> None:
        code, out = self._run_cli(["--demo", "--kill", "--yes", "--json"])
        self.assertEqual(code, 0)
        data = json.loads(out)
        self.assertTrue(data["demo"])
        self.assertEqual(data["summary"]["orphan_count"], 5)
        self.assertEqual(data["summary"]["active_count"], 2)
        self.assertEqual(len(data["reaped"]), 5)
        self.assertTrue(all(r["killed"] for r in data["reaped"]))


if __name__ == "__main__":
    unittest.main()
