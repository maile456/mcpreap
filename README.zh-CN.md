# mcpreap

**安全扫描并清理泄漏内存的孤儿 MCP 服务端进程，绝不误杀正在运行的 Claude Code、Cursor 或 Windsurf 会话。**

零外部依赖 · 单文件 Python 3.9+ CLI · 跨平台支持 **macOS / Linux / Windows**。

[English README](README.md)

---

## 3 秒看懂效果

相比直接 `pkill -f mcp`（会把正在用的 IDE / Agent 一起杀崩），`mcpreap` 通过回溯真实操作系统进程树**证明父进程已退出**，并且默认仅执行只读扫描（Dry-Run）。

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

---

## 10 秒上手

```bash
curl -sO https://raw.githubusercontent.com/maile456/mcpreap/main/mcpreap.py
python3 mcpreap.py --demo      # 1 秒离线演示
python3 mcpreap.py             # 只读扫描本机孤儿 MCP 进程
python3 mcpreap.py --kill      # 交互确认后清理孤儿进程
```

或直接安装为全局命令：

```bash
uvx --from git+https://github.com/maile456/mcpreap mcpreap
# 或
pip install git+https://github.com/maile456/mcpreap
```

---

## 诚实边界

- 仅针对本地 `stdio` 模式启动的 MCP 进程，不管理远程 HTTP/SSE MCP 服务或独立 Docker 容器。
- 自动读取本机常见 MCP 客户端配置（`~/.claude.json`、`~/.cursor/mcp.json`、Claude Desktop、Windsurf、Codex、VS Code、Gemini CLI，**严格忽略 `env` 环境变量字段，绝不读取密钥**），结合内置高置信度 MCP 进程特征识别，降低误报。
- 默认只读（Dry-Run），只有显式传入 `--kill` 才会终止孤儿进程。

## 常用命令

- `mcpreap --all`：同时列出受保护的活跃 MCP 进程与孤儿进程
- `mcpreap --kill --yes --min-age 15`：适合定时任务（cron），仅清理存活超过 15 分钟的孤儿进程
- `mcpreap --watch 60`：每 60 秒轮询一次
- `mcpreap --json`：输出 JSON，方便接入状态栏或监控脚本

## License

MIT
