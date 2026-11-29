"""Disposable profiles for N07A acceptance; no inherited MCP credentials or data paths."""
from __future__ import annotations

import asyncio
import importlib
import logging
import os
import sys
from contextlib import contextmanager
from pathlib import Path
from unittest.mock import patch


def isolated_env(root: Path, **extra: str) -> dict[str, str]:
    root = root.resolve()
    env = {key: value for key, value in os.environ.items() if not key.startswith("MCP_")}
    env.update({
        "APPDATA": str(root / "appdata"),
        "LOCALAPPDATA": str(root / "localappdata"),
        "USERPROFILE": str(root / "home"),
        "HOME": str(root / "home"),
        "QT_QPA_PLATFORM": "offscreen",
        "MCP_SECRET_TOKEN": "n07a-disposable-owner-canary",
        "MCP_ADMIN_TOKEN": "n07a-disposable-admin-canary",
        "MCP_HOST": "127.0.0.1",
        "MCP_PUBLIC_URL": "http://127.0.0.1:8000/mcp",
        "MCP_ENABLE_OAUTH": "1",
        "MCP_DEFAULT_ACCESS_PROFILE": "allowlist",
        "MCP_LOGS_DIR": str(root / "logs"),
        "MCP_EXEC_AUDIT_PATH": str(root / "mcp_execution_audit.jsonl"),
        "MCP_SECURITY_AUDIT_PATH": str(root / "logs" / "security_events.jsonl"),
        "MCP_WORKSPACE_DIR": str(root),
        "MCP_OAUTH_STORE_PATH": str(root / "oauth" / "state.sqlite3"),
        "MCP_GATEWAY_CONFIG_PATH": str(root / "gateway" / "servers.json"),
        "MCP_MANAGED_SERVERS_PATH": str(root / "servers" / "managed_servers.json"),
        "MCP_WORKSPACES_CONFIG_PATH": str(root / "workspaces" / "workspaces.json"),
        "MCP_WORKSPACES_HISTORY_DIR": str(root / "workspaces" / "history"),
        "MCP_DESKTOP_POLICY_PATH": str(root / "desktop" / "policy.json"),
        "MCP_EXTENSIONS_DIR": str(root / "extensions"),
        "MCP_DEVICES_CONFIG_PATH": str(root / "remote" / "devices.json"),
        "MCP_AUTOMATION_DIR": str(root / "automation"),
        "MCP_SECRETS_DIR": str(root / "secrets"),
        "MCP_TASKS_DB_PATH": str(root / "tasks" / "tasks.sqlite3"),
        "MCP_TASKS_ARTIFACTS_DIR": str(root / "tasks" / "artifacts"),
        "MCP_SPOOL_DIR": str(root / "tasks" / "spool"),
        "MCP_SCHEDULER_TICK_SECONDS": "0.05",
    })
    env.update(extra)
    return env


def close_server(srv) -> None:
    asyncio.run(srv.TASK_MANAGER.close())
    asyncio.run(srv.GATEWAY_ROUTER.close_all())
    srv.PROCESS_RUNNER.close()
    srv.EXEC_AUDIT.close()
    srv.REMOTE_MANAGER.close()
    srv.EXTENSION_MANAGER.shutdown_all()
    srv.MANAGED_SERVERS.close()
    srv._LOGGING_MGR.shutdown(timeout=1.0)
    for name in ("", "MCPApp", "uvicorn", "uvicorn.error", "uvicorn.access"):
        logger = logging.getLogger(name)
        for handler in list(logger.handlers):
            if isinstance(handler, logging.FileHandler) or handler is srv._BACKEND_LOG_HANDLER:
                logger.removeHandler(handler)
                handler.close()
    sys.modules.pop("backend.server", None)
    import backend

    if hasattr(backend, "server"):
        delattr(backend, "server")


@contextmanager
def isolated_server(root: Path, **extra: str):
    previous_cwd = Path.cwd()
    root.mkdir(parents=True, exist_ok=True)
    with patch.dict(os.environ, isolated_env(root, **extra), clear=True):
        os.chdir(root)
        srv = None
        try:
            # Import once: reloading a freshly imported module leaks its first set of managers.
            sys.modules.pop("backend.server", None)
            srv = importlib.import_module("backend.server")
            yield srv
        finally:
            if srv is not None:
                close_server(srv)
            os.chdir(previous_cwd)


def archive_schedules(root: Path, *, version: int = 2) -> dict[str, bytes]:
    """Seed enabled, overdue rules and history without opening the scheduler facade."""
    import json

    directory = root / "automation"
    directory.mkdir(parents=True, exist_ok=True)
    rules = {}
    for trigger in ("startup", "interval", "cron", "event"):
        sid = f"archived-{trigger}"
        rules[sid] = {
            "schedule_id": sid, "name": sid, "trigger_type": trigger,
            "tool_name": "server_info", "enabled": True,
            "live_execution_approved": True, "next_run_at": 1.0,
            "interval_seconds": 5, "cron_expr": "* * * * *",
            "event_name": "tunnel.ready", "misfire_policy": "run_once",
        }
        if version == 1:
            rules[sid].pop("live_execution_approved")
    (directory / "schedules.json").write_text(
        json.dumps({"version": version, "schedules": rules}, indent=2) + "\n", encoding="utf-8"
    )
    (directory / "history.json").write_text(
        '{"version":1,"runs":[{"schedule_id":"archived-startup","status":"succeeded","error":"fixture"}]}\n',
        encoding="utf-8",
    )
    (directory / "active_runs.json").write_text('{"version":1,"active":{}}\n', encoding="utf-8")
    return {path.name: path.read_bytes() for path in directory.iterdir()}


def archive_bytes(root: Path) -> dict[str, bytes]:
    return {path.name: path.read_bytes() for path in (root / "automation").iterdir() if path.is_file()}
