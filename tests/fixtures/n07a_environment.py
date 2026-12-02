"""Disposable profiles for N07A acceptance; no inherited MCP credentials or data paths."""
from __future__ import annotations

import asyncio
import importlib
import logging
import os
import sys
import threading
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from unittest.mock import patch

import app.core.logging_manager as _logging_manager_mod

_DEFAULT_SERVER_LOGGERS: tuple[str, ...] = ("", "MCPApp", "uvicorn", "uvicorn.error", "uvicorn.access")
_ENV_PATH_KEYS: tuple[str, ...] = (
    "APPDATA",
    "LOCALAPPDATA",
    "USERPROFILE",
    "HOME",
    "TEMP",
    "TMP",
    "MCP_LOGS_DIR",
    "MCP_EXEC_AUDIT_PATH",
    "MCP_SECURITY_AUDIT_PATH",
    "MCP_WORKSPACE_DIR",
    "MCP_OAUTH_STORE_PATH",
    "MCP_GATEWAY_CONFIG_PATH",
    "MCP_MANAGED_SERVERS_PATH",
    "MCP_WORKSPACES_CONFIG_PATH",
    "MCP_WORKSPACES_HISTORY_DIR",
    "MCP_DESKTOP_POLICY_PATH",
    "MCP_EXTENSIONS_DIR",
    "MCP_DEVICES_CONFIG_PATH",
    "MCP_AUTOMATION_DIR",
    "MCP_SECRETS_DIR",
    "MCP_TASKS_DB_PATH",
    "MCP_TASKS_ARTIFACTS_DIR",
    "MCP_SPOOL_DIR",
)


@dataclass(frozen=True)
class ServerCleanupResult:
    closed_steps: tuple[str, ...]
    closed_handlers: int
    removed_filters: int
    errors: tuple[tuple[str, BaseException], ...]

    @property
    def ok(self) -> bool:
        return not self.errors


class ServerCleanupError(RuntimeError):
    """Raised when best-effort server cleanup hits one or more errors."""

    def __init__(self, result: ServerCleanupResult) -> None:
        self.result = result
        self.errors = result.errors
        detail = "; ".join(f"{step}: {type(exc).__name__}: {exc}" for step, exc in result.errors)
        super().__init__(f"Server cleanup failed ({len(result.errors)} error(s)): {detail}")


@dataclass
class _HandlerState:
    handler: logging.Handler
    filters: list[Any]
    level: int


@dataclass
class _LoggerState:
    logger: logging.Logger
    handlers: list[logging.Handler]
    filters: list[Any]
    level: int
    disabled: bool
    propagate: bool


@dataclass
class _LoggingSnapshot:
    loggers: dict[str, _LoggerState]
    handlers_by_id: dict[int, _HandlerState]
    filter_ids: set[int]
    sys_excepthook: Any
    thread_excepthook: Any
    prev_global_logging_mgr: Any


def _safe_resolve(raw: Any) -> Path | None:
    if not raw:
        return None
    try:
        return Path(str(raw)).resolve()
    except OSError:
        return None


def _all_target_loggers() -> dict[str, logging.Logger]:
    targets: dict[str, logging.Logger] = {}
    for name in _DEFAULT_SERVER_LOGGERS:
        targets[name] = logging.getLogger(name)
    for name, obj in list(logging.Logger.manager.loggerDict.items()):
        if isinstance(obj, logging.Logger) and name not in targets:
            targets[name] = obj
    return targets


def _capture_logging_snapshot() -> _LoggingSnapshot:
    loggers: dict[str, _LoggerState] = {}
    handlers_by_id: dict[int, _HandlerState] = {}
    filter_ids: set[int] = set()
    for name, lgr in _all_target_loggers().items():
        h_list = list(lgr.handlers)
        f_list = list(lgr.filters)
        for flt in f_list:
            filter_ids.add(id(flt))
        for handler in h_list:
            hid = id(handler)
            if hid not in handlers_by_id:
                hf_list = list(handler.filters)
                for flt in hf_list:
                    filter_ids.add(id(flt))
                handlers_by_id[hid] = _HandlerState(
                    handler=handler,
                    filters=hf_list,
                    level=handler.level,
                )
        loggers[name] = _LoggerState(
            logger=lgr,
            handlers=h_list,
            filters=f_list,
            level=lgr.level,
            disabled=lgr.disabled,
            propagate=lgr.propagate,
        )
    return _LoggingSnapshot(
        loggers=loggers,
        handlers_by_id=handlers_by_id,
        filter_ids=filter_ids,
        sys_excepthook=sys.excepthook,
        thread_excepthook=threading.excepthook,
        prev_global_logging_mgr=_logging_manager_mod._GLOBAL_MANAGER,
    )


def _restore_logging_snapshot(
    snapshot: _LoggingSnapshot,
    *,
    redact_filter: Any = None,
) -> tuple[int, int, list[tuple[str, BaseException]]]:
    closed_handler_ids: set[int] = set()
    removed_filters = 0
    errors: list[tuple[str, BaseException]] = []

    for name, lgr in _all_target_loggers().items():
        if name in snapshot.loggers:
            continue
        for handler in list(lgr.handlers):
            lgr.removeHandler(handler)
            if id(handler) not in snapshot.handlers_by_id:
                hid = id(handler)
                if hid not in closed_handler_ids:
                    closed_handler_ids.add(hid)
                    try:
                        handler.close()
                    except Exception as exc:  # noqa: BLE001
                        errors.append((f"handler:{type(handler).__name__}", exc))
        for flt in list(lgr.filters):
            lgr.removeFilter(flt)
            removed_filters += 1
        lgr.setLevel(logging.NOTSET)
        lgr.disabled = False
        lgr.propagate = True

    for state in snapshot.loggers.values():
        lgr = state.logger
        for handler in list(lgr.handlers):
            if id(handler) not in snapshot.handlers_by_id:
                lgr.removeHandler(handler)
                hid = id(handler)
                if hid not in closed_handler_ids:
                    closed_handler_ids.add(hid)
                    try:
                        handler.close()
                    except Exception as exc:  # noqa: BLE001
                        errors.append((f"handler:{type(handler).__name__}", exc))
        lgr.handlers[:] = list(state.handlers)
        lgr.filters[:] = list(state.filters)
        lgr.setLevel(state.level)
        lgr.disabled = state.disabled
        lgr.propagate = state.propagate

    for h_state in snapshot.handlers_by_id.values():
        h_state.handler.filters[:] = list(h_state.filters)
        h_state.handler.setLevel(h_state.level)

    sys.excepthook = snapshot.sys_excepthook
    threading.excepthook = snapshot.thread_excepthook
    _logging_manager_mod._GLOBAL_MANAGER = snapshot.prev_global_logging_mgr
    return len(closed_handler_ids), removed_filters, errors


def isolated_env(root: Path, **extra: str) -> dict[str, str]:
    root = Path(root).resolve()
    (root / "temp").mkdir(parents=True, exist_ok=True)
    env = {key: value for key, value in os.environ.items() if not key.startswith("MCP_")}
    env.update({
        "APPDATA": str(root / "appdata"),
        "LOCALAPPDATA": str(root / "localappdata"),
        "USERPROFILE": str(root / "home"),
        "HOME": str(root / "home"),
        "TEMP": str(root / "temp"),
        "TMP": str(root / "temp"),
        "QT_QPA_PLATFORM": "offscreen",
        "MCP_TRANSPORT_PROVIDER": "",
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


def _is_server_owned_handler(
    handler: logging.Handler,
    *,
    logger_name: str,
    snapshot: _LoggingSnapshot | None,
    backend_handler: Any,
    redact_filter: Any,
    audit_log_resolved: Path | None,
    audit_fh_on_root: bool,
) -> bool:
    if snapshot is not None:
        return id(handler) not in snapshot.handlers_by_id
    if handler is backend_handler:
        return True
    if (
        isinstance(handler, logging.FileHandler)
        and audit_log_resolved is not None
        and _safe_resolve(getattr(handler, "baseFilename", "")) == audit_log_resolved
    ):
        return True
    if logger_name == "" and audit_fh_on_root and type(handler) is logging.StreamHandler:
        if redact_filter is not None and redact_filter in handler.filters:
            return True
        fmt = getattr(getattr(handler, "formatter", None), "_fmt", None)
        if fmt == "%(asctime)s [%(levelname)s] %(message)s":
            return True
    return False


def close_server(srv, *, raise_on_error: bool = True) -> ServerCleanupResult:
    closed_steps: list[str] = []
    errors: list[tuple[str, BaseException]] = []

    if hasattr(srv, "AUTOMATION_SCHEDULER"):
        try:
            asyncio.run(srv.AUTOMATION_SCHEDULER.stop_background_loop(timeout=1.0))
            closed_steps.append("AUTOMATION_SCHEDULER")
        except Exception as exc:  # noqa: BLE001
            errors.append(("AUTOMATION_SCHEDULER", exc))

    for step_name, factory in (
        ("TASK_MANAGER", lambda: srv.TASK_MANAGER.close()),
        ("GATEWAY_ROUTER", lambda: srv.GATEWAY_ROUTER.close_all()),
    ):
        try:
            asyncio.run(factory())
            closed_steps.append(step_name)
        except Exception as exc:  # noqa: BLE001
            errors.append((step_name, exc))

    for step_name, fn in (
        ("PROCESS_RUNNER", lambda: srv.PROCESS_RUNNER.close()),
        ("EXEC_AUDIT", lambda: srv.EXEC_AUDIT.close()),
        ("REMOTE_MANAGER", lambda: srv.REMOTE_MANAGER.close()),
        ("EXTENSION_MANAGER", lambda: srv.EXTENSION_MANAGER.shutdown_all()),
        ("MANAGED_SERVERS", lambda: srv.MANAGED_SERVERS.close()),
        ("LOGGING_MGR", lambda: srv._LOGGING_MGR.shutdown(timeout=1.0)),
    ):
        try:
            fn()
            closed_steps.append(step_name)
        except Exception as exc:  # noqa: BLE001
            errors.append((step_name, exc))

    if _logging_manager_mod._GLOBAL_MANAGER is getattr(srv, "_LOGGING_MGR", None):
        _logging_manager_mod._GLOBAL_MANAGER = None

    snapshot: _LoggingSnapshot | None = getattr(srv, "_ISOLATED_LOGGING_SNAPSHOT", None)
    redact_filter = getattr(srv, "_REDACT_FILTER", None)
    backend_handler = getattr(srv, "_BACKEND_LOG_HANDLER", None)
    audit_log_resolved = _safe_resolve(getattr(srv, "AUDIT_LOG", None))
    audit_fh_on_root = any(
        isinstance(h, logging.FileHandler)
        and audit_log_resolved is not None
        and _safe_resolve(getattr(h, "baseFilename", "")) == audit_log_resolved
        for h in logging.getLogger("").handlers
    )

    closed_handler_ids: set[int] = set()
    removed_filters = 0
    for name, lgr in _all_target_loggers().items():
        if redact_filter is not None and redact_filter in lgr.filters:
            lgr.removeFilter(redact_filter)
            removed_filters += 1
        for handler in list(lgr.handlers):
            if redact_filter is not None and redact_filter in handler.filters:
                handler.removeFilter(redact_filter)
                removed_filters += 1
            if _is_server_owned_handler(
                handler,
                logger_name=name,
                snapshot=snapshot,
                backend_handler=backend_handler,
                redact_filter=redact_filter,
                audit_log_resolved=audit_log_resolved,
                audit_fh_on_root=audit_fh_on_root,
            ):
                lgr.removeHandler(handler)
                hid = id(handler)
                if hid not in closed_handler_ids:
                    closed_handler_ids.add(hid)
                    try:
                        handler.close()
                    except Exception as exc:  # noqa: BLE001
                        errors.append((f"handler:{type(handler).__name__}", exc))

    sys.modules.pop("backend.server", None)
    import backend

    if hasattr(backend, "server"):
        delattr(backend, "server")

    result = ServerCleanupResult(
        closed_steps=tuple(closed_steps),
        closed_handlers=len(closed_handler_ids),
        removed_filters=removed_filters,
        errors=tuple(errors),
    )
    if raise_on_error and not result.ok:
        raise ServerCleanupError(result) from result.errors[0][1]
    return result


def assert_server_isolated(srv, root: Path) -> None:
    """Assert that every backend.server path, store, runtime service and env var resolves inside ``root``."""
    root_resolved = Path(root).resolve()

    if getattr(srv, "_SERVER_SECRET_STORE", None) is None:
        raise AssertionError("_SERVER_SECRET_STORE must be initialized inside isolated root")
    if getattr(srv.SECURITY_AUDIT, "desktop_audit_path", None) is None:
        raise AssertionError("SECURITY_AUDIT.desktop_audit_path must be initialized")
    if getattr(srv.SECURITY_AUDIT, "execution_audit_path", None) is None:
        raise AssertionError("SECURITY_AUDIT.execution_audit_path must be initialized")
    if getattr(srv.WORKSPACE_STORE, "secret_store", None) is None:
        raise AssertionError("WORKSPACE_STORE.secret_store must be initialized")
    if getattr(srv.MANAGED_SERVERS.store, "secret_store", None) is None:
        raise AssertionError("MANAGED_SERVERS.store.secret_store must be initialized")
    if getattr(srv.GATEWAY_STORE, "secrets", None) is None:
        raise AssertionError("GATEWAY_STORE.secrets must be initialized")
    if bool(getattr(srv, "OAUTH_ENABLED", False)) and (
        getattr(srv, "oauth_provider", None) is None or getattr(srv.oauth_provider, "store", None) is None
    ):
        raise AssertionError("oauth_provider.store must be initialized when OAUTH_ENABLED=True")

    sec_svc = srv._SecurityAdminController()._service()
    for field_name in ("workspaces_path", "servers_path", "devices_path", "extensions_dir", "gateway_path"):
        if getattr(sec_svc, field_name, None) is None:
            raise AssertionError(f"SecurityCenterService.{field_name} must not be None")

    checked: dict[str, Path] = {
        "AUDIT_LOG": Path(srv.AUDIT_LOG),
        "EXEC_AUDIT": Path(srv.EXEC_AUDIT.path),
        "SECURITY_AUDIT": Path(srv.SECURITY_AUDIT.path),
        "SECURITY_AUDIT.execution_audit_path": Path(srv.SECURITY_AUDIT.execution_audit_path),
        "SECURITY_AUDIT.desktop_audit_path": Path(srv.SECURITY_AUDIT.desktop_audit_path),
        "LOGGING_MGR": Path(srv._LOGGING_MGR.base_dir),
        "LOGGING_MGR.archive_dir": Path(srv._LOGGING_MGR.archive_dir),
        "WORKSPACE_DIR": Path(srv.WORKSPACE_DIR),
        "WORKSPACE_STORE": Path(srv.WORKSPACE_STORE.path),
        "WORKSPACE_STORE.secret_store": Path(srv.WORKSPACE_STORE.secret_store.vault_dir),
        "WORKSPACE_HISTORY.history_dir": Path(srv.WORKSPACE_HISTORY.history_dir),
        "WORKSPACE_MANAGER.artifacts_dir": Path(srv.WORKSPACE_MANAGER.artifacts_dir),
        "TASK_STORE": Path(srv.TASK_STORE.path),
        "TASK_MANAGER.artifacts_dir": Path(srv.TASK_MANAGER.artifacts_dir),
        "SPOOL": Path(srv.PROCESS_RUNNER.spool.spool_dir),
        "TASK_MANAGER.spool": Path(srv.TASK_MANAGER.spool.spool_dir),
        "_SERVERS_DEFAULT_PATH": Path(srv._SERVERS_DEFAULT_PATH),
        "MANAGED_SERVERS": Path(srv.MANAGED_SERVERS.path),
        "MANAGED_SERVERS.store": Path(srv.MANAGED_SERVERS.store.path),
        "MANAGED_SERVERS.secret_store": Path(srv.MANAGED_SERVERS.store.secret_store.vault_dir),
        "EXTENSION_STORE": Path(srv.EXTENSION_STORE.base_dir),
        "GATEWAY_STORE": Path(srv.GATEWAY_STORE.path),
        "GATEWAY_STORE.secrets": Path(srv.GATEWAY_STORE.secrets.vault_dir),
        "DESKTOP_POLICY_STORE": Path(srv.DESKTOP_POLICY_STORE.path),
        "REMOTE_STORE": Path(srv.REMOTE_STORE.path),
        "REMOTE_STORE.managed_known_hosts_path": Path(srv.REMOTE_STORE.managed_known_hosts_path),
        "AUTOMATION_DIR": Path(srv.AUTOMATION_DIR),
        "AUTOMATION_SCHEDULER.base_dir": Path(srv.AUTOMATION_SCHEDULER.base_dir),
        "SECRET_STORE": Path(srv._SERVER_SECRET_STORE.vault_dir),
        "default_store_path": Path(srv.default_store_path()),
        "SecurityCenter.oauth_store_path": Path(sec_svc.oauth_store_path),
        "SecurityCenter.desktop_policy_path": Path(sec_svc.desktop_policy_path),
        "SecurityCenter.workspaces_path": Path(sec_svc.workspaces_path),
        "SecurityCenter.servers_path": Path(sec_svc.servers_path),
        "SecurityCenter.devices_path": Path(sec_svc.devices_path),
        "SecurityCenter.extensions_dir": Path(sec_svc.extensions_dir),
        "SecurityCenter.gateway_path": Path(sec_svc.gateway_path),
    }
    if bool(getattr(srv, "OAUTH_ENABLED", False)):
        checked["OAUTH_STORE"] = Path(srv.oauth_provider.store.path)

    for env_key in _ENV_PATH_KEYS:
        raw_val = os.environ.get(env_key, "")
        if not raw_val:
            raise AssertionError(f"Environment variable {env_key} must be set inside isolated_server")
        checked[f"env:{env_key}"] = Path(raw_val)

    for label, target in checked.items():
        resolved = target.resolve()
        if not resolved.is_relative_to(root_resolved):
            raise AssertionError(f"{label} escaped test root {root_resolved}: {resolved}")


@contextmanager
def isolated_server(root: Path, **extra: str):
    previous_cwd = Path.cwd()
    root = Path(root).resolve()
    root.mkdir(parents=True, exist_ok=True)
    snapshot = _capture_logging_snapshot()
    root_logger = logging.getLogger()
    body_exc: BaseException | None = None
    srv = None
    closed_steps: tuple[str, ...] = ()
    closed_handlers = 0
    removed_filters = 0
    cleanup_errors: list[tuple[str, BaseException]] = []

    try:
        _logging_manager_mod._GLOBAL_MANAGER = None
        root_logger.handlers = []
        with patch.dict(os.environ, isolated_env(root, **extra), clear=True):
            os.chdir(root)
            try:
                # Import once: reloading a freshly imported module leaks its first set of managers.
                sys.modules.pop("backend.server", None)
                srv = importlib.import_module("backend.server")
                srv._ISOLATED_LOGGING_SNAPSHOT = snapshot  # type: ignore[attr-defined]
                assert_server_isolated(srv, root)
                yield srv
            except BaseException as exc:
                body_exc = exc
                raise
            finally:
                redact_filter = getattr(srv, "_REDACT_FILTER", None) if srv is not None else None
                if srv is not None:
                    res = close_server(srv, raise_on_error=False)
                    closed_steps = res.closed_steps
                    closed_handlers = res.closed_handlers
                    removed_filters = res.removed_filters
                    cleanup_errors.extend(res.errors)
                extra_closed, extra_filters, restore_errors = _restore_logging_snapshot(
                    snapshot, redact_filter=redact_filter
                )
                closed_handlers += extra_closed
                removed_filters += extra_filters
                cleanup_errors.extend(restore_errors)
                os.chdir(previous_cwd)
    finally:
        # Ensure logging hooks & global manager are restored even if isolated_env() itself raised.
        if _logging_manager_mod._GLOBAL_MANAGER is not snapshot.prev_global_logging_mgr:
            _restore_logging_snapshot(snapshot)
        if cleanup_errors:
            cleanup_err = ServerCleanupError(
                ServerCleanupResult(
                    closed_steps=closed_steps,
                    closed_handlers=closed_handlers,
                    removed_filters=removed_filters,
                    errors=tuple(cleanup_errors),
                )
            )
            if body_exc is not None:
                body_exc.add_note(str(cleanup_err))
            else:
                raise cleanup_err from cleanup_errors[0][1]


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
