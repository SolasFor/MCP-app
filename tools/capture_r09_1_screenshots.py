"""Capture native Windows PyQt6 screenshots for Stage R09.1 (ACP Execution Modes & Delegated Dev)."""

from __future__ import annotations

import hashlib
import json
import os
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
ACP_ROOT = Path(r"D:\Coding\ACP Connector")
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

if os.environ.get("QT_QPA_PLATFORM", "").lower() == "offscreen":
    os.environ.pop("QT_QPA_PLATFORM", None)

from PyQt6.QtCore import QEventLoop  # noqa: E402
from PyQt6.QtWidgets import QApplication  # noqa: E402

from app.config import Settings  # noqa: E402
from app.core.logging_manager import LogConfig, configure_logging  # noqa: E402
from app.core.service_manager import ServiceManager  # noqa: E402
from app.ui import theme  # noqa: E402
from app.ui.components.extension_ui_renderer import (  # noqa: E402
    ExtensionDeclarativeDialog,
    ExtensionUiRenderer,
)
from app.ui.i18n import LANG_RU, i18n  # noqa: E402
from app.ui.main_window import MainWindow  # noqa: E402
from backend.extensions.sdk import ExtensionApp, OwnerUiContext  # noqa: E402
from backend.oauth_execution import ExecutionApprovals  # noqa: E402
from backend.oauth_store import OAuthClientInformationFull, OAuthStore  # noqa: E402
from backend.workspaces.models import WorkspaceProfile  # noqa: E402

OUT_DIR = ROOT / "docs" / "screenshots" / "r09_1"
ACP_ZIP = ACP_ROOT / "dist" / "acp_connector-0.3.0-dev.zip"


def _pump(app: QApplication, ms: int = 120) -> None:
    deadline = time.monotonic() + (ms / 1000.0)
    while time.monotonic() < deadline:
        app.processEvents(QEventLoop.ProcessEventsFlag.AllEvents, 20)
        time.sleep(0.015)


def _save_widget(widget, path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    pix = widget.grab()
    pix.save(str(path), "PNG")


def _dismiss_toasts(win: MainWindow, app: QApplication) -> None:
    tm = getattr(win, "toast_manager", None) or getattr(win, "toasts", None)
    clear_fn = getattr(tm, "clear_all", None) if tm is not None else None
    if callable(clear_fn):
        clear_fn()
    else:
        for attr in ("_active", "_popups", "_toasts"):
            items = getattr(tm, attr, None) if tm is not None else None
            if isinstance(items, (list, dict)):
                seq = items.values() if isinstance(items, dict) else items
                for p in list(seq):
                    if hasattr(p, "close"):
                        p.close()
    _pump(app, 60)


class _ShotLoopbackHandler(BaseHTTPRequestHandler):
    def log_message(self, *_args: object) -> None:
        return

    def do_POST(self) -> None:
        if self.path != "/v1/chat/completions":
            self.send_error(404)
            return
        size = int(self.headers.get("Content-Length", "0"))
        body = json.loads(self.rfile.read(size)) if size > 0 else {}
        tools = [t.get("function", {}).get("name", "") for t in body.get("tools", []) if isinstance(t, dict)]
        messages = body.get("messages", [])
        tool_msgs = [m for m in messages if m.get("role") == "tool"]

        def _sse(delta: dict, finish: str | None) -> None:
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.end_headers()
            for c, fr in ((delta, None), ({}, finish)):
                chunk = {
                    "id": "chatcmpl-shot",
                    "object": "chat.completion.chunk",
                    "created": 1,
                    "model": "acp-fixture/text",
                    "choices": [{"index": 0, "delta": c, "finish_reason": fr}],
                }
                self.wfile.write(("data: " + json.dumps(chunk) + "\n\n").encode("utf-8"))
            self.wfile.write(b"data: [DONE]\n\n")
            self.wfile.flush()

        if body.get("stream") and tools:
            edit_tool = next((n for n in tools if n.endswith("_workspace_edit_file")), "")
            if len(tool_msgs) == 0 and edit_tool:
                _sse(
                    {
                        "role": "assistant",
                        "tool_calls": [
                            {
                                "index": 0,
                                "id": "call_edit",
                                "type": "function",
                                "function": {
                                    "name": edit_tool,
                                    "arguments": json.dumps(
                                        {
                                            "path": "calc.py",
                                            "target": "return a - b",
                                            "replacement": "return a + b",
                                        }
                                    ),
                                },
                            }
                        ],
                    },
                    "tool_calls",
                )
                return
        if not body.get("stream"):
            data = json.dumps(
                {
                    "id": "chatcmpl-shot",
                    "object": "chat.completion",
                    "created": 1,
                    "model": "acp-fixture/text",
                    "choices": [
                        {
                            "index": 0,
                            "message": {"role": "assistant", "content": "calc_fix"},
                            "finish_reason": "stop",
                        }
                    ],
                }
            ).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
            return
        _sse(
            {
                "role": "assistant",
                "content": "Исправил add(a, b) в calc.py через файловые инструменты WorkspaceToolBroker (Controlled Workspace: files-only, без запуска команд).",
            },
            "stop",
        )


class _ShotLoopbackServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self) -> None:
        super().__init__(("127.0.0.1", 0), _ShotLoopbackHandler)


def _seed_clients(oauth_path: Path, approvals: ExecutionApprovals) -> None:
    store = OAuthStore(oauth_path, "https://mcp.souron.space", "https://mcp.souron.space/mcp")
    store.save_client(
        OAuthClientInformationFull(
            client_id="cid-chatgpt-r091",
            client_name="ChatGPT",
            redirect_uris=["https://chatgpt.com/aip/callback"],
        )
    )
    store.save_client(
        OAuthClientInformationFull(
            client_id="cid-trusted-dev",
            client_name="Trusted Dev Client",
            redirect_uris=["http://127.0.0.1:43120/callback"],
        )
    )
    store.mark_approved("cid-chatgpt-r091")
    store.mark_approved("cid-trusted-dev")
    approvals.set_client_profile("cid-chatgpt-r091", "allowlist")
    approvals.set_client_profile("cid-trusted-dev", "full")


def _capture_modal(
    win: MainWindow,
    app: QApplication,
    mgr,
    action_id: str,
    payload: dict,
    out_path: Path,
) -> None:
    res = mgr.invoke_ui_action("acp_connector", "acp_hub", action_id, payload, locale="ru", theme_mode="dark")
    spec = res.get("dialog")
    if not isinstance(spec, dict):
        raise RuntimeError(f"Action {action_id!r} missing dialog: {res!r}")

    def _invoker(child_action: str, child_payload: dict, confirmed: bool) -> dict:
        return mgr.invoke_ui_action(
            "acp_connector",
            "acp_hub",
            child_action,
            child_payload,
            locale="ru",
            theme_mode="dark",
            confirmed=confirmed,
        )

    dlg = ExtensionDeclarativeDialog(spec, action_invoker=_invoker, parent=win)
    dlg.resize(740, 700)
    dlg.show()
    _pump(app, 220)
    _save_widget(dlg, out_path)
    dlg.close()
    _pump(app, 60)


def _capture_real_broker_hub_and_tech(win: MainWindow, app: QApplication, root: Path) -> None:
    """Drive a real opencode.exe Controlled Workspace session and render its hub & broker tech modal."""
    if str(ACP_ROOT) not in sys.path:
        sys.path.insert(0, str(ACP_ROOT))

    import acp_connector.opencode as oc_mod  # noqa: E402
    from acp_connector.policy import (  # noqa: E402
        approve_project_root,
        pin_provider_binary,
        set_opencode_profile_mode,
        set_owner_extended_authorization,
        update_interaction_settings,
        update_owner_gates,
    )
    from acp_connector.registry import Registry  # noqa: E402
    from acp_connector.ui import OWNER_UI_SCOPE, register_acp_ui  # noqa: E402

    oc_bin = oc_mod.default_binary()
    if oc_bin is None:
        raise RuntimeError("OpenCode CLI required for R09.1 broker screenshot capture")

    ws = root / "calc_app_demo"
    ws.mkdir()
    (ws / "calc.py").write_text("def add(a: int, b: int) -> int:\n    return a - b\n", encoding="utf-8")
    (ws / "test_calc.py").write_text(
        "import unittest\nfrom calc import add\n\n"
        "class T(unittest.TestCase):\n"
        "    def test_add(self): self.assertEqual(add(2, 3), 5)\n",
        encoding="utf-8",
    )
    ext_data = root / "broker_shot_data"
    ext_data.mkdir()

    set_opencode_profile_mode(
        ext_data,
        "existing",
        allowed_providers=["acp-fixture"],
        allowed_models=["acp-fixture/text"],
        default_model="acp-fixture/text",
        auth_mode="existing_profile",
    )
    approve_project_root(ext_data, "calc_app", str(ws), max_mode="controlled_workspace")
    approve_project_root(ext_data, "docs_plan", str(root), max_mode="plan_only")
    set_owner_extended_authorization(ext_data, confirmed=True, clients=["cid-trusted-dev"])
    update_owner_gates(
        ext_data,
        live_enabled=True,
        opencode_enabled=True,
        live_min_profile="allowlist",
        execution_mode="controlled_workspace",
        max_execution_mode="owner_extended",
    )
    update_interaction_settings(
        ext_data,
        default_provider="auto",
        default_model="acp-fixture/text",
        default_execution_mode="controlled_workspace",
        max_execution_mode="owner_extended",
        allow_client_mode_selection=True,
        reuse_client_sessions=True,
        owner_extended_clients=["cid-trusted-dev"],
    )
    pin_provider_binary(ext_data, "opencode")

    srv = _ShotLoopbackServer()
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    reg = Registry(ext_data, ACP_ROOT / "acp_connector" / "mock_agent.py")
    ext_app = ExtensionApp("acp_connector", "0.3.0-dev", api_version="1.5")
    ext_app.data_dir = ext_data
    register_acp_ui(ext_app, lambda: reg, lambda: ext_data, None)
    ui_ctx = OwnerUiContext(
        origin="local_owner_ui",
        locale="ru",
        theme="dark",
        page_id="acp_hub",
        owner_scope=OWNER_UI_SCOPE,
    )

    def _fake_launch(data_dir, project_id, session_key, *, secret_getter=None, execution_mode="", broker_name=""):
        del project_id
        cfg = oc_mod.restricted_config(
            "acp-fixture/text", execution_mode=execution_mode or "plan_only", broker_name=broker_name
        )
        cfg["providers"] = {
            "acp-fixture": {
                "name": "ACP fixture",
                "package": "@opencode/ai/providers/openai-compatible",
                "env": ["ACP_FIXTURE_KEY"],
                "settings": {"baseURL": f"http://127.0.0.1:{srv.server_port}/v1"},
                "models": {"text": {"name": "ACP fixture text", "tool_call": True}},
            }
        }
        sb = data_dir / "shot-sb"
        sb.mkdir(parents=True, exist_ok=True)
        env = oc_mod.isolated_environment(sb)
        env["ACP_FIXTURE_KEY"] = "loopback-fixture-key"
        env["OPENCODE_DISABLE_PROJECT_CONFIG"] = "true"
        env["OPENCODE_DISABLE_CLAUDE_CODE"] = "true"
        env["OPENCODE_DISABLE_DEFAULT_PLUGINS"] = "true"
        env["OPENCODE_CONFIG_CONTENT"] = json.dumps(cfg, ensure_ascii=False)
        return (
            [str(oc_bin), "acp"],
            str(ws),
            env,
            frozenset({"acp-fixture/text"}),
            "acp-fixture/text",
            None,
            {"profile_mode": "existing", "eff_config_sha256": hashlib.sha256(b"shot").hexdigest()},
        )

    def _ready_summary(data_dir, cfg, *, secret_getter=None):
        del data_dir, secret_getter
        max_m = str(cfg.get("max_execution_mode") or "plan_only")
        sup = ["plan_only", "controlled_workspace"]
        if max_m == "owner_extended" and cfg.get("owner_extended_confirmed") is True:
            sup.append("owner_extended")
        return {
            "detected": True,
            "version": "2.4.3",
            "pinned": True,
            "policy_enabled": True,
            "enabled": True,
            "remote_execution_allowed": True,
            "status": "ready",
            "profile_mode": "existing",
            "provider": "acp-fixture",
            "allowed_providers": ["acp-fixture"],
            "allowed_models": ["acp-fixture/text"],
            "available_models": ["acp-fixture/text"],
            "default_model": "acp-fixture/text",
            "auth_mode": "existing_profile",
            "auth_configured": True,
            "auth_providers": ["acp-fixture"],
            "effective_policy_enforced": True,
            "policy_restrictions": [max_m, "broker_only"],
            "block_reasons": [],
            "blocked_mcp_servers_count": 0,
            "native_action_policy": "broker_only",
            "execution_mode": cfg.get("execution_mode", "controlled_workspace"),
            "supported_modes": sup,
            "max_execution_mode": max_m,
        }

    try:
        with (
            patch("acp_connector.registry.opencode_live_launch_with_meta", side_effect=_fake_launch),
            patch("acp_connector.policy.opencode_status_summary", side_effect=_ready_summary),
            patch("acp_connector.ui.opencode_status_summary", side_effect=_ready_summary),
        ):
            created = reg.create(
                "opencode",
                "calc_app",
                owner_scope=OWNER_UI_SCOPE,
                caller_profile="full",
                is_owner_ui=True,
                model="acp-fixture/text",
                execution_mode="controlled_workspace",
                title="Fix calc.add (Controlled)",
                caller_label="Локальный владелец",
                retain_turns=True,
            )
            sid = created["session_id"]
            deadline = time.monotonic() + 20.0
            while time.monotonic() < deadline:
                if reg.info(sid, owner_scope=OWNER_UI_SCOPE)["state"] == "ready":
                    break
                time.sleep(0.1)

            dispatch_fn = ext_app._ui_actions["dispatch_owner_task"][0]
            # Wait for the files-only edit turn to finish via direct session submit on active owner session
            t1 = reg.submit(
                sid,
                "Исправь add(a, b) в calc.py через файловые инструменты WorkspaceToolBroker.",
                owner_scope=OWNER_UI_SCOPE,
                caller_profile="full",
            )
            _ = dispatch_fn
            deadline = time.monotonic() + 25.0
            while time.monotonic() < deadline:
                st = reg.get(sid, owner_scope=OWNER_UI_SCOPE, caller_profile="full").status(t1["task_id"])
                if st["state"] in ("completed", "failed", "cancelled", "terminated"):
                    break
                time.sleep(0.1)
            # Mark selected session active inside UI state
            ext_app._ui_actions["select_session"][0](ui_ctx, {"session_id": sid})

            win.show_page("ext:acp_connector:acp_hub")
            _dismiss_toasts(win, app)
            _pump(app, 300)
            hub_spec = ext_app._ui_pages["acp_hub"](ui_ctx, {})
            host_page = win._ext_host_pages["ext:acp_connector:acp_hub"]
            host_page._generation += 1
            if isinstance(getattr(host_page, "renderer", None), ExtensionUiRenderer):
                host_page.renderer.render_tree(hub_spec)
            _pump(app, 180)
            _save_widget(win, OUT_DIR / "05_acp_hub_controlled_workspace_active.png")

            tech_res = ext_app._ui_actions["open_session_tech_modal"][0](ui_ctx, {"session_id": sid})
            dlg = ExtensionDeclarativeDialog(tech_res["dialog"], parent=win)
            dlg.resize(640, 680)
            dlg.show()
            _pump(app, 200)
            _save_widget(dlg, OUT_DIR / "06_acp_session_broker_tech_modal.png")
            dlg.close()
            _pump(app, 50)
            reg.close(sid, owner_scope=OWNER_UI_SCOPE)
    finally:
        reg.shutdown()
        srv.shutdown()
        srv.server_close()


def main() -> int:
    if not ACP_ZIP.is_file():
        raise SystemExit(f"Built ACP Connector ZIP not found: {ACP_ZIP}")

    OUT_DIR.mkdir(parents=True, exist_ok=True)
    app = QApplication.instance() or QApplication(sys.argv)

    tmp = tempfile.TemporaryDirectory(prefix="mcpapp-r091-shots-", ignore_cleanup_errors=True)
    root = Path(tmp.name)
    settings_path = root / "settings.json"
    oauth_path = root / "oauth" / "connections.sqlite3"
    logs_dir = root / "logs"

    lm = configure_logging(
        base_dir=logs_dir,
        config=LogConfig(enabled=True, level="INFO"),
        data_root=root,
    )

    patches = [
        patch("app.core.service_manager.user_data_dir", return_value=root),
        patch("app.paths.user_data_dir", return_value=root),
        patch("app.core.token_store.user_data_dir", return_value=root),
        patch("app.core.domain_state.user_data_dir", return_value=root),
        patch("app.ui.main_window.default_store_path", return_value=oauth_path),
        patch("app.ui.pages.extensions_page.user_data_dir", return_value=root),
        patch("app.ui.oauth_execution_dialogs.user_data_dir", return_value=root),
        patch("backend.oauth_store.default_store_path", return_value=oauth_path),
        patch.object(Settings, "path", return_value=settings_path),
        patch.object(MainWindow, "_oauth_store_path", return_value=oauth_path),
    ]
    for p in patches:
        p.start()

    win: MainWindow | None = None
    try:
        i18n.set_language(LANG_RU)
        settings = Settings(default_access_profile="allowlist", activity_chart_range="15m")
        theme.apply(app, theme.THEME_DARK)

        svc = ServiceManager(settings)
        win = MainWindow(svc, settings, tray_available=False)
        win.resize(1240, 780)
        win.show()
        _pump(app, 140)

        store = OAuthStore(oauth_path, "https://mcp.souron.space", "https://mcp.souron.space/mcp")
        approvals = ExecutionApprovals(store, default_profile="allowlist")
        _seed_clients(oauth_path, approvals)

        ext_mgr = win.extensions_page.manager
        prev = ext_mgr.inspect_zip(ACP_ZIP)
        ext_mgr.install_zip(
            ACP_ZIP,
            expected_sha256=prev.package_sha256,
            owner_confirmed=True,
            enable_after_install=True,
        )
        ext_mgr.set_client_access("acp_connector", ["cid-chatgpt-r091", "cid-trusted-dev"])

        ws_store = win.workspaces_page.store
        ws_store.upsert_workspace(
            WorkspaceProfile(
                workspace_id="ws-mcp-app",
                name="MCP App",
                root_path=str(ROOT),
                language="python",
                git_root=str(ROOT),
                commands={"test": "python -m unittest"},
            )
        )
        # Seed 3 projects with distinct mode ceilings + confirm owner_extended + configure settings
        ext_mgr.invoke_ui_action(
            "acp_connector",
            "acp_hub",
            "approve_project",
            {"project_id": "mcp_app", "project_path": str(ROOT), "project_mode": "controlled_workspace"},
            locale="ru",
            theme_mode="dark",
        )
        ext_mgr.invoke_ui_action(
            "acp_connector",
            "acp_hub",
            "approve_project",
            {"project_id": "acp_connector", "project_path": str(ACP_ROOT), "project_mode": "owner_extended"},
            locale="ru",
            theme_mode="dark",
        )
        ext_mgr.invoke_ui_action(
            "acp_connector",
            "acp_hub",
            "approve_project",
            {"project_id": "docs_review", "project_path": str(root), "project_mode": "plan_only"},
            locale="ru",
            theme_mode="dark",
        )
        ext_mgr.invoke_ui_action(
            "acp_connector",
            "acp_hub",
            "confirm_owner_extended",
            {},
            locale="ru",
            theme_mode="dark",
            confirmed=True,
        )
        ext_mgr.invoke_ui_action(
            "acp_connector",
            "acp_hub",
            "pin_opencode",
            {},
            locale="ru",
            theme_mode="dark",
        )
        ext_mgr.invoke_ui_action(
            "acp_connector",
            "acp_hub",
            "save_interaction_settings",
            {
                "live_enabled": True,
                "opencode_enabled": True,
                "live_min_profile": "allowlist",
                "default_provider": "auto",
                "default_execution_mode": "controlled_workspace",
                "max_execution_mode": "owner_extended",
                "allow_client_mode_selection": True,
                "reuse_client_sessions": True,
                "confirm_sensitive_actions": True,
                "observe_remote_metadata": "redacted",
                "owner_extended_clients": "cid-trusted-dev",
            },
            locale="ru",
            theme_mode="dark",
        )

        win.extensions_page.refresh_all()
        win.sync_extension_pages()
        _pump(app, 240)

        # 01. Settings modal (Execution Modes + Owner Extended + Matrix)
        _capture_modal(win, app, ext_mgr, "open_settings_modal", {}, OUT_DIR / "01_acp_settings_modes_modal.png")

        # 02. Inline Settings -> ACP Connector page
        win.show_page("settings")
        win.settings_page.show_category("ext:acp_connector:acp_settings")
        _dismiss_toasts(win, app)
        _pump(app, 240)
        _save_widget(win, OUT_DIR / "02_acp_settings_inline_page.png")

        # 03. Capabilities 9-row Matrix modal
        _capture_modal(
            win,
            app,
            ext_mgr,
            "open_capabilities_audit_modal",
            {},
            OUT_DIR / "03_acp_capabilities_matrix_modal.png",
        )

        # 04. Projects modal with per-project mode ceilings
        _capture_modal(
            win,
            app,
            ext_mgr,
            "open_projects_modal",
            {},
            OUT_DIR / "04_acp_projects_mode_ceilings_modal.png",
        )

        # 05 & 06. Real opencode.exe Controlled Workspace session & Broker tech modal
        _capture_real_broker_hub_and_tech(win, app, root)

        return 0
    finally:
        if win is not None:
            try:
                win.extensions_page.manager.shutdown_all()
            except Exception:  # noqa: BLE001
                pass
            win.allow_close()
            win.close()
            win.shutdown_subsystems()
            _pump(app, 80)
        try:
            lm.shutdown(timeout=2.0)
        except Exception:  # noqa: BLE001
            pass
        for p in reversed(patches):
            p.stop()
        tmp.cleanup()


if __name__ == "__main__":
    raise SystemExit(main())
