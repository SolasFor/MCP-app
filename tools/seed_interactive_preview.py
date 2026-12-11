"""Seed isolated interactive preview data into build/interactive_preview/appdata without touching real APPDATA."""
# ruff: noqa: E402
from __future__ import annotations

import argparse
import json
import os
import re
import secrets
import shutil
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

PREVIEW_BASE = ROOT / "build" / "interactive_preview"
PREVIEW_APPDATA = PREVIEW_BASE / "appdata"
PREVIEW_DEMO_WS = PREVIEW_BASE / "demo-workspace"
PREVIEW_NOTES_WS = PREVIEW_BASE / "demo-notes-workspace"
EXPECTED_ACP_CONNECTOR_SHA256 = "bb4157466af471e6615e1d9a1a62e3904e85f8f947a355cd996d5b328516d35f"
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")

os.environ["APPDATA"] = str(PREVIEW_APPDATA)

from app.config import PROVIDER_LOCAL, Settings
from app.core import token_store
from app.core.logging_manager import LogConfig, configure_logging
from app.core.redaction import SecretRedactor
from app.core.secret_store import SecretStore
from app.paths import user_data_dir
from backend.extensions.manager import ExtensionManager
from backend.extensions.packaging import file_sha256
from backend.extensions.store import ExtensionStore
from backend.oauth_execution import ExecutionApprovals
from backend.oauth_store import OAuthClientInformationFull, OAuthStore
from backend.workspaces.models import WorkspaceProfile
from backend.workspaces.store import WorkspaceStore

ACP_ZIP = Path(r"D:\Coding\ACP Connector\dist\acp_connector-0.3.0-dev.zip")


def _ensure_demo_workspaces() -> None:
    files = {
        PREVIEW_DEMO_WS / "README.md": "# Preview Sandbox Project\nIsolated workspace for preview.\n",
        PREVIEW_DEMO_WS / "src" / "app.py": "def ping() -> str:\n    return 'pong'\n",
        PREVIEW_NOTES_WS / "README.md": "# Preview Notes\nUnapproved for ACP by default.\n",
    }
    for p, content in files.items():
        if not p.exists():
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(content, encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description="Seed isolated interactive preview data.")
    parser.add_argument("--reset", action="store_true", help="Reset build/interactive_preview before seeding.")
    parser.add_argument("--acp-sha256", default=EXPECTED_ACP_CONNECTOR_SHA256)
    args = parser.parse_args()

    expected_sha = str(args.acp_sha256 or "").strip().lower()
    if not _SHA256_RE.fullmatch(expected_sha):
        raise ValueError(f"Invalid --acp-sha256: {args.acp_sha256!r}")

    if args.reset and PREVIEW_BASE.exists():
        shutil.rmtree(PREVIEW_BASE, ignore_errors=True)

    PREVIEW_APPDATA.mkdir(parents=True, exist_ok=True)
    _ensure_demo_workspaces()
    data_root = user_data_dir()
    if PREVIEW_APPDATA.resolve() not in data_root.resolve().parents:
        raise RuntimeError(f"Refusing non-isolated preview data dir: {data_root}")

    marker = data_root / ".seeded-r09.json"
    is_fresh = args.reset or not marker.is_file()

    lm = configure_logging(
        base_dir=data_root / "logs",
        config=LogConfig(enabled=True, level="INFO"),
        data_root=data_root,
    )
    ext_mgr: ExtensionManager | None = None
    try:
        if is_fresh:
            settings = Settings(
                server_host="127.0.0.1",
                server_port=18765,
                metrics_port=28765,
                active_provider=PROVIDER_LOCAL,
                public_url="http://127.0.0.1:18765",
                default_access_profile="allowlist",
                activity_chart_range="15m",
                language="ru",
                theme_mode="dark",
                start_services_on_launch=False,
            )
            settings.save()
        if not token_store.load():
            token_store.save(token_store.generate())

        if is_fresh:
            oauth_db = data_root / "oauth" / "connections.sqlite3"
            oauth_db.parent.mkdir(parents=True, exist_ok=True)
            store = OAuthStore(oauth_db, "http://127.0.0.1:18765", "http://127.0.0.1:18765/mcp")
            approvals = ExecutionApprovals(store, default_profile="allowlist")

            for cid, name, redir, approved in (
                ("cid-chatgpt-preview", "ChatGPT", "https://chatgpt.com/connector/oauth/preview", True),
                ("cid-claude-preview", "Claude Desktop", "http://127.0.0.1:41902/callback", True),
                ("cid-cursor-preview", "Cursor IDE", "http://127.0.0.1:49105/callback", False),
            ):
                store.save_client(
                    OAuthClientInformationFull(
                        client_id=cid,
                        client_name=name,
                        redirect_uris=[redir],
                        token_endpoint_auth_method="none",
                    )
                )
                if approved:
                    store.mark_approved(cid)

            approvals.set_client_profile("cid-chatgpt-preview", "allowlist")
            approvals.set_client_allowlist(
                "cid-chatgpt-preview",
                windows="ls\npwd\ndir\necho\nwhoami",
                hosts="server.local\nlab.souron.space",
                ssh_commands="uptime\nhostname",
            )
            approvals.set_client_tool_policy("cid-chatgpt-preview", denied_tools=["git_commit"])

            ws_dir = data_root / "workspaces"
            ws_store = WorkspaceStore(
                ws_dir / "workspaces.json",
                secret_store=SecretStore(ws_dir / "secrets"),
            )
            ws_store.upsert_workspace(
                WorkspaceProfile(
                    workspace_id="preview_demo_ws",
                    name="Preview Sandbox Project",
                    root_path=str(PREVIEW_DEMO_WS),
                    language="python",
                    commands={"test": "python -m unittest"},
                )
            )
            ws_store.upsert_workspace(
                WorkspaceProfile(
                    workspace_id="preview_notes_ws",
                    name="Preview Notes (Unapproved)",
                    root_path=str(PREVIEW_NOTES_WS),
                    language="markdown",
                )
            )

        ext_store = ExtensionStore(
            data_root / "extensions",
            secret_store=SecretStore(data_root / "secrets"),
        )
        ext_mgr = ExtensionManager(
            ext_store,
            catalog_dir=ROOT / "extensions_official",
            redactor=SecretRedactor(),
        )
        installed_ids = {item["id"] for item in ext_mgr.list_extensions()}
        if is_fresh:
            for official_id in ("system_monitor", "docker_manager", "browser_automation"):
                if official_id not in installed_ids:
                    ext_mgr.install_official(official_id, enable_after_install=True)
        if ACP_ZIP.is_file():
            actual_sha = file_sha256(ACP_ZIP).lower()
            if not secrets.compare_digest(actual_sha, expected_sha):
                raise RuntimeError(
                    f"ACP Connector ZIP SHA-256 mismatch (expected={expected_sha}, actual={actual_sha})"
                )
            cur_ext = ext_store.get("acp_connector")
            if cur_ext is None:
                ext_mgr.install_zip(
                    ACP_ZIP,
                    expected_sha256=actual_sha,
                    owner_confirmed=True,
                    enable_after_install=True,
                )
            elif getattr(cur_ext, "package_sha256", "") != actual_sha:
                ext_mgr.uninstall("acp_connector")
                ext_mgr.install_zip(
                    ACP_ZIP,
                    expected_sha256=actual_sha,
                    owner_confirmed=True,
                    enable_after_install=True,
                )

        if is_fresh:
            marker.write_text(
                json.dumps({"version": 1, "stage": "R09.1", "seeded_at": time.time(), "acp_sha256": expected_sha}),
                encoding="utf-8",
            )

        time.sleep(0.05)
        print(f"PREVIEW_APPDATA={data_root}")
        print("PREVIEW_PORT=18765")
        print(f"INSTALLED_EXTENSIONS={sorted(item['id'] for item in ext_mgr.list_extensions())}")
        return 0
    finally:
        if ext_mgr is not None:
            ext_mgr.shutdown_all()
        lm.shutdown(timeout=2.0)


if __name__ == "__main__":
    raise SystemExit(main())
