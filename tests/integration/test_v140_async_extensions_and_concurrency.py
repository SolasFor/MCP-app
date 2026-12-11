"""Integration, concurrency, performance & security regression suite for v1.4.0 Stages 2, 7 & 8:
- Async non-blocking enable/disable with immediate transitional states (Включение…/Запуск…/Отключение…/Остановка…)
- Error rollback without registry corruption or modal lockups
- UI responsiveness (Qt heartbeat p95 < 25 ms) under artificially slow extension workers
- All 6 parallel concurrency scenarios (Stage 2.7) without deadlock, lock inversion, or TOCTOU bypass
- Lazy inspector tab loading, stamp-invalidated metadata caching, and stale generation discard
- Preservation of extension permissions, pinned pages, OAuth clients/tokens, SDK 1.0-1.6 compatibility, and 800x540 RU/EN Dark/Light
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from mcp.shared.auth import OAuthClientInformationFull  # noqa: E402
from PyQt6.QtCore import QEventLoop, Qt, QTimer  # noqa: E402
from PyQt6.QtWidgets import QApplication  # noqa: E402

from app.config import PROVIDER_LOCAL, Settings  # noqa: E402
from app.core.redaction import SecretRedactor  # noqa: E402
from app.core.secret_store import SecretStore  # noqa: E402
from app.core.service_manager import ServiceManager  # noqa: E402
from app.ui import theme  # noqa: E402
from app.ui.i18n import LANG_EN, LANG_RU, i18n  # noqa: E402
from app.ui.main_window import MainWindow  # noqa: E402
from app.ui.pages.extensions_page import ExtensionsPage  # noqa: E402
from backend.extensions.packaging import (  # noqa: E402
    create_extension_zip,
    generate_signing_keypair,
)
from backend.oauth_store import OAuthStore, canonical_oauth_urls  # noqa: E402


def _make_test_ext_zip(
    base_dir: Path,
    *,
    ext_id: str,
    api_version: str = "1.6",
    startup_delay_s: float = 0.0,
    status_delay_s: float = 0.0,
    fail_on_start: bool = False,
    with_page: bool = False,
    priv_b64: str | None = None,
    key_id: str | None = None,
) -> Path:
    src = base_dir / f"src_{ext_id}"
    src.mkdir(parents=True, exist_ok=True)
    manifest: dict[str, object] = {
        "id": ext_id,
        "name": f"Ext {ext_id}",
        "version": "1.0.0",
        "api_version": api_version,
        "entrypoint": "main.py",
        "description": f"Test extension {ext_id}",
        "permissions": ["read_metrics", "git_write"],
        "tools": [
            {"name": "fast_ping", "description": "Read ping", "permission": "read_metrics", "read_only": True},
            {"name": "mut_op", "description": "Write op", "permission": "git_write", "read_only": False},
        ],
    }
    if with_page and api_version in ("1.4", "1.5", "1.6"):
        manifest["ui_pages"] = [
            {
                "id": "dashboard",
                "title": f"{ext_id} Hub",
                "title_ru": f"Панель {ext_id}",
                "title_en": f"{ext_id} Hub",
                "icon": "extensions",
                "pinnable": True,
                "show_in_navigation": True,
            }
        ]
    (src / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")

    crash_line = "raise SystemExit(2)\n" if fail_on_start else ""
    code = (
        "import time\n"
        f"if {startup_delay_s!r} > 0:\n"
        f"    time.sleep({startup_delay_s!r})\n"
        f"{crash_line}"
        "from backend.extensions.sdk import ExtensionApp\n"
        f"app = ExtensionApp({ext_id!r}, '1.0.0', api_version={api_version!r})\n"
        "@app.tool('fast_ping')\n"
        "def fast_ping():\n"
        "    return {'ok': True}\n"
        "@app.tool('mut_op')\n"
        "def mut_op():\n"
        "    return {'mutated': True}\n"
        "if hasattr(app, 'status_provider'):\n"
        "    @app.status_provider()\n"
        "    def _st(ctx=None):\n"
        f"        if {status_delay_s!r} > 0:\n"
        f"            time.sleep({status_delay_s!r})\n"
        "        return {'readiness': 'ready', 'summary': 'Worker healthy'}\n"
        "if hasattr(app, 'ui_page'):\n"
        "    @app.ui_page('dashboard')\n"
        "    def _pg(ctx=None, params=None):\n"
        "        return {'title': 'Hub', 'sections': []}\n"
        "if __name__ == '__main__':\n"
        "    raise SystemExit(app.run_stdio())\n"
    )
    (src / "main.py").write_text(code, encoding="utf-8")
    out_zip = base_dir / f"{ext_id}.zip"
    create_extension_zip(src, out_zip, private_key_b64=priv_b64, key_id=key_id)
    return out_zip


class AsyncExtensionsAndConcurrencyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)
        self.redactor = SecretRedactor()
        self.priv, self.pub = generate_signing_keypair()
        i18n.set_language(LANG_RU)
        theme.manager().set_mode(theme.THEME_DARK, self.app)

    def tearDown(self) -> None:
        i18n.set_language(LANG_RU)
        theme.manager().set_mode(theme.THEME_DARK, self.app)

    def test_async_enable_disable_responsiveness_under_slow_worker_and_error_rollback(self) -> None:
        page = ExtensionsPage(
            extensions_dir=self.root / "ext",
            secret_store=SecretStore(self.root / "secrets"),
            redactor=self.redactor,
        )
        self.addCleanup(page.shutdown)
        page.manager.store.add_trusted_key("k1", self.pub)

        slow_zip = _make_test_ext_zip(
            self.root,
            ext_id="slow_ext",
            startup_delay_s=0.30,
            status_delay_s=0.15,
            priv_b64=self.priv,
            key_id="k1",
        )
        bad_zip = _make_test_ext_zip(
            self.root,
            ext_id="crash_ext",
            fail_on_start=True,
            priv_b64=self.priv,
            key_id="k1",
        )
        page.manager.install_zip(slow_zip, enable_after_install=False)
        page.manager.install_zip(bad_zip, enable_after_install=False)
        page.refresh_all()

        toasts: list[str] = []
        errors: list[tuple[str, str]] = []
        page.toast_requested.connect(toasts.append)
        page.status_message.connect(lambda m, lvl: errors.append((m, lvl)))

        # Lazy loading check: selecting slow_ext on default Overview tab MUST NOT call describe_extension_status RPC!
        with patch.object(page.manager, "describe_extension_status", wraps=page.manager.describe_extension_status) as spy_st:
            page.select_extension("slow_ext")
            self.app.processEvents()
            self.assertEqual(spy_st.call_count, 0)

        # Measure Qt event-loop heartbeat p95 while enabling a 300ms-slow worker
        gaps_ms: list[float] = []
        hb_timer = QTimer()
        hb_timer.setTimerType(Qt.TimerType.PreciseTimer)
        hb_timer.setInterval(5)
        last_t = [time.perf_counter()]

        def _on_hb() -> None:
            now = time.perf_counter()
            gaps_ms.append(max(0.0, (now - last_t[0] - 0.005) * 1000.0))
            last_t[0] = now

        hb_timer.timeout.connect(_on_hb)
        hb_timer.start()
        try:
            t0 = time.perf_counter()
            page.toggle_selected()
            visual_ms = (time.perf_counter() - t0) * 1000.0
            self.assertLess(visual_ms, 100.0)

            # Immediate transitional visual feedback (never claims "Работает" prematurely!)
            slow_row = next(
                r for r in range(page.installed_table.rowCount())
                if page.installed_table.item(r, 0).text() == "slow_ext"
            )
            self.assertIn(page.installed_table.item(slow_row, 3).text(), ("Включение…", "Запуск…"))
            self.assertTrue(page.is_extension_busy("slow_ext"))
            # Second click while busy is ignored safely
            page.toggle_selected()

            loop = QEventLoop()
            poller = QTimer()
            poller.setTimerType(Qt.TimerType.PreciseTimer)
            poller.setInterval(3)
            poller.timeout.connect(lambda: loop.quit() if not page.has_pending_async_work() else None)
            poller.start()
            loop.exec()
            poller.stop()
        finally:
            hb_timer.stop()

        self.assertIn("Работает", page.installed_table.item(slow_row, 3).text())
        # No redundant success toast on toggle
        self.assertEqual(toasts, [])
        if gaps_ms:
            gaps_ms.sort()
            p95 = gaps_ms[min(len(gaps_ms) - 1, int(len(gaps_ms) * 0.95))]
            self.assertLess(p95, 25.0, msg=f"GUI heartbeat p95 exceeded 25ms: {p95:.2f}ms")

        # Failing extension toggle rolls back cleanly, emits concise error, and preserves registry integrity
        page.select_extension("crash_ext")
        page.toggle_selected()
        self.assertTrue(page.wait_for_pending_async(10.0))
        crash_row = next(
            r for r in range(page.installed_table.rowCount())
            if page.installed_table.item(r, 0).text() == "crash_ext"
        )
        self.assertNotIn("Работает", page.installed_table.item(crash_row, 3).text())
        self.assertEqual(len(errors), 1)
        self.assertEqual(errors[0][1], "error")
        self.assertIsNone(page.manager.store.last_load_error)

    def test_six_parallel_concurrency_scenarios_and_stale_generation_discard(self) -> None:
        page = ExtensionsPage(
            extensions_dir=self.root / "conc_ext",
            secret_store=SecretStore(self.root / "conc_secrets"),
            redactor=self.redactor,
        )
        page.manager.store.add_trusted_key("k2", self.pub)

        zip_a = _make_test_ext_zip(self.root, ext_id="ext_a", startup_delay_s=0.18, priv_b64=self.priv, key_id="k2")
        zip_b = _make_test_ext_zip(self.root, ext_id="ext_b", startup_delay_s=0.05, status_delay_s=0.22, priv_b64=self.priv, key_id="k2")
        zip_c = _make_test_ext_zip(self.root, ext_id="ext_c", api_version="1.0", priv_b64=self.priv, key_id="k2")

        page.manager.install_zip(zip_a, grant_permissions=("read_metrics", "git_write"), enable_after_install=False)
        page.manager.install_zip(zip_b, grant_permissions=("read_metrics", "git_write"), enable_after_install=True)
        page.manager.install_zip(zip_c, grant_permissions=("read_metrics", "git_write"), enable_after_install=True)
        page.refresh_all()

        # Scenario 1 & 2: Enable ext_a while concurrently disabling ext_b, AND call list_extensions() during worker startup!
        item_a = next(x for x in page._installed_cache if x["id"] == "ext_a")
        item_b = next(x for x in page._installed_cache if x["id"] == "ext_b")
        page._toggle_extension(item_a)
        page._toggle_extension(item_b)
        self.assertTrue(page.is_extension_busy("ext_a"))
        self.assertTrue(page.is_extension_busy("ext_b"))

        t_list0 = time.perf_counter()
        listed_during_spawn = page.manager.list_extensions()
        list_elapsed_ms = (time.perf_counter() - t_list0) * 1000.0
        self.assertEqual(len(listed_during_spawn), 3)
        self.assertLess(list_elapsed_ms, 60.0)

        self.assertTrue(page.wait_for_pending_async(12.0))
        self.assertTrue(page.manager.info("ext_a")["enabled"])
        self.assertFalse(page.manager.info("ext_b")["enabled"])

        # Scenario 3: Uninstall ext_b while describe_extension_status is concurrently running
        page.manager.enable("ext_b")
        status_errors: list[Exception] = []

        def _bg_status() -> None:
            try:
                page.manager.describe_extension_status("ext_b")
            except Exception as exc:  # noqa: BLE001
                status_errors.append(exc)

        th = threading.Thread(target=_bg_status)
        th.start()
        time.sleep(0.03)
        page.manager.uninstall("ext_b", keep_data=False)
        th.join(timeout=5.0)
        self.assertFalse(th.is_alive())
        self.assertNotIn("ext_b", {x["id"] for x in page.manager.list_extensions()})

        # Scenario 4: Switching selection / closing Status tab discards stale generation results
        page.refresh_all()
        page.select_extension("ext_a")
        page.detail_tabs.setCurrentWidget(page._ui_tab_pane)
        stale_gen = page._detail_gen
        page.select_extension("ext_c")
        page._on_async_status_ready(stale_gen, "ext_a", {"readiness": "blocked", "summary": "STALE_SHOULD_IGNORE"})
        self.assertNotEqual(page.ext_readiness_badge.text(), "blocked")

        # Scenario 6: Revoking permission concurrently with call_tool fails closed (SDK 1.0 & 1.6 compatibility)
        self.assertEqual(page.manager.call_tool("ext_c", "fast_ping", {})["result"]["ok"], True)
        page.manager.set_capabilities("ext_a", ("read_metrics",))
        with self.assertRaises(PermissionError):
            page.manager.call_tool("ext_a", "mut_op", {})

        # Scenario 5: Shutdown page while async refresh & active workers are running -> 0 lingering hosts
        page.request_refresh_async()
        page.shutdown()
        self.assertEqual(len(page.manager._hosts), 0)

    def test_mainwindow_800x540_themes_i18n_pins_and_oauth_preservation(self) -> None:
        data_dir = self.root / "mw_data"
        oauth_db = data_dir / "oauth" / "state.sqlite3"
        pub_url = "https://mcp.example.com/mcp"
        issuer, resource_url = canonical_oauth_urls(pub_url)
        ostore = OAuthStore(oauth_db, issuer, resource_url)
        ostore.save_client(
            OAuthClientInformationFull(
                client_id="preserved-client-1",
                client_name="Preserved Claude Client",
                redirect_uris=["http://127.0.0.1:9111/cb"],  # type: ignore[arg-type]
            )
        )

        with (
            patch("app.paths.user_data_dir", return_value=data_dir),
            patch("app.core.service_manager.user_data_dir", return_value=data_dir),
            patch("app.core.domain_state.user_data_dir", return_value=data_dir),
            patch("app.config.user_data_dir", return_value=data_dir),
            patch("app.ui.main_window.user_data_dir", return_value=data_dir),
            patch("app.ui.main_window.default_store_path", return_value=oauth_db),
        ):
            settings = Settings(
                active_provider=PROVIDER_LOCAL,
                island_enabled=True,
                island_style="notch",
                island_neon_level="soft",
                pinned_extension_pages=["ext:sdk16_demo:overview"],
            )
            mgr = ServiceManager(settings)
            orig_token = mgr.token
            win = MainWindow(mgr, settings, tray_available=False)
            try:
                win.extensions_page.manager.install_official("sdk16_demo", enable_after_install=True)
                win.sync_extension_pages()
                win.resize(800, 540)
                win.show()
                self.app.processEvents()

                # Pinned extension page restored automatically
                self.assertIn("ext:sdk16_demo:overview", win.sidebar._pinned_buttons)

                # Test Dark / Light / System and RU / EN at 800x540 minimum size
                for lang in (LANG_RU, LANG_EN):
                    win.set_language(lang)
                    for t_mode in (theme.THEME_DARK, theme.THEME_LIGHT, theme.THEME_SYSTEM):
                        win.set_theme_mode(t_mode)
                        for pid in ("home", "extensions", "settings", "ext:sdk16_demo:overview"):
                            win.show_page(pid)
                            if pid == "settings":
                                win.settings_page.show_category("dynamic_island")
                            self.app.processEvents()
                            self.assertEqual(win.width(), 800)
                            self.assertEqual(win.height(), 540)

                # Verify OAuth client & owner token preserved intact
                self.assertEqual(mgr.token, orig_token)
                ro_store = OAuthStore(oauth_db, issuer, resource_url, read_only=True)
                cids = {c["client_id"] for c in ro_store.list_clients()}
                self.assertIn("preserved-client-1", cids)
            finally:
                win.allow_close()
                win.close()
                mgr.shutdown()
                self.app.processEvents()


if __name__ == "__main__":
    unittest.main()
