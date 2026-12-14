"""Offline startup checks: a fresh opt-in is not permission to prepare or install."""
from __future__ import annotations

import base64
import json
import os
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from PyQt6.QtWidgets import QApplication

from app.config import Settings
from app.ui.i18n import LANG_EN, LANG_RU, i18n, tr
from app.ui.pages.settings_page import SettingsPage
from app.ui.update_controller import UpdateUiController
from app.updater.detector import InstallEnvironment
from app.updater.manager import UpdateManager
from app.updater.models import OFFICIAL_REPO, TrustRootKey, UpdaterPersistentState, UpdateState
from app.updater.trust import TrustPolicy
from tools.release_manifest import build_manifest_payload


class StartupNoticeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.object(Settings, "path", return_value=self.root / "settings.json"))
        self.http = self.enterContext(patch("app.updater.network._default_open_url", side_effect=AssertionError("network")))
        self.addCleanup(self.http.assert_not_called)
        self.settings = Settings(update_check_on_startup=True)
        self.quit = Mock()
        self.uc = UpdateUiController(settings=self.settings, config_root=self.root, quit_for_update_callback=self.quit)
        self.addCleanup(self.uc.shutdown)
        self.state = self.root / "updates" / "state.json"
        key = Ed25519PrivateKey.generate()
        root_key = TrustRootKey("startup-fixture", base64.b64encode(key.public_key().public_bytes_raw()).decode())
        self.policy = TrustPolicy(trust_roots=(root_key,), require_manifest_expiry=True,
                                  require_authenticode_for_installer=False, require_signed_portable_source=True)
        self.mgr = self.uc.update_manager = self.manager()
        self.latest = f"https://api.github.com/repos/{OFFICIAL_REPO}/releases/latest"
        self.manifest_url = f"https://github.com/{OFFICIAL_REPO}/releases/download/v1.0.3/update-manifest.json"
        self.urls = [self.latest, self.manifest_url, self.manifest_url + ".sig"]
        installer = self.root / "MCPApp-Setup-1.0.3.exe"
        portable = self.root / "MCPApp-1.0.3-portable.zip"
        for file in (installer, portable):
            file.write_bytes(b"inert fixture")
        raw = build_manifest_payload(version="1.0.3", installer_path=installer, portable_path=portable,
                                     require_authenticode=False)[1]
        self.payloads = {
            self.latest: json.dumps({"tag_name": "v1.0.3", "assets": [
                {"name": u.rsplit("/", 1)[1], "browser_download_url": u} for u in self.urls[1:]
            ]}).encode(),
            self.manifest_url: raw,
            self.manifest_url + ".sig": json.dumps({
                "key_id": "startup-fixture", "signature_b64": base64.b64encode(key.sign(raw)).decode(),
            }).encode(),
        }
        self.fetch = Mock(side_effect=self.payloads.__getitem__)

    def manager(self):
        env = InstallEnvironment("portable", self.root, self.root / "MCPApp.exe", None, True, True, None)
        return UpdateManager(self.settings, self.root, policy=self.policy, current_version="1.0.2", environment=env)

    def drain(self):
        end = time.monotonic() + 3
        while self.uc._in_flight or self.uc._startup_timer.isActive():
            self.assertLess(time.monotonic(), end)
            self.app.processEvents()
            time.sleep(.005)

    def test_default_legacy_and_malformed_flags_never_request(self):
        for value in (None, "true", 1, [], False):
            cfg = dict(update_auto_check=True, update_auto_download=True, update_auto_install=True)
            if value is not None:
                cfg["update_check_on_startup"] = value
            Settings.path().write_text(json.dumps(cfg), encoding="utf-8")
            self.settings = Settings.load()
            self.assertFalse(self.settings.update_check_on_startup)
            self.assertFalse(self.settings.update_auto_download or self.settings.update_auto_install)
            self.manager().check_for_updates(force=False, fetch_bytes=self.fetch)
        self.fetch.assert_not_called()

    def test_signed_metadata_only_cooldown_survives_restart_manual_still_works(self):
        snap = self.mgr.check_for_updates(force=False, fetch_bytes=self.fetch)
        self.assertEqual(snap.state, UpdateState.AVAILABLE)
        self.assertIsNotNone(snap.manifest)
        self.assertEqual([c.args[0] for c in self.fetch.call_args_list], self.urls)
        self.assertFalse((self.state.parent / "staged").exists())
        self.assertFalse(self.mgr.can_auto_install())
        self.assertTrue(self.mgr.can_prepare_update(snap))
        again = self.manager()
        last = UpdaterPersistentState.load(self.state).last_check_at
        self.assertFalse(again.should_auto_check(now=last + 86399))
        self.assertTrue(again.should_auto_check(now=last + 86400))
        again.check_for_updates(force=False, fetch_bytes=self.fetch)
        self.assertEqual(self.fetch.call_count, 3)
        self.assertEqual(again.check_for_updates(force=True, fetch_bytes=self.fetch).state, UpdateState.AVAILABLE)
        self.assertEqual(self.fetch.call_count, 6)

    def test_offline_startup_is_quiet_and_also_rate_limited(self):
        offline = Mock(side_effect=OSError("offline"))
        before = self.mgr.snapshot()
        self.assertEqual(self.mgr.check_for_updates(force=False, fetch_bytes=offline), before)
        self.manager().check_for_updates(force=False, fetch_bytes=offline)
        offline.assert_called_once_with(self.latest)

    def test_no_auto_notice_from_public_tag_invalid_signature_or_blocked_state(self):
        self.payloads[self.manifest_url + ".sig"] = b"{}"
        before = self.mgr.snapshot()
        self.assertEqual(self.mgr.check_for_updates(force=False, fetch_bytes=self.fetch), before)
        self.assertIsNone(self.mgr.snapshot().manifest)
        manual = self.mgr.check_for_updates(force=True, fetch_bytes=self.fetch)
        self.assertEqual(manual.state, UpdateState.MANUAL_AVAILABLE)
        self.assertFalse(self.mgr.can_prepare_update(manual))
        self.fetch.reset_mock()
        for data in ("{", '{"active_transaction":"bad"}', '{"last_check_at":"broken"}'):
            self.state.write_text(data, encoding="utf-8")
            self.manager().check_for_updates(force=False, fetch_bytes=self.fetch)
            self.assertEqual(self.state.read_text(encoding="utf-8"), data)
        self.fetch.assert_not_called()

    def test_one_timer_signed_notice_and_never_handoff(self):
        notices = Mock()
        self.uc.status_message.connect(notices)
        check = self.mgr.check_for_updates
        with patch.object(self.mgr, "check_for_updates", side_effect=lambda **kw: check(fetch_bytes=self.fetch, **kw)) as run, \
                patch.object(self.mgr, "download_and_stage") as download:
            self.uc.schedule_startup_auto_check(0)
            self.uc.schedule_startup_auto_check(0)
            self.drain()
            self.uc.maybe_run_startup_auto_check()
            self.drain()
            run.assert_called_once_with(force=False)
            notices.assert_called_once()
            self.assertIn("1.0.3", notices.call_args.args[0])
            download.assert_not_called()
            self.quit.assert_not_called()

    def test_user_action_wins_and_disable_or_shutdown_suppresses_pending_timer(self):
        with patch.object(self.mgr, "check_for_updates", return_value=self.mgr.snapshot()) as run:
            self.uc.schedule_startup_auto_check(0)
            self.assertTrue(self.uc.check_for_updates(force=True))
            self.drain()
            run.assert_called_once_with(force=True)
        for disable in (False, True):
            self.settings.update_check_on_startup = True
            uc = UpdateUiController(settings=self.settings, config_root=self.root)
            with patch.object(uc.update_manager, "check_for_updates") as run:
                uc.schedule_startup_auto_check(0)
                if disable:
                    self.assertTrue(uc.set_startup_check(False))
                else:
                    uc.shutdown()
                self.app.processEvents()
                self.assertFalse(uc._startup_timer.isActive())
                run.assert_not_called()
            uc.shutdown()

    def test_opt_out_during_request_blocks_remaining_metadata_and_silent_exit(self):
        started = threading.Event()
        finish = threading.Event()
        seen = []

        def fetch(url):
            seen.append(url)
            started.set()
            finish.wait(2)
            return self.payloads[url]

        noticed = Mock()
        self.uc.status_message.connect(noticed)
        check = self.mgr.check_for_updates
        with patch.object(self.mgr, "check_for_updates", side_effect=lambda **kw: check(fetch_bytes=fetch, **kw)):
            self.uc.schedule_startup_auto_check(0)
            self.app.processEvents()
            self.assertTrue(started.wait(2))
            self.assertFalse(self.uc.check_for_updates(force=True))
            self.assertFalse(self.uc.download_staged_update(install_after=True))
            self.assertTrue(self.uc.set_startup_check(False))
            finish.set()
            self.drain()
        self.assertEqual(seen, [self.latest])
        noticed.assert_not_called()
        self.quit.assert_not_called()

    def test_settings_page_bilingual_toggle_persist_and_failed_save_rollback(self):
        self.settings.update_check_on_startup = False
        page = SettingsPage(self.settings, None, False, config_root=self.root, update_controller=self.uc)
        self.addCleanup(page.shutdown)
        page.show_category("updates")
        self.addCleanup(i18n.set_language, i18n.language)
        toggle = page.update_check_on_startup
        self.assertFalse(toggle.isChecked())
        for lang in (LANG_RU, LANG_EN):
            i18n.set_language(lang)
            page.retranslate()
            self.assertEqual(toggle.accessibleName(), tr("settings.updates.auto_check"))
            self.assertIn("24", toggle.accessibleDescription())
        toggle.click()
        self.assertTrue(Settings.load().update_check_on_startup)
        self.assertFalse(self.uc._startup_timer.isActive())
        toggle.click()
        self.assertFalse(Settings.load().update_check_on_startup)
        with patch.object(self.settings, "save", side_effect=OSError("denied")):
            toggle.click()
        self.assertFalse(toggle.isChecked())
        self.assertFalse(self.settings.update_check_on_startup)
