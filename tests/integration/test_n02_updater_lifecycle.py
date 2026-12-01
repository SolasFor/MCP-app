"""TDD integration tests for app.updater lifecycle, transactions, rollback & UI (N02)."""
from __future__ import annotations

import hashlib
import io
import json
import os

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import sqlite3
import tempfile
import time
import unittest
import zipfile
from pathlib import Path
from unittest.mock import Mock, patch

from PyQt6.QtWidgets import QApplication
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from app.config import Settings
from app.platform.base import ProcessIdentity
from app.core.redaction import SecretRedactor
from app.ui.i18n import LANG_EN, LANG_RU, i18n, tr
from app.ui.pages.settings_page import SettingsPage
from app.ui.update_controller import UpdateUiController
from app.updater.detector import InstallEnvironment, detect_install_environment
from app.updater.helper import (
    apply_installed_transaction,
    apply_portable_transaction,
    has_active_tasks,
    recover_interrupted_update_on_boot,
    run_apply_update_cli,
    verify_handoff_token,
)
from app.updater.manager import UpdateCheckSnapshot, UpdateManager
from app.updater.models import (
    TrustRootKey,
    UpdateBlockReason,
    UpdateError,
    UpdateState,
    UpdateTransaction,
)
from app.updater.trust import TrustPolicy, sign_manifest_bytes
from tools.release_manifest import build_manifest_payload, main as release_manifest_main


def _ensure_qapp() -> QApplication:
    app = QApplication.instance()
    if app is None:
        app = QApplication([])
    return app  # type: ignore[return-value]


class UpdaterLifecycleIntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.app = _ensure_qapp()

    def test_detector_distinguishes_dev_portable_and_installed_without_foreign_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # Non-frozen defaults to dev blocked mode
            dev_env = detect_install_environment(frozen=False, app_dir=root)
            self.assertEqual(dev_env.install_type, "dev")
            self.assertIn(UpdateBlockReason.DEV_MODE, dev_env.block_reasons)

            # Portable clean directory
            port_dir = root / "PortableApp"
            port_dir.mkdir()
            (port_dir / "MCPApp.exe").write_bytes(b"MZ")
            (port_dir / "_internal").mkdir()
            port_env = detect_install_environment(frozen=True, app_dir=port_dir)
            self.assertEqual(port_env.install_type, "portable")
            self.assertEqual(port_env.block_reasons, ())

            # Foreign folder in portable directory blocks swap
            (port_dir / "MyPersonalStuff").mkdir()
            foreign_env = detect_install_environment(frozen=True, app_dir=port_dir)
            self.assertIn(UpdateBlockReason.FOREIGN_FILES_IN_INSTALL_DIR, foreign_env.block_reasons)

            # Installed mode detected via unins000.exe + unins000.dat
            inst_dir = root / "InstalledApp"
            inst_dir.mkdir()
            (inst_dir / "MCPApp.exe").write_bytes(b"MZ")
            (inst_dir / "unins000.exe").write_bytes(b"MZ")
            (inst_dir / "unins000.dat").write_bytes(b"DAT")
            inst_env = detect_install_environment(frozen=True, app_dir=inst_dir)
            self.assertEqual(inst_env.install_type, "installed")
            # Missing rollback contract blocks automatic install
            self.assertIn(UpdateBlockReason.NO_ROLLBACK_CONTRACT, inst_env.block_reasons)

    def test_active_tasks_and_handoff_token_gate_update_execution(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "tasks" / "tasks.sqlite3"
            db.parent.mkdir(parents=True)
            conn = sqlite3.connect(db)
            conn.execute("CREATE TABLE tasks (id TEXT PRIMARY KEY, status TEXT NOT NULL)")
            conn.execute("INSERT INTO tasks VALUES ('t1', 'running')")
            conn.commit()
            conn.close()
            self.assertTrue(has_active_tasks(db))

            conn = sqlite3.connect(db)
            conn.execute("UPDATE tasks SET status = 'succeeded' WHERE id = 't1'")
            conn.commit()
            conn.close()
            self.assertFalse(has_active_tasks(db))

        self.assertTrue(verify_handoff_token("sec-abc", "sec-abc", issued_at=100.0, now=110.0, ttl_seconds=120.0))
        self.assertFalse(verify_handoff_token("sec-abc", "wrong", issued_at=100.0, now=110.0, ttl_seconds=120.0))
        self.assertFalse(verify_handoff_token("sec-abc", "sec-abc", issued_at=100.0, now=300.0, ttl_seconds=120.0))

        # CLI must reject plans outside APPDATA/MCPApp/updates/helper_run
        with tempfile.TemporaryDirectory() as tmp2:
            bad_plan = Path(tmp2) / "evil_plan.json"
            bad_plan.write_text('{"tx_id":"../escape"}', encoding="utf-8")
            self.assertIn(run_apply_update_cli(["--plan", str(bad_plan)]), (2, 7))

    def test_portable_swap_verify_success_and_rollback_preserves_user_data(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            app_dir = root / "MCPApp"
            app_dir.mkdir()
            (app_dir / "MCPApp.exe").write_bytes(b"OLD_EXE")
            (app_dir / "_internal").mkdir()
            (app_dir / "_internal" / "mod.txt").write_text("old", encoding="utf-8")

            stage_dir = root / "updates" / "staged"
            stage_dir.mkdir(parents=True)
            (stage_dir / "MCPApp.exe").write_bytes(b"NEW_EXE")
            (stage_dir / "_internal").mkdir()
            (stage_dir / "_internal" / "mod.txt").write_text("new", encoding="utf-8")
            expected_hashes = {
                "MCPApp.exe": hashlib.sha256(b"NEW_EXE").hexdigest(),
                "_internal/mod.txt": hashlib.sha256(b"new").hexdigest(),
            }

            data_dir = root / "APPDATA_MCPApp"
            data_dir.mkdir()
            (data_dir / "token.json").write_text('{"token":"keep-me"}', encoding="utf-8")
            (data_dir / "schedules.json").write_text('[{"id":"s1","enabled":false}]', encoding="utf-8")

            state_path = root / "updates" / "state.json"

            # 1. Failed health check triggers automatic rollback
            tx_fail = apply_portable_transaction(
                tx_id="tx-fail",
                install_dir=app_dir,
                staged_dir=stage_dir,
                expected_hashes=expected_hashes,
                source_version="1.0.2",
                target_version="1.0.3",
                state_path=state_path,
                data_dir=data_dir,
                verify_callback=lambda target_dir, data: False,
            )
            self.assertEqual(tx_fail.state, UpdateState.ROLLED_BACK)
            self.assertEqual((app_dir / "MCPApp.exe").read_bytes(), b"OLD_EXE")
            self.assertEqual((data_dir / "token.json").read_text(encoding="utf-8"), '{"token":"keep-me"}')

            # 2. Successful swap commits and removes backup
            tx_ok = apply_portable_transaction(
                tx_id="tx-ok",
                install_dir=app_dir,
                staged_dir=stage_dir,
                expected_hashes=expected_hashes,
                source_version="1.0.2",
                target_version="1.0.3",
                state_path=state_path,
                data_dir=data_dir,
                verify_callback=lambda target_dir, data: (target_dir / "MCPApp.exe").read_bytes() == b"NEW_EXE",
            )
            self.assertEqual(tx_ok.state, UpdateState.COMMITTED)
            self.assertEqual((app_dir / "MCPApp.exe").read_bytes(), b"NEW_EXE")
            self.assertEqual((data_dir / "schedules.json").read_text(encoding="utf-8"), '[{"id":"s1","enabled":false}]')

    def test_installed_transaction_runs_non_elevated_inno_silent_flags_and_rolls_back(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            app_dir = root / "InstalledApp"
            app_dir.mkdir()
            (app_dir / "MCPApp.exe").write_bytes(b"OLD_EXE")
            (app_dir / "unins000.exe").write_bytes(b"UNINS")
            (app_dir / "unins000.dat").write_bytes(b"DAT")

            new_installer = root / "MCPApp-Setup-1.0.3.exe"
            new_installer.write_bytes(b"SETUP_NEW")
            old_installer = root / "MCPApp-Setup-1.0.2.exe"
            old_installer.write_bytes(b"SETUP_OLD")

            recorded_calls: list[tuple[list[str], str]] = []

            def _fake_run(cmd: list[str], env: dict[str, str]):
                recorded_calls.append((cmd, env.get("__COMPAT_LAYER", "")))
                return 0

            tx = apply_installed_transaction(
                tx_id="tx-inst-rollback",
                install_dir=app_dir,
                installer_path=new_installer,
                rollback_installer_path=old_installer,
                source_version="1.0.2",
                target_version="1.0.3",
                state_path=root / "state.json",
                expected_sha256=hashlib.sha256(b"SETUP_NEW").hexdigest(),
                rollback_expected_sha256=hashlib.sha256(b"SETUP_OLD").hexdigest(),
                require_authenticode=False,
                run_installer=_fake_run,
                verify_callback=lambda target_dir, data: False,
                rollback_verify_callback=lambda target_dir, data: True,
            )
            self.assertEqual(tx.state, UpdateState.ROLLED_BACK)
            self.assertEqual(len(recorded_calls), 2)
            for cmd, compat in recorded_calls:
                self.assertIn("/VERYSILENT", cmd)
                self.assertIn("/NORESTART", cmd)
                self.assertEqual(compat, "RunAsInvoker")

    def test_boot_recovery_restores_interrupted_swap_state(self) -> None:
        import base64
        from app.updater.trust import canonical_manifest_bytes, sign_manifest_bytes

        priv = Ed25519PrivateKey.generate()
        priv_raw = priv.private_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PrivateFormat.Raw,
            encryption_algorithm=serialization.NoEncryption(),
        )
        pub_b64 = base64.b64encode(
            priv.public_key().public_bytes(
                encoding=serialization.Encoding.Raw,
                format=serialization.PublicFormat.Raw,
            )
        ).decode("ascii")
        policy = TrustPolicy(
            trust_roots=(TrustRootKey("boot-test-key", pub_b64),),
            require_authenticode_for_installer=False,
        )

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            app_dir = root / "MCPApp"
            backup_dir = root / ".MCPApp-old-tx-crash"
            backup_dir.mkdir()
            (backup_dir / "MCPApp.exe").write_bytes(b"RECOVERED_OLD")
            (backup_dir / "_internal").mkdir()
            updates_dir = root / "updates"
            m_dir = updates_dir / "manifests" / "1.0.3"
            m_dir.mkdir(parents=True)
            manifest_bytes = canonical_manifest_bytes(
                {
                    "schema_version": 1,
                    "version": "1.0.3",
                    "channel": "stable",
                    "published_at": "2026-11-27T12:00:00Z",
                    "min_supported_version": "1.0.0",
                    "changelog": "Boot recovery test",
                    "installer": {
                        "name": "MCPApp-Setup-1.0.3.exe",
                        "sha256": "a" * 64,
                        "size": 100,
                        "authenticode_required": False,
                    },
                    "portable": {
                        "name": "MCPApp-1.0.3-portable.zip",
                        "sha256": "b" * 64,
                        "size": 100,
                        "authenticode_required": False,
                    },
                    "publisher_thumbprints": [],
                }
            )
            (m_dir / "update-manifest.json").write_bytes(manifest_bytes)
            (m_dir / "update-manifest.json.sig").write_text(
                json.dumps({"key_id": "boot-test-key", "signature_b64": sign_manifest_bytes(manifest_bytes, priv_raw)}),
                encoding="utf-8",
            )
            state_path = updates_dir / "state.json"
            tx = UpdateTransaction(
                tx_id="tx-crash",
                state=UpdateState.VERIFYING_NEW,
                install_type="portable",
                source_version="1.0.2",
                target_version="1.0.3",
                install_dir=str(app_dir),
                backup_dir=str(backup_dir),
            )
            state_path.write_text(json.dumps({"active_transaction": tx.to_dict()}), encoding="utf-8")

            recovered = recover_interrupted_update_on_boot(
                state_path,
                updates_dir,
                install_dir=app_dir,
                policy=policy,
                verify_callback=lambda d, _dd: (d / "MCPApp.exe").read_bytes() == b"RECOVERED_OLD",
            )
            self.assertIsNotNone(recovered)
            assert recovered is not None
            self.assertEqual(recovered.state, UpdateState.ROLLED_BACK)
            self.assertEqual((app_dir / "MCPApp.exe").read_bytes(), b"RECOVERED_OLD")

    def test_ui_automation_updater_section_controls_cancel_and_i18n_parity(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg = Path(tmp) / "cfg"
            cfg.mkdir()
            settings = Settings()
            page = SettingsPage(
                settings,
                None,
                False,
                automation_dir=cfg / "automation",
                config_root=cfg,
                redactor=SecretRedactor([]),
            )
            try:
                for name in ("updater_auto_check_toggle", "updater_auto_download_toggle",
                             "updater_auto_install_toggle", "updater_download_btn",
                             "updater_install_btn", "updater_releases_btn", "updater_changelog"):
                    self.assertFalse(hasattr(page, name), name)
                self.assertTrue(page.updater_cancel_btn.isHidden())
                self.assertFalse(settings.update_auto_install)
                for lang in (LANG_RU, LANG_EN):
                    i18n.set_language(lang)
                    page.retranslate()
                    for state, version in ((UpdateState.IDLE, "1.2.1"), (UpdateState.MANUAL_AVAILABLE, "1.2.2")):
                        page._apply_updater_snapshot(UpdateCheckSnapshot(
                            state=state, current_version="1.2.1", reported_version=version,
                            block_reason=UpdateBlockReason.MISSING_TRUST_ROOTS))
                        self.assertIn(version, page.updater_status.text())
                        self.assertTrue(page.updater_check_btn.isEnabled())
                        if state == UpdateState.MANUAL_AVAILABLE:
                            with patch("app.ui.pages.settings_page.QDesktopServices.openUrl") as open_url, patch.object(page.update_controller, "download_staged_update") as download:
                                page.updater_check_btn.click()
                                open_url.assert_called_once()
                                self.assertEqual(open_url.call_args.args[0].toString(), "https://github.com/SolasFor/MCP-app/releases/latest")
                                download.assert_not_called()
                        else:
                            with patch.object(page.update_controller, "check_for_updates") as check:
                                page.updater_check_btn.click()
                                check.assert_called_once_with(force=True)
                    page._apply_updater_snapshot(UpdateCheckSnapshot(state=UpdateState.FAILED, current_version="1.2.1", block_reason=UpdateBlockReason.NETWORK_POLICY, block_detail="RAW_ERROR_FIXTURE"))
                    self.assertNotIn("RAW_ERROR_FIXTURE", page.updater_status.text())
                    self.assertTrue(page.updater_block_lbl.isHidden())

                    # BLOCKED and STAGED must show distinct localized status text, never ready_to_check.
                    page._apply_updater_snapshot(UpdateCheckSnapshot(
                        state=UpdateState.BLOCKED, current_version="1.2.1",
                        block_reason=UpdateBlockReason.KEY_REVOKED,
                    ))
                    self.assertEqual(page.updater_status.text(), tr("automation.updater.blocked_status"))
                    self.assertIn(tr("automation.updater.reason.key_revoked"), page.updater_block_lbl.text())

                    # MANUAL_AVAILABLE under NO_ROLLBACK_CONTRACT must NOT show rollback_prepare; must show manifest_expired.
                    with patch.object(page.update_controller, "evaluate_block_reason", return_value=UpdateBlockReason.NO_ROLLBACK_CONTRACT):
                        page._apply_updater_snapshot(UpdateCheckSnapshot(
                            state=UpdateState.MANUAL_AVAILABLE, current_version="1.2.1",
                            reported_version="1.2.2", block_reason=UpdateBlockReason.MANIFEST_EXPIRED,
                        ))
                        self.assertIn(tr("automation.updater.reason.manifest_expired"), page.updater_block_lbl.text())
                        self.assertNotIn(tr("automation.updater.rollback_prepare"), page.updater_block_lbl.text())

            finally:
                i18n.set_language(LANG_RU)
                page.shutdown()
                page.close()

    def test_unsigned_release_metadata_is_informational_only(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            mgr = UpdateManager(Settings(update_auto_install=True, update_auto_download=True), root, current_version="1.2.1")
            for tag, state in (("v1.2.1", UpdateState.IDLE), ("v1.2.2", UpdateState.MANUAL_AVAILABLE), ("v1.2.0", UpdateState.IDLE)):
                with self.subTest(tag=tag):
                    calls = []

                    def fetch(url: str, calls=calls, tag=tag) -> bytes:
                        calls.append(url)
                        self.assertTrue(url.endswith("/releases/latest"))
                        return json.dumps({"tag_name": tag, "draft": False, "prerelease": False,
                                           "assets": [{"name": "update-manifest.json", "browser_download_url": "https://github.com/fixture/update-manifest.json"}]}).encode()

                    snap = mgr.check_for_updates(fetch_bytes=fetch)
                    self.assertEqual(len(calls), 1)
                    self.assertEqual(snap.state, state)
                    self.assertEqual(snap.reported_version, tag[1:])
                    self.assertEqual(snap.latest_version, "")
                    self.assertEqual(snap.block_reason, UpdateBlockReason.SIGNATURE_INVALID)
                    self.assertIsNone(snap.manifest)
                    self.assertFalse(mgr.can_auto_install())
                    self.assertFalse(mgr.launch_staged_install_handoff())
                    with self.assertRaises(UpdateError):
                        mgr.download_and_stage()
                    self.assertFalse((root / "updates/manifests").exists())
            persisted = json.loads((root / "updates/state.json").read_text())
            self.assertEqual(persisted["highest_seen_version"], "0.0.0")
            self.assertEqual(persisted["last_known_version"], "")

            def offline(_url: str) -> bytes:
                raise OSError("fixture offline")

            failure = mgr.check_for_updates(fetch_bytes=offline)
            self.assertEqual(failure.state, UpdateState.FAILED)
            self.assertEqual(failure.block_reason, UpdateBlockReason.NETWORK_POLICY)
            self.assertEqual(failure.reported_version, "")

    def test_configured_trust_does_not_accept_unsigned_or_malformed_release(self) -> None:
        priv = Ed25519PrivateKey.generate()
        import base64
        public = base64.b64encode(priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)).decode()
        with tempfile.TemporaryDirectory() as tmp:
            mgr = UpdateManager(Settings(), Path(tmp), policy=TrustPolicy(trust_roots=(TrustRootKey("fixture", public),)), current_version="1.2.1")
            for tag, assets, expected_state in (
                ("v1.2.2", [], UpdateState.MANUAL_AVAILABLE),
                ("v1.2.2-rc1", [], UpdateState.FAILED),
            ):
                snap = mgr.check_for_updates(fetch_bytes=lambda _url, tag=tag, assets=assets: json.dumps({"tag_name": tag, "assets": assets}).encode())
                self.assertEqual(snap.state, expected_state)
                self.assertEqual(snap.block_reason, UpdateBlockReason.SIGNATURE_INVALID)
                self.assertIsNone(snap.manifest)
                with self.assertRaises(UpdateError):
                    mgr.download_and_stage()

    def test_release_manifest_tool_and_update_manager_end_to_end_staging(self) -> None:
        priv = Ed25519PrivateKey.generate()
        pub_b64 = __import__("base64").b64encode(
            priv.public_key().public_bytes(
                encoding=serialization.Encoding.Raw,
                format=serialization.PublicFormat.Raw,
            )
        ).decode("ascii")

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            dist_dir = root / "dist"
            dist_dir.mkdir()
            inst = dist_dir / "MCPApp-Setup-1.0.3.exe"
            inst.write_bytes(b"MZ-SETUP-1.0.3")
            port = dist_dir / "MCPApp-1.0.3-portable.zip"
            with zipfile.ZipFile(port, "w") as zf:
                zf.writestr("MCPApp/MCPApp.exe", b"MZ-PORTABLE-1.0.3")
                zf.writestr("MCPApp/_internal/version.txt", b"1.0.3")

            manifest_out = dist_dir / "update-manifest.json"
            app_exe = dist_dir / "MCPApp.exe"
            app_exe.write_bytes(b"MZ-PORTABLE-1.0.3")
            key_password = b"fixture-passphrase-not-production"
            key_file = root / "offline-test-key.pem"
            key_file.write_bytes(priv.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.BestAvailableEncryption(key_password),
            ))
            fixture_policy = TrustPolicy(
                trust_roots=(TrustRootKey("test-root-1", pub_b64),),
                require_authenticode_for_installer=False,
                require_manifest_expiry=True,
            )
            with patch("tools.release_manifest.TrustPolicy.production_default", return_value=fixture_policy), patch(
                "tools.release_manifest.sys.stdin.isatty", return_value=True,
            ), patch("tools.release_manifest.sys.stdout.isatty", return_value=True), patch(
                "tools.release_manifest.getpass.getpass", return_value=key_password.decode("ascii"),
            ):
                rc = release_manifest_main([
                    "--version", "1.0.3", "--installer", str(inst), "--portable", str(port),
                    "--output", str(manifest_out), "--app-exe", str(app_exe),
                    "--require-production-signature", "--key-id", "test-root-1",
                    "--signing-key-file", str(key_file),
                ])
            self.assertEqual(rc, 0)
            manifest_bytes = manifest_out.read_bytes()
            sig_bytes = (dist_dir / "update-manifest.json.sig").read_bytes()

            source_setup = dist_dir / "MCPApp-Setup-1.0.2.exe"
            source_setup.write_bytes(b"MZ-SETUP-1.0.2")
            source_port = dist_dir / "MCPApp-1.0.2-portable.zip"
            with zipfile.ZipFile(source_port, "w") as zf:
                zf.writestr("MCPApp/MCPApp.exe", b"OLD")
                zf.writestr("MCPApp/_internal/version.txt", b"1.0.2")
            source_raw = build_manifest_payload(
                version="1.0.2", installer_path=source_setup, portable_path=source_port,
                require_authenticode=False,
            )[1]
            source_priv_raw = priv.private_bytes(
                encoding=serialization.Encoding.Raw,
                format=serialization.PrivateFormat.Raw,
                encryption_algorithm=serialization.NoEncryption(),
            )
            source_sig = json.dumps({
                "key_id": "test-root-1",
                "signature_b64": sign_manifest_bytes(source_raw, source_priv_raw),
            }).encode("utf-8")

            app_dir = root / "PortableInstall"
            app_dir.mkdir()
            (app_dir / "MCPApp.exe").write_bytes(b"OLD")
            (app_dir / "_internal").mkdir()
            (app_dir / "_internal" / "version.txt").write_bytes(b"1.0.2")
            env = InstallEnvironment(
                install_type="portable",
                install_dir=app_dir,
                exe_path=app_dir / "MCPApp.exe",
                uninstall_exe=None,
                writable=True,
                has_rollback_contract=True,
                rollback_installer=None,
            )
            policy = TrustPolicy(
                trust_roots=(TrustRootKey("test-root-1", pub_b64),),
                require_authenticode_for_installer=False,
                require_manifest_expiry=True,
                require_signed_portable_source=True,
            )
            settings = Settings(update_auto_check=True, update_auto_download=False, update_auto_install=False)
            data_dir = root / "data"
            mgr = UpdateManager(settings, data_dir, policy=policy, current_version="1.0.2", environment=env)

            release_json = json.dumps(
                {
                    "tag_name": "v1.0.3",
                    "draft": False,
                    "prerelease": False,
                    "assets": [
                        {
                            "name": "update-manifest.json",
                            "browser_download_url": "https://objects.githubusercontent.com/r/update-manifest.json",
                        },
                        {
                            "name": "update-manifest.json.sig",
                            "browser_download_url": "https://objects.githubusercontent.com/r/update-manifest.json.sig",
                        },
                        {
                            "name": inst.name,
                            "browser_download_url": f"https://objects.githubusercontent.com/r/{inst.name}",
                        },
                        {
                            "name": port.name,
                            "browser_download_url": f"https://objects.githubusercontent.com/r/{port.name}",
                        },
                    ],
                }
            ).encode("utf-8")

            source_release_json = json.dumps({
                "tag_name": "v1.0.2", "draft": False, "prerelease": False,
                "assets": [
                    {"name": "update-manifest.json", "browser_download_url": "https://objects.githubusercontent.com/source/update-manifest.json"},
                    {"name": "update-manifest.json.sig", "browser_download_url": "https://objects.githubusercontent.com/source/update-manifest.json.sig"},
                    {"name": source_setup.name, "browser_download_url": f"https://objects.githubusercontent.com/source/{source_setup.name}"},
                    {"name": source_port.name, "browser_download_url": f"https://objects.githubusercontent.com/source/{source_port.name}"},
                ],
            }).encode("utf-8")

            def _fetch(url: str) -> bytes:
                if url.endswith("/releases/latest"):
                    return release_json
                if url.endswith("/releases/tags/v1.0.2"):
                    return source_release_json
                if url.endswith("/source/update-manifest.json"):
                    return source_raw
                if url.endswith("/source/update-manifest.json.sig"):
                    return source_sig
                if url.endswith("update-manifest.json"):
                    return manifest_bytes
                if url.endswith("update-manifest.json.sig"):
                    return sig_bytes
                raise AssertionError(f"Unexpected metadata URL: {url}")

            snap = mgr.check_for_updates(force=True, fetch_bytes=_fetch)
            self.assertEqual(snap.state, UpdateState.AVAILABLE)
            self.assertEqual(snap.latest_version, "1.0.3")
            self.assertFalse(mgr.should_auto_check())

            class _Resp:
                def __init__(self, payload: bytes) -> None:
                    self._buf = io.BytesIO(payload)

                def read(self, n: int = -1) -> bytes:
                    return self._buf.read(n)

                def __enter__(self):
                    return self

                def __exit__(self, *args):
                    return False

            port_bytes = port.read_bytes()
            # An explicit user update starts the real signed download and requests handoff only after staging.
            quit_callback = Mock()
            uc = UpdateUiController(settings=settings, config_root=data_dir, quit_for_update_callback=quit_callback)
            uc.update_manager = mgr
            settings.update_auto_download = True  # Legacy persisted flags must be ignored.
            original_download = mgr.download_and_stage
            try:
                def _open_url(req, timeout=30):
                    url = req.full_url if hasattr(req, "full_url") else str(req)
                    if source_setup.name in url:
                        return _Resp(source_setup.read_bytes())
                    if source_port.name in url:
                        return _Resp(source_port.read_bytes())
                    if inst.name in url:
                        return _Resp(inst.read_bytes())
                    if port.name in url:
                        return _Resp(port_bytes)
                    raise AssertionError(f"Unexpected download URL: {url}")

                with patch.object(mgr, "download_and_stage", side_effect=lambda **kw: original_download(
                    open_url=_open_url, fetch_bytes=_fetch, **kw,
                )) as download:
                    uc._on_worker_snapshot(snap)
                    download.assert_not_called()
                    self.assertTrue(uc.download_staged_update(install_after=True))
                    deadline = time.monotonic() + 5
                    while quit_callback.call_count == 0 and time.monotonic() < deadline:
                        self.app.processEvents()
                        time.sleep(0.01)
                    quit_callback.assert_called_once()
                    download.assert_called_once()
                with patch.object(uc, "evaluate_block_reason", return_value=UpdateBlockReason.ACTIVE_TASKS):
                    self.assertFalse(uc.request_restart_and_install())
                quit_callback.assert_called_once()
            finally:
                uc.shutdown()
            staged_snap = mgr.snapshot()
            self.assertEqual(staged_snap.state, UpdateState.READY_TO_INSTALL)
            self.assertTrue((Path(staged_snap.staged_path) / "MCPApp.exe").is_file())
            self.assertEqual(
                hashlib.sha256((Path(staged_snap.staged_path) / "MCPApp.exe").read_bytes()).hexdigest(),
                hashlib.sha256(b"MZ-PORTABLE-1.0.3").hexdigest(),
            )

            fake_platform = Mock()
            fake_platform.restrict_path_acl.return_value = True
            fake_platform.capture_process_identity.return_value = ProcessIdentity(
                pid=12345, create_time=1.0, executable=str(app_dir / "MCPApp.exe"), captured_at=time.time(),
            )
            fake_platform.subprocess_creation_flags.return_value = 0
            with patch.object(mgr, "_environment", return_value=env), patch.object(
                mgr, "evaluate_block_reason", return_value=UpdateBlockReason.OK,
            ), patch("app.updater.manager.get_platform", return_value=fake_platform), patch(
                "app.core.atomic_io.get_platform", return_value=fake_platform,
            ), patch("app.updater.manager.register_recovery_helper") as register_recovery, patch(
                "app.updater.manager.subprocess.Popen",
            ) as launch_helper:
                self.assertTrue(mgr.launch_staged_install_handoff())
                register_recovery.assert_called_once()
                helper_exe = register_recovery.call_args.args[0]
                self.assertEqual(helper_exe.name, "MCPApp.exe")
                self.assertEqual(helper_exe.parent.name, "runtime")
                self.assertEqual((helper_exe.parent / "_internal" / "version.txt").read_bytes(), b"1.0.2")
                launch_helper.assert_called_once()

            # Installed mode also prepares a signed Portable runtime contract for an out-of-tree recovery helper.
            installed_data = root / "installed-data"
            installed_cache = installed_data / "updates" / "rollback"
            installed_dir = root / "InstalledApp"
            installed_dir.mkdir()
            (installed_dir / "MCPApp.exe").write_bytes(b"OLD")
            (installed_dir / "_internal").mkdir()
            (installed_dir / "_internal" / "version.txt").write_bytes(b"1.0.2")
            uninstaller = installed_dir / "unins000.exe"
            uninstaller.write_bytes(b"uninstaller")
            installed_env = InstallEnvironment(
                install_type="installed", install_dir=installed_dir,
                exe_path=installed_dir / "MCPApp.exe", uninstall_exe=uninstaller,
                writable=True, has_rollback_contract=False,
                rollback_installer=None,
            )
            installed_mgr = UpdateManager(
                settings, installed_data, policy=policy, current_version="1.0.2",
                environment=installed_env,
            )
            installed_snap = installed_mgr.check_for_updates(fetch_bytes=_fetch)
            self.assertEqual(installed_snap.state, UpdateState.AVAILABLE)
            installed_staged = installed_mgr.download_and_stage(
                open_url=_open_url, fetch_bytes=_fetch,
            )
            self.assertEqual(installed_staged.state, UpdateState.READY_TO_INSTALL)
            self.assertTrue((installed_cache / "1.0.2" / source_setup.name).is_file())
            self.assertTrue((installed_cache / "1.0.2" / source_port.name).is_file())
            self.assertTrue((installed_data / "updates" / "downloads" / port.name).is_file())
            fake_platform.capture_process_identity.return_value = ProcessIdentity(
                pid=12345, create_time=1.0, executable=str(installed_dir / "MCPApp.exe"),
                captured_at=time.time(),
            )
            with patch.object(installed_mgr, "_environment", return_value=installed_env), patch.object(
                installed_mgr, "evaluate_block_reason", return_value=UpdateBlockReason.OK,
            ), patch("app.updater.manager.get_platform", return_value=fake_platform), patch(
                "app.core.atomic_io.get_platform", return_value=fake_platform,
            ), patch("app.updater.manager.register_recovery_helper") as installed_register, patch(
                "app.updater.manager.subprocess.Popen",
            ) as installed_launch:
                self.assertTrue(installed_mgr.launch_staged_install_handoff())
                installed_register.assert_called_once()
                installed_runtime_exe = installed_register.call_args.args[0]
                self.assertEqual(installed_runtime_exe.parent.name, "runtime")
                self.assertEqual(
                    (installed_runtime_exe.parent / "_internal" / "version.txt").read_bytes(), b"1.0.2",
                )
                installed_launch.assert_called_once()


if __name__ == "__main__":
    unittest.main()
