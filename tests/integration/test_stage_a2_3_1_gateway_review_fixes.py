"""RED/GREEN regression tests for Stage A2.3.1 Gateway review fixes (P1-01, P1-02, P2-01)."""
from __future__ import annotations

import os

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import asyncio
import json
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from mcp.shared.auth import OAuthClientInformationFull, OAuthToken
from PyQt6.QtWidgets import QApplication

from app.core.secret_store import SecretStore, SecretStoreError
from app.ui import theme
from app.ui.components.silent_dialog import SilentMessageBox
from app.ui.gateway_add_wizard import AUTH_UI_OAUTH, AddMcpServerWizard
from app.ui.i18n import LANG_RU, i18n
from app.ui.pages.gateway_page import GatewayServerDialog
from backend.gateway.discovery import RemoteProbeResult, SecretStoreOAuthTokenStorage
from backend.gateway.models import (
    AUTH_BEARER,
    AUTH_HEADERS,
    AUTH_NONE,
    TRANSPORT_SSE,
    TRANSPORT_STDIO,
    TRANSPORT_STREAMABLE_HTTP,
    UpstreamServerProfile,
)
from backend.gateway.store import GatewayConfigStore


def _pump_until(app: QApplication, predicate, *, timeout: float = 4.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        app.processEvents()
        if predicate():
            return True
        time.sleep(0.01)
    app.processEvents()
    return bool(predicate())


class StageA231GatewayReviewFixTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self) -> None:
        i18n.set_language(LANG_RU)
        theme.apply(self.app, theme.THEME_DARK)

    def _new_store(self, root: Path) -> GatewayConfigStore:
        secrets = SecretStore(root / "secrets")
        return GatewayConfigStore(root / "gateway" / "servers.json", secret_store=secrets)

    # ------------------------------------------------------------------ P1-01
    def test_p1_01_auth_mode_strict_isolation_and_transport_selection(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            store = self._new_store(Path(td))
            wiz = AddMcpServerWizard(store)
            try:
                mf = wiz.manual_form
                mf.name_edit.setText("Remote Probe")
                mf.transport_bar.set_current(TRANSPORT_STREAMABLE_HTTP)
                mf.url_edit.setText("https://example.com/mcp")

                # 1) Enter Bearer token, then switch back to none -> NO credentials sent
                mf.auth_combo.setCurrentIndex(mf.auth_combo.findData(AUTH_BEARER))
                mf.bearer_edit.setText("dummy-bearer-123")
                mf.auth_combo.setCurrentIndex(mf.auth_combo.findData(AUTH_NONE))

                calls: list[dict[str, object]] = []

                async def fake_remote_probe(url: str, **kwargs: object) -> RemoteProbeResult:
                    calls.append({"url": url, **kwargs})
                    return RemoteProbeResult(
                        status="ok",
                        transport=str(kwargs.get("preferred_transport") or TRANSPORT_STREAMABLE_HTTP),
                        tools=("t1",),
                    )

                def _probe_finished(expected_count: int) -> bool:
                    return len(calls) == expected_count and (
                        mf._probe_worker is None or not mf._probe_worker.isRunning()
                    )

                with patch("app.ui.gateway_add_wizard.probe_remote_mcp_url", side_effect=fake_remote_probe):
                    mf.test_connection()
                    self.assertTrue(_pump_until(self.app, lambda: _probe_finished(1)))
                self.assertEqual(calls[-1].get("bearer_token", ""), "")
                self.assertFalse(calls[-1].get("headers"))
                self.assertEqual(calls[-1].get("preferred_transport"), TRANSPORT_STREAMABLE_HTTP)

                # UI must still keep the previously entered token when switching back to Bearer
                mf.auth_combo.setCurrentIndex(mf.auth_combo.findData(AUTH_BEARER))
                self.assertEqual(mf.bearer_edit.text(), "dummy-bearer-123")

                with patch("app.ui.gateway_add_wizard.probe_remote_mcp_url", side_effect=fake_remote_probe):
                    mf.test_connection()
                    self.assertTrue(_pump_until(self.app, lambda: _probe_finished(2)))
                self.assertEqual(calls[-1].get("bearer_token"), "dummy-bearer-123")
                self.assertFalse(calls[-1].get("headers"))

                # 2) Headers mode passes ONLY active headers, NOT hidden bearer_edit
                mf.auth_combo.setCurrentIndex(mf.auth_combo.findData(AUTH_HEADERS))
                mf.headers_editor.add_row(key="X-Api-Key", value="dummy-hdr-456", is_secret=True)
                with patch("app.ui.gateway_add_wizard.probe_remote_mcp_url", side_effect=fake_remote_probe):
                    mf.test_connection()
                    self.assertTrue(_pump_until(self.app, lambda: _probe_finished(3)))
                self.assertEqual(calls[-1].get("bearer_token", ""), "")
                self.assertEqual(calls[-1].get("headers"), {"X-Api-Key": "dummy-hdr-456"})

                # 3) Switching transport to SSE forwards preferred_transport=SSE; bearer ignores hidden headers
                mf.transport_bar.set_current(TRANSPORT_SSE)
                mf.auth_combo.setCurrentIndex(mf.auth_combo.findData(AUTH_BEARER))
                with patch("app.ui.gateway_add_wizard.probe_remote_mcp_url", side_effect=fake_remote_probe):
                    mf.test_connection()
                    self.assertTrue(_pump_until(self.app, lambda: _probe_finished(4)))
                self.assertEqual(calls[-1].get("preferred_transport"), TRANSPORT_SSE)
                self.assertEqual(calls[-1].get("bearer_token"), "dummy-bearer-123")
                self.assertFalse(calls[-1].get("headers"))

                # 4) OAuth mode uses bound OAuth secret only, NOT hidden bearer_edit or headers
                async def fake_oauth(url: str, *, server_id: str, secret_store: SecretStore, **kwargs: object):
                    st = SecretStoreOAuthTokenStorage(secret_store, server_id)
                    await st.set_tokens(OAuthToken(access_token="dummy-oauth-tok"))
                    return RemoteProbeResult(status="ok", tools=("o1",)), SecretStore.secret_ref(
                        "external_oauth", f"gateway_{server_id}_bearer"
                    )

                with patch("app.ui.gateway_add_wizard.run_upstream_oauth_flow", side_effect=fake_oauth):
                    mf._run_oauth()
                    self.assertTrue(_pump_until(self.app, lambda: mf.oauth_btn.isEnabled() and bool(mf._oauth_secret_ref)))

                mf.auth_combo.setCurrentIndex(mf.auth_combo.findData(AUTH_UI_OAUTH))
                with patch("app.ui.gateway_add_wizard.probe_remote_mcp_url", side_effect=fake_remote_probe):
                    mf.test_connection()
                    self.assertTrue(_pump_until(self.app, lambda: len(calls) == 5))
                self.assertEqual(calls[-1].get("bearer_token"), "dummy-oauth-tok")
                self.assertFalse(calls[-1].get("headers"))

                # 5) Stdio calls probe_stdio_mcp_server only, never remote probe
                mf.transport_bar.set_current(TRANSPORT_STDIO)
                mf.cmd_edit.setText("python")
                stdio_calls: list[str] = []

                async def fake_stdio(cmd: str, args=(), **kwargs: object) -> RemoteProbeResult:
                    stdio_calls.append(cmd)
                    return RemoteProbeResult(status="ok", transport=TRANSPORT_STDIO, tools=("s1",))

                with (
                    patch("app.ui.gateway_add_wizard.probe_remote_mcp_url", side_effect=AssertionError("Remote probe leaked")),
                    patch("app.ui.gateway_add_wizard.probe_stdio_mcp_server", side_effect=fake_stdio),
                ):
                    mf.test_connection()
                    self.assertTrue(_pump_until(self.app, lambda: len(stdio_calls) == 1))
            finally:
                wiz.close()

    def test_p1_01_ssrf_and_url_change_blocks_saved_secret_leak(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            store = self._new_store(Path(td))
            prof = UpstreamServerProfile(
                server_id="saved_srv",
                name="Saved Remote",
                transport=TRANSPORT_STREAMABLE_HTTP,
                url="https://trusted.example/mcp",
                auth_mode=AUTH_BEARER,
                approved_by_owner=True,
                enabled=False,
            )
            self.assertEqual(store.upsert(prof, bearer_token="dummy-saved-secret"), [])
            stored = store.get("saved_srv")
            assert stored is not None

            dlg = GatewayServerDialog(store, existing=stored, is_new=False)
            try:
                mf = dlg.form
                # Changing URL on existing profile MUST NOT send saved bearer token without re-entry
                mf.url_edit.setText("https://evil.example/mcp")
                with (
                    patch.object(SilentMessageBox, "warning"),
                    patch("app.ui.gateway_add_wizard.probe_remote_mcp_url") as probe_mock,
                ):
                    mf.test_connection()
                    _pump_until(self.app, lambda: not mf.probe_status_lbl.isHidden(), timeout=1.0)
                    probe_mock.assert_not_called()
                self.assertEqual(mf.probe_status_lbl.objectName(), "ModalStatusErr")

                # Same check for saved Headers secret when URL changes
                hdr_prof = UpstreamServerProfile(
                    server_id="saved_hdr",
                    name="Saved Headers",
                    transport=TRANSPORT_STREAMABLE_HTTP,
                    url="https://trusted-hdr.example/mcp",
                    auth_mode=AUTH_HEADERS,
                    approved_by_owner=True,
                    enabled=False,
                )
                self.assertEqual(store.upsert(hdr_prof, secret_headers={"X-Secret": "dummy-hdr-secret"}), [])
                stored_hdr = store.get("saved_hdr")
                assert stored_hdr is not None
                dlg_hdr = GatewayServerDialog(store, existing=stored_hdr, is_new=False)
                try:
                    dlg_hdr.form.url_edit.setText("https://other-hdr.example/mcp")
                    with (
                        patch.object(SilentMessageBox, "warning"),
                        patch("app.ui.gateway_add_wizard.probe_remote_mcp_url") as probe_mock2,
                    ):
                        dlg_hdr.form.test_connection()
                        _pump_until(self.app, lambda: not dlg_hdr.form.probe_status_lbl.isHidden(), timeout=1.0)
                        probe_mock2.assert_not_called()
                finally:
                    dlg_hdr.close()

                # Real SSRF validation fail-closed with metadata IP
                mf.url_edit.setText("http://169.254.169.254/latest/meta-data/")
                mf.auth_combo.setCurrentIndex(mf.auth_combo.findData(AUTH_NONE))
                with patch("httpx2.AsyncClient") as client_mock:
                    mf.test_connection()
                    self.assertTrue(
                        _pump_until(
                            self.app,
                            lambda: mf.probe_status_lbl.objectName() == "ModalStatusErr",
                        )
                    )
                    client_mock.assert_not_called()
            finally:
                dlg.close()

    # ------------------------------------------------------------------ P1-02
    def test_p1_02_oauth_checks_existing_id_and_isolates_staging_from_cancel(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            store = self._new_store(Path(td))
            existing = UpstreamServerProfile(
                server_id="dup_srv",
                name="Existing Dup",
                transport=TRANSPORT_STREAMABLE_HTTP,
                url="https://dup.example/mcp",
                auth_mode=AUTH_BEARER,
                approved_by_owner=True,
                enabled=False,
            )
            self.assertEqual(store.upsert(existing, bearer_token="existing-secret-orig"), [])
            st_orig = SecretStoreOAuthTokenStorage(store.secrets, "dup_srv")

            async def seed_orig() -> None:
                await st_orig.set_tokens(OAuthToken(access_token="existing-secret-orig"))
                await st_orig.set_client_info(
                    OAuthClientInformationFull(
                        client_id="orig-cid",
                        redirect_uris=["http://127.0.0.1:9999/callback"],  # type: ignore[list-item]
                    )
                )

            asyncio.run(seed_orig())

            # 1) New server reusing existing ID must refuse BEFORE calling run_upstream_oauth_flow
            wiz_dup = AddMcpServerWizard(store)
            try:
                mf = wiz_dup.manual_form
                mf.name_edit.setText("dup_srv")
                mf.url_edit.setText("https://new-attacker.example/mcp")
                mf.auth_combo.setCurrentIndex(mf.auth_combo.findData(AUTH_UI_OAUTH))
                with (
                    patch.object(SilentMessageBox, "warning") as warn_mock,
                    patch("app.ui.gateway_add_wizard.run_upstream_oauth_flow") as oauth_mock,
                ):
                    mf._run_oauth()
                    warn_mock.assert_called_once()
                    oauth_mock.assert_not_called()
                self.assertEqual(
                    store.secrets.get_secret("external_oauth", "gateway_dup_srv_bearer"),
                    "existing-secret-orig",
                )
            finally:
                wiz_dup.close()

            # 2) New server stages into isolated key; reject() cleans up staging secrets
            captured_sids: list[str] = []

            async def fake_oauth_stage(url: str, *, server_id: str, secret_store: SecretStore, **kwargs: object):
                captured_sids.append(server_id)
                st = SecretStoreOAuthTokenStorage(secret_store, server_id)
                await st.set_tokens(OAuthToken(access_token="dummy-staged-new"))
                return RemoteProbeResult(status="ok"), SecretStore.secret_ref(
                    "external_oauth", f"gateway_{server_id}_bearer"
                )

            wiz_new = AddMcpServerWizard(store)
            try:
                mf2 = wiz_new.manual_form
                mf2.name_edit.setText("Fresh OAuth")
                mf2.url_edit.setText("https://fresh.example/mcp")
                mf2.auth_combo.setCurrentIndex(mf2.auth_combo.findData(AUTH_UI_OAUTH))
                with patch("app.ui.gateway_add_wizard.run_upstream_oauth_flow", side_effect=fake_oauth_stage):
                    mf2._run_oauth()
                    self.assertTrue(_pump_until(self.app, lambda: len(captured_sids) == 1 and bool(mf2._oauth_secret_ref)))
                stage_id = captured_sids[0]
                self.assertNotEqual(stage_id, "fresh_oauth")
                self.assertIsNone(store.secrets.get_secret("external_oauth", "gateway_fresh_oauth_bearer"))
                self.assertEqual(
                    store.secrets.get_secret("external_oauth", f"gateway_{stage_id}_bearer"),
                    "dummy-staged-new",
                )
                wiz_new.reject()
                self.assertIsNone(store.secrets.get_secret("external_oauth", f"gateway_{stage_id}_bearer"))
                self.assertIsNone(store.secrets.get_secret("external_oauth", "gateway_fresh_oauth_bearer"))
            finally:
                wiz_new.close()

            # 3) Edit existing server: OAuth does NOT overwrite old token until Save; Cancel restores/keeps old; Save promotes
            stored_dup = store.get("dup_srv")
            assert stored_dup is not None
            dlg_edit = GatewayServerDialog(store, existing=stored_dup, is_new=False)
            try:
                dlg_edit.form.auth_combo.setCurrentIndex(dlg_edit.form.auth_combo.findData(AUTH_UI_OAUTH))
                with patch("app.ui.gateway_add_wizard.run_upstream_oauth_flow", side_effect=fake_oauth_stage):
                    dlg_edit.form._run_oauth()
                    self.assertTrue(
                        _pump_until(self.app, lambda: len(captured_sids) == 2 and dlg_edit.form.oauth_btn.isEnabled())
                    )
                # Before saving, existing dup_srv token must remain unchanged
                self.assertEqual(
                    store.secrets.get_secret("external_oauth", "gateway_dup_srv_bearer"),
                    "existing-secret-orig",
                )
                dlg_edit.reject()
                self.assertEqual(
                    store.secrets.get_secret("external_oauth", "gateway_dup_srv_bearer"),
                    "existing-secret-orig",
                )
                self.assertIsNone(store.secrets.get_secret("external_oauth", f"gateway_{captured_sids[1]}_bearer"))
            finally:
                dlg_edit.close()

            dlg_edit_save = GatewayServerDialog(store, existing=stored_dup, is_new=False)
            try:
                dlg_edit_save.form.auth_combo.setCurrentIndex(dlg_edit_save.form.auth_combo.findData(AUTH_UI_OAUTH))
                with patch("app.ui.gateway_add_wizard.run_upstream_oauth_flow", side_effect=fake_oauth_stage):
                    dlg_edit_save.form._run_oauth()
                    self.assertTrue(
                        _pump_until(
                            self.app,
                            lambda: len(captured_sids) == 3 and dlg_edit_save.form.oauth_btn.isEnabled(),
                        )
                    )
                saved = dlg_edit_save.form.save_to_store()
                assert saved is not None
                self.assertEqual(
                    store.secrets.get_secret("external_oauth", "gateway_dup_srv_bearer"),
                    "dummy-staged-new",
                )
                self.assertIsNone(store.secrets.get_secret("external_oauth", f"gateway_{captured_sids[2]}_bearer"))
            finally:
                dlg_edit_save.close()

    def test_p1_02_oauth_invalidates_on_url_or_id_change_and_workers_cancel_on_close(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            store = self._new_store(Path(td))
            wiz = AddMcpServerWizard(store)
            try:
                mf = wiz.manual_form
                mf.name_edit.setText("Bound Srv")
                mf.id_edit.setText("srv_x")
                mf.url_edit.setText("https://a.example/mcp")
                mf.auth_combo.setCurrentIndex(mf.auth_combo.findData(AUTH_UI_OAUTH))

                staged_ids: list[str] = []

                async def quick_oauth(url: str, *, server_id: str, secret_store: SecretStore, **kwargs: object):
                    staged_ids.append(server_id)
                    st = SecretStoreOAuthTokenStorage(secret_store, server_id)
                    await st.set_tokens(OAuthToken(access_token="dummy-bound-tok"))
                    return RemoteProbeResult(status="ok"), SecretStore.secret_ref(
                        "external_oauth", f"gateway_{server_id}_bearer"
                    )

                with patch("app.ui.gateway_add_wizard.run_upstream_oauth_flow", side_effect=quick_oauth):
                    mf._run_oauth()
                    self.assertTrue(_pump_until(self.app, lambda: len(staged_ids) == 1 and bool(mf._oauth_secret_ref)))

                # Changing URL invalidates staged binding & cleans staging secret
                mf.url_edit.setText("https://b.example/mcp")
                self.assertEqual(mf._oauth_secret_ref, "")
                self.assertIsNone(store.secrets.get_secret("external_oauth", f"gateway_{staged_ids[0]}_bearer"))

                # Re-run on URL b, then change server_id -> invalidates again
                with patch("app.ui.gateway_add_wizard.run_upstream_oauth_flow", side_effect=quick_oauth):
                    mf._run_oauth()
                    self.assertTrue(_pump_until(self.app, lambda: len(staged_ids) == 2 and bool(mf._oauth_secret_ref)))
                mf.id_edit.setText("srv_y")
                mf.id_edit.textEdited.emit("srv_y")
                self.assertEqual(mf._oauth_secret_ref, "")
                self.assertIsNone(store.secrets.get_secret("external_oauth", f"gateway_{staged_ids[1]}_bearer"))

                # Launch slow workers and close dialog -> workers exit cleanly without QThread crash
                async def slow_oauth(
                    url: str,
                    *,
                    server_id: str,
                    secret_store: SecretStore,
                    cancel_event: threading.Event | None = None,
                    **kwargs: object,
                ):
                    for _ in range(300):
                        if cancel_event is not None and cancel_event.is_set():
                            raise asyncio.CancelledError()
                        await asyncio.sleep(0.05)
                    return RemoteProbeResult(status="error"), ""

                async def slow_probe(url: str, **kwargs: object):
                    await asyncio.sleep(15.0)
                    return RemoteProbeResult(status="error")

                mf.auth_combo.setCurrentIndex(mf.auth_combo.findData(AUTH_NONE))
                with (
                    patch("app.ui.gateway_add_wizard.run_upstream_oauth_flow", side_effect=slow_oauth),
                    patch("app.ui.gateway_add_wizard.probe_remote_mcp_url", side_effect=slow_probe),
                ):
                    mf._run_oauth()
                    mf.test_connection()
                    self.assertTrue(mf._oauth_worker is not None and mf._oauth_worker.isRunning())
                    self.assertTrue(mf._probe_worker is not None and mf._probe_worker.isRunning())
                    wiz.close()
                    self.assertTrue(mf._oauth_worker is None or not mf._oauth_worker.isRunning())
                    self.assertTrue(mf._probe_worker is None or not mf._probe_worker.isRunning())
            finally:
                wiz.close()

    # ------------------------------------------------------------------ P2-01
    def test_p2_01_batch_import_prevalidation_retry_cancel_and_rollback(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            store = self._new_store(Path(td))

            # 1) Valid 1st + Invalid 2nd server -> ZERO saved; retry after fixing -> BOTH saved
            bad_batch = json.dumps({
                "mcpServers": {
                    "srv_first": {"url": "https://first.example/mcp"},
                    "srv_second": {"url": "http://insecure.example/mcp"},  # non-local HTTP rejected by SSRF check
                }
            })
            wiz = AddMcpServerWizard(store, initial_mode=AddMcpServerWizard.MODE_JSON)
            try:
                wiz.json_edit.setPlainText(bad_batch)
                wiz._on_primary_clicked()
                self.assertTrue(wiz._in_review)
                wiz.rev_confirm_chk.setChecked(True)
                with patch.object(SilentMessageBox, "warning") as warn_mock:
                    wiz._on_primary_clicked()
                    warn_mock.assert_called_once()
                self.assertEqual(wiz.saved_server_ids, [])
                self.assertEqual(store.list_profiles(), [])

                # Fix 2nd server in Review UI and retry -> succeeds cleanly for both
                wiz._load_review_item(1)
                wiz.rev_target_edit.setText("https://second.example/mcp")
                wiz._on_primary_clicked()
                self.assertEqual(wiz.saved_server_ids, ["srv_first", "srv_second"])
                self.assertIsNotNone(store.get("srv_first"))
                self.assertIsNotNone(store.get("srv_second"))
            finally:
                wiz.close()

            # 2) ID conflict against store & duplicate ID within batch -> ZERO saved
            wiz_dup = AddMcpServerWizard(store, initial_mode=AddMcpServerWizard.MODE_JSON)
            try:
                batch_dup = json.dumps({
                    "mcpServers": {
                        "fresh_one": {"url": "https://fresh1.example/mcp"},
                        "fresh_two": {"url": "https://fresh2.example/mcp"},
                    }
                })
                wiz_dup.json_edit.setPlainText(batch_dup)
                wiz_dup._on_primary_clicked()
                # Change 2nd item ID to collide with 1st item -> duplicate inside batch
                wiz_dup._load_review_item(1)
                wiz_dup.rev_id_edit.setText("fresh_one")
                wiz_dup.rev_confirm_chk.setChecked(True)
                with patch.object(SilentMessageBox, "warning") as warn_dup1:
                    wiz_dup._on_primary_clicked()
                    warn_dup1.assert_called_once()
                self.assertIsNone(store.get("fresh_one"))
                self.assertIsNone(store.get("fresh_two"))

                # Change 2nd item ID to existing srv_first -> conflict against store
                wiz_dup.rev_id_edit.setText("srv_first")
                with patch.object(SilentMessageBox, "warning") as warn_dup2:
                    wiz_dup._on_primary_clicked()
                    warn_dup2.assert_called_once()
                self.assertIsNone(store.get("fresh_one"))

                # Fix ID then cancel -> nothing written
                wiz_dup.rev_id_edit.setText("fresh_two")
                wiz_dup.reject()
                self.assertIsNone(store.get("fresh_one"))
                self.assertIsNone(store.get("fresh_two"))
            finally:
                wiz_dup.close()

            # 3) Storage / SecretStore failure on 2nd server rolls back 1st server & preserves existing servers
            orig_set_secret = store.secrets.set_secret
            write_count = 0

            def flaky_set_secret(ns: str, key: str, value: str) -> None:
                nonlocal write_count
                write_count += 1
                if "batch_b" in key:
                    raise SecretStoreError("simulated vault write error")
                orig_set_secret(ns, key, value)

            batch_sec = json.dumps({
                "mcpServers": {
                    "batch_a": {"command": "python", "args": ["-m", "a"], "env": {"API_KEY": "dummy-sec-a"}},
                    "batch_b": {"command": "python", "args": ["-m", "b"], "env": {"API_KEY": "dummy-sec-b"}},
                }
            })
            wiz_fail = AddMcpServerWizard(store, initial_mode=AddMcpServerWizard.MODE_JSON)
            try:
                wiz_fail.json_edit.setPlainText(batch_sec)
                wiz_fail._on_primary_clicked()
                wiz_fail.rev_import_secrets_chk.setChecked(True)
                wiz_fail.rev_confirm_chk.setChecked(True)
                with (
                    patch.object(store.secrets, "set_secret", side_effect=flaky_set_secret),
                    patch.object(SilentMessageBox, "warning") as warn_fail,
                ):
                    wiz_fail._on_primary_clicked()
                    warn_fail.assert_called_once()
                self.assertEqual(wiz_fail.saved_server_ids, [])
                self.assertIsNone(store.get("batch_a"))
                self.assertIsNone(store.get("batch_b"))
                self.assertIsNone(store.secrets.get_secret("api", "gateway_batch_a_env_API_KEY"))
                # Pre-existing servers remain untouched
                self.assertIsNotNone(store.get("srv_first"))
                self.assertIsNotNone(store.get("srv_second"))
            finally:
                wiz_fail.close()

            # 4) GatewayConfigStore.save() failure rolls back profiles AND secrets
            wiz_save_fail = AddMcpServerWizard(store, initial_mode=AddMcpServerWizard.MODE_JSON)
            try:
                wiz_save_fail.json_edit.setPlainText(batch_sec)
                wiz_save_fail._on_primary_clicked()
                wiz_save_fail.rev_import_secrets_chk.setChecked(True)
                wiz_save_fail.rev_confirm_chk.setChecked(True)
                with (
                    patch.object(store, "save", side_effect=OSError("simulated disk write failure")),
                    patch.object(SilentMessageBox, "warning") as warn_disk,
                ):
                    wiz_save_fail._on_primary_clicked()
                    warn_disk.assert_called_once()
                self.assertEqual(wiz_save_fail.saved_server_ids, [])
                self.assertIsNone(store.get("batch_a"))
                self.assertIsNone(store.get("batch_b"))
                self.assertIsNone(store.secrets.get_secret("api", "gateway_batch_a_env_API_KEY"))
                self.assertIsNone(store.secrets.get_secret("api", "gateway_batch_b_env_API_KEY"))
                self.assertIsNotNone(store.get("srv_first"))
            finally:
                wiz_save_fail.close()


if __name__ == "__main__":
    unittest.main()
