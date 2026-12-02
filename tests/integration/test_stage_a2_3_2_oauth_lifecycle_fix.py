"""RED/GREEN regression tests for Stage A2.3.2 OAuth staging cleanup & transactional promotion."""
from __future__ import annotations

import os

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import asyncio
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


def _all_external_oauth_keys(secrets: SecretStore) -> dict[str, str | None]:
    return {
        k: secrets.get_secret("external_oauth", k)
        for _ns, k in secrets.list_keys("external_oauth")
    }


def _staging_keys(secrets: SecretStore) -> list[str]:
    return [k for _ns, k in secrets.list_keys("external_oauth") if "staging_" in k]


class StageA232OAuthLifecycleTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self) -> None:
        i18n.set_language(LANG_RU)
        theme.apply(self.app, theme.THEME_DARK)

    def _new_store(self, root: Path) -> GatewayConfigStore:
        secrets = SecretStore(root / "secrets")
        return GatewayConfigStore(root / "gateway" / "servers.json", secret_store=secrets)

    def test_oauth_cancel_after_client_info_cleans_staging_and_blocks_late_writes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            store = self._new_store(Path(td))

            # Seed an unrelated existing server whose credentials MUST remain untouched
            existing = UpstreamServerProfile(
                server_id="existing_oauth",
                name="Existing OAuth",
                transport=TRANSPORT_STREAMABLE_HTTP,
                url="https://existing.example/mcp",
                auth_mode=AUTH_BEARER,
                auth_secret_ref=SecretStore.secret_ref("external_oauth", "gateway_existing_oauth_bearer"),
                approved_by_owner=True,
                enabled=False,
            )
            self.assertEqual(store.upsert(existing), [])
            existing_storage = SecretStoreOAuthTokenStorage(store.secrets, "existing_oauth")

            async def _seed_existing() -> None:
                await existing_storage.set_client_info(
                    OAuthClientInformationFull(
                        client_id="existing-cid",
                        redirect_uris=["http://127.0.0.1:8123/callback"],  # type: ignore[list-item]
                    )
                )
                await existing_storage.set_tokens(OAuthToken(access_token="existing-tok-val"))

            asyncio.run(_seed_existing())
            expected_existing_snap = existing_storage.snapshot()

            # 1) Mock writes temporary client_info then waits; dialog closes before completion
            wrote_client_info = threading.Event()
            seen_sids: list[str] = []

            async def oauth_writes_client_then_waits(
                url: str,
                *,
                server_id: str,
                secret_store: SecretStore,
                cancel_event: threading.Event | None = None,
                **kwargs: object,
            ):
                seen_sids.append(server_id)
                st = SecretStoreOAuthTokenStorage(secret_store, server_id, cancel_event=cancel_event)  # type: ignore[call-arg]
                await st.set_client_info(
                    OAuthClientInformationFull(
                        client_id="dummy-temp-cid",
                        redirect_uris=["http://127.0.0.1:9123/callback"],  # type: ignore[list-item]
                    )
                )
                wrote_client_info.set()
                try:
                    for _ in range(300):
                        if cancel_event is not None and cancel_event.is_set():
                            raise asyncio.CancelledError("cancelled by dialog close")
                        await asyncio.sleep(0.05)
                finally:
                    # Simulate a delayed attempt to write tokens after cancellation
                    if cancel_event is not None and cancel_event.is_set():
                        try:
                            await st.set_tokens(OAuthToken(access_token="dummy-late-tok"))
                        except asyncio.CancelledError:
                            pass
                return RemoteProbeResult(status="error"), ""

            wiz = AddMcpServerWizard(store)
            try:
                mf = wiz.manual_form
                mf.name_edit.setText("New OAuth Srv")
                mf.url_edit.setText("https://new-oauth.example/mcp")
                mf.auth_combo.setCurrentIndex(mf.auth_combo.findData(AUTH_UI_OAUTH))
                with patch("app.ui.gateway_add_wizard.run_upstream_oauth_flow", side_effect=oauth_writes_client_then_waits):
                    mf._run_oauth()
                    self.assertTrue(_pump_until(self.app, wrote_client_info.is_set))
                    # Staging key must exist right before cancel/close
                    self.assertTrue(len(_staging_keys(store.secrets)) >= 1)
                    wiz.close()
                self.assertTrue(mf._oauth_worker is None or not mf._oauth_worker.isRunning())
                self.assertEqual(_staging_keys(store.secrets), [])
                self.assertEqual(existing_storage.snapshot(), expected_existing_snap)
            finally:
                wiz.close()

            # 2) Same flow while editing existing server via GatewayServerDialog
            wrote_client_info.clear()
            dlg = GatewayServerDialog(store, existing=store.get("existing_oauth"), is_new=False)
            try:
                with patch("app.ui.gateway_add_wizard.run_upstream_oauth_flow", side_effect=oauth_writes_client_then_waits):
                    dlg.form._run_oauth()
                    self.assertTrue(_pump_until(self.app, wrote_client_info.is_set))
                    self.assertTrue(len(_staging_keys(store.secrets)) >= 1)
                    dlg.reject()
                self.assertTrue(dlg.form._oauth_worker is None or not dlg.form._oauth_worker.isRunning())
                self.assertEqual(_staging_keys(store.secrets), [])
                self.assertEqual(existing_storage.snapshot(), expected_existing_snap)
            finally:
                dlg.close()

            # 3) Direct SecretStoreOAuthTokenStorage blocks writes once cancel_event is set
            ev = threading.Event()
            ev.set()
            blocked_st = SecretStoreOAuthTokenStorage(store.secrets, "staging_direct", cancel_event=ev)  # type: ignore[call-arg]

            async def _try_late_writes() -> None:
                with self.assertRaises(asyncio.CancelledError):
                    await blocked_st.set_client_info(
                        OAuthClientInformationFull(
                            client_id="late-cid",
                            redirect_uris=["http://127.0.0.1:9999/callback"],  # type: ignore[list-item]
                        )
                    )
                with self.assertRaises(asyncio.CancelledError):
                    await blocked_st.set_tokens(OAuthToken(access_token="late-tok"))

            asyncio.run(_try_late_writes())
            self.assertEqual(_staging_keys(store.secrets), [])

            # 4) Exception raised mid-flow after client_info must leave zero staging keys
            async def oauth_writes_client_then_raises(url: str, *, server_id: str, secret_store: SecretStore, **kwargs):
                st = SecretStoreOAuthTokenStorage(secret_store, server_id)
                await st.set_client_info(
                    OAuthClientInformationFull(
                        client_id="err-cid",
                        redirect_uris=["http://127.0.0.1:9124/callback"],  # type: ignore[list-item]
                    )
                )
                raise RuntimeError("boom during oauth callback")

            wiz_err = AddMcpServerWizard(store)
            try:
                mf_e = wiz_err.manual_form
                mf_e.name_edit.setText("Err OAuth")
                mf_e.url_edit.setText("https://err-oauth.example/mcp")
                mf_e.auth_combo.setCurrentIndex(mf_e.auth_combo.findData(AUTH_UI_OAUTH))
                with patch("app.ui.gateway_add_wizard.run_upstream_oauth_flow", side_effect=oauth_writes_client_then_raises):
                    mf_e._run_oauth()
                    self.assertTrue(_pump_until(self.app, lambda: mf_e.oauth_btn.isEnabled()))
                self.assertEqual(_staging_keys(store.secrets), [])
            finally:
                wiz_err.close()

            # 5) Changing URL or ID mid-flow after client_info cancels worker & cleans staging
            wrote_client_info.clear()
            wiz_chg = AddMcpServerWizard(store)
            try:
                mf_c = wiz_chg.manual_form
                mf_c.name_edit.setText("Chg OAuth")
                mf_c.id_edit.setText("chg_a")
                mf_c.url_edit.setText("https://a.example/mcp")
                mf_c.auth_combo.setCurrentIndex(mf_c.auth_combo.findData(AUTH_UI_OAUTH))
                with patch("app.ui.gateway_add_wizard.run_upstream_oauth_flow", side_effect=oauth_writes_client_then_waits):
                    mf_c._run_oauth()
                    self.assertTrue(_pump_until(self.app, wrote_client_info.is_set))
                    mf_c.url_edit.setText("https://b.example/mcp")
                    self.app.processEvents()
                self.assertEqual(_staging_keys(store.secrets), [])

                wrote_client_info.clear()
                with patch("app.ui.gateway_add_wizard.run_upstream_oauth_flow", side_effect=oauth_writes_client_then_waits):
                    mf_c._run_oauth()
                    self.assertTrue(_pump_until(self.app, wrote_client_info.is_set))
                    mf_c.id_edit.setText("chg_b")
                    mf_c.id_edit.textEdited.emit("chg_b")
                    self.app.processEvents()
                self.assertEqual(_staging_keys(store.secrets), [])
            finally:
                wiz_chg.close()

    def test_oauth_save_promote_failure_at_each_stage_rolls_back_redacts_and_allows_retry(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            store = self._new_store(Path(td))
            prof = UpstreamServerProfile(
                server_id="oauth_srv",
                name="OAuth Target",
                transport=TRANSPORT_STREAMABLE_HTTP,
                url="https://oauth.example/mcp",
                auth_mode=AUTH_BEARER,
                auth_secret_ref=SecretStore.secret_ref("external_oauth", "gateway_oauth_srv_bearer"),
                approved_by_owner=True,
                enabled=False,
            )
            self.assertEqual(store.upsert(prof), [])
            target_st = SecretStoreOAuthTokenStorage(store.secrets, "oauth_srv")

            async def _seed() -> None:
                await target_st.set_client_info(
                    OAuthClientInformationFull(
                        client_id="old-cid-secret",
                        redirect_uris=["http://127.0.0.1:8125/callback"],  # type: ignore[list-item]
                    )
                )
                await target_st.set_tokens(OAuthToken(access_token="old-tok-secret"))

            asyncio.run(_seed())
            old_snap = target_st.snapshot()
            self.assertEqual(store.secrets.get_secret("external_oauth", "gateway_oauth_srv_bearer"), "old-tok-secret")

            stored = store.get("oauth_srv")
            assert stored is not None
            dlg = GatewayServerDialog(store, existing=stored, is_new=False)
            try:
                async def fake_ok_oauth(url: str, *, server_id: str, secret_store: SecretStore, **kwargs):
                    st = SecretStoreOAuthTokenStorage(secret_store, server_id)
                    await st.set_client_info(
                        OAuthClientInformationFull(
                            client_id="dummy-new-cid-xyz",
                            redirect_uris=["http://127.0.0.1:9125/callback"],  # type: ignore[list-item]
                        )
                    )
                    await st.set_tokens(OAuthToken(access_token="dummy-new-tok-xyz"))
                    return RemoteProbeResult(status="ok"), SecretStore.secret_ref(
                        "external_oauth", f"gateway_{server_id}_bearer"
                    )

                with patch("app.ui.gateway_add_wizard.run_upstream_oauth_flow", side_effect=fake_ok_oauth):
                    dlg.form._run_oauth()
                    self.assertTrue(_pump_until(self.app, lambda: dlg.form.oauth_btn.isEnabled() and bool(dlg.form._oauth_staging_id)))

                # Failure 1..3: Fail writing each target OAuth key during promote
                orig_set_secret = store.secrets.set_secret
                secret_substrings = ("dummy-new-tok-xyz", "dummy-new-cid-xyz", "old-tok-secret", "old-cid-secret")

                for fail_key in (
                    "gateway_oauth_srv_oauth_tokens",
                    "gateway_oauth_srv_oauth_client",
                    "gateway_oauth_srv_bearer",
                ):
                    def fail_on_key(ns: str, key: str, value: str, *, target_k: str = fail_key) -> None:
                        if key == target_k:
                            raise SecretStoreError(f"write failed on {target_k}: dummy-new-tok-xyz dummy-new-cid-xyz")
                        orig_set_secret(ns, key, value)

                    with (
                        patch.object(store.secrets, "set_secret", side_effect=fail_on_key),
                        patch.object(SilentMessageBox, "warning") as warn_mock,
                    ):
                        res = dlg.form.save_to_store()
                    self.assertIsNone(res)
                    warn_mock.assert_called_once()
                    warn_msg = str(warn_mock.call_args.args[2])
                    for leaked in secret_substrings:
                        self.assertNotIn(leaked, warn_msg)
                    # Pre-existing target credentials untouched/restored and staging kept for retry
                    self.assertEqual(target_st.snapshot(), old_snap)
                    self.assertTrue(bool(dlg.form._oauth_staging_id))
                    self.assertTrue(len(_staging_keys(store.secrets)) == 3)

                # Failure 4: Fail GatewayConfigStore.save() after promote
                with (
                    patch.object(store, "save", side_effect=OSError("disk full dummy-new-tok-xyz")),
                    patch.object(SilentMessageBox, "warning") as warn_save,
                ):
                    res_disk = dlg.form.save_to_store()
                self.assertIsNone(res_disk)
                warn_save.assert_called_once()
                self.assertNotIn("dummy-new-tok-xyz", str(warn_save.call_args.args[2]))
                self.assertEqual(target_st.snapshot(), old_snap)
                self.assertTrue(bool(dlg.form._oauth_staging_id))
                self.assertTrue(len(_staging_keys(store.secrets)) == 3)

                # Failure 5: promote_to raises directly
                with (
                    patch.object(
                        SecretStoreOAuthTokenStorage,
                        "promote_to",
                        side_effect=RuntimeError("promote boom dummy-new-tok-xyz"),
                    ),
                    patch.object(SilentMessageBox, "warning") as warn_prom,
                ):
                    res_prom = dlg.form.save_to_store()
                self.assertIsNone(res_prom)
                warn_prom.assert_called_once()
                self.assertNotIn("dummy-new-tok-xyz", str(warn_prom.call_args.args[2]))
                self.assertEqual(target_st.snapshot(), old_snap)

                # Retry save without injected failures -> succeeds cleanly & cleans staging
                saved = dlg.form.save_to_store()
                assert saved is not None
                self.assertEqual(
                    store.secrets.get_secret("external_oauth", "gateway_oauth_srv_bearer"),
                    "dummy-new-tok-xyz",
                )
                self.assertEqual(_staging_keys(store.secrets), [])

                # Re-running OAuth after earlier errors also works cleanly
                async def fake_ok_oauth2(url: str, *, server_id: str, secret_store: SecretStore, **kwargs):
                    st = SecretStoreOAuthTokenStorage(secret_store, server_id)
                    await st.set_tokens(OAuthToken(access_token="dummy-retry-tok-999"))
                    return RemoteProbeResult(status="ok"), SecretStore.secret_ref(
                        "external_oauth", f"gateway_{server_id}_bearer"
                    )

                with patch("app.ui.gateway_add_wizard.run_upstream_oauth_flow", side_effect=fake_ok_oauth2):
                    dlg.form._run_oauth()
                    self.assertTrue(_pump_until(self.app, lambda: dlg.form.oauth_btn.isEnabled() and bool(dlg.form._oauth_staging_id)))
                saved2 = dlg.form.save_to_store()
                assert saved2 is not None
                self.assertEqual(
                    store.secrets.get_secret("external_oauth", "gateway_oauth_srv_bearer"),
                    "dummy-retry-tok-999",
                )
                self.assertEqual(_staging_keys(store.secrets), [])
            finally:
                dlg.close()


if __name__ == "__main__":
    unittest.main()
