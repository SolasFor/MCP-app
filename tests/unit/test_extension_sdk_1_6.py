"""Unit, backward-compatibility, and security tests for Extension SDK 1.6."""
from __future__ import annotations

from pathlib import Path
import tempfile
import unittest
import zipfile

from app.core.redaction import SecretRedactor
from app.core.secret_store import SecretStore
from backend.extensions.contributions import ExtensionContributionRegistry
from backend.extensions.manager import ExtensionManager, _BucketLimiter
from backend.extensions.models import (
    ExtensionManifest,
    ExtensionSupportedActionSpec,
    InstalledExtension,
    supports_navigation_v16,
)
from backend.extensions.packaging import file_sha256
from backend.extensions.store import ExtensionStore
from backend.extensions.ui_schema import (
    UiSchemaError,
    validate_extension_island_event,
    validate_page_activity_payload,
    validate_ui_tree,
)

REPO_ROOT = Path(__file__).resolve().parents[2]


def _zip_dir(src_dir: Path, dst_zip: Path) -> Path:
    with zipfile.ZipFile(dst_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for p in sorted(src_dir.rglob("*")):
            if p.is_file() and "__pycache__" not in p.parts:
                zf.write(p, p.relative_to(src_dir).as_posix())
    return dst_zip


class ExtensionSdk16UnitTests(unittest.TestCase):
    def test_backward_compatibility_sdk_1_0_through_1_6(self) -> None:
        for ver in ("1.0", "1.1", "1.2", "1.3", "1.4", "1.5", "1.6"):
            m = ExtensionManifest.from_dict(
                {
                    "id": f"compat_{ver.replace('.', '_')}",
                    "name": f"Compat {ver}",
                    "version": "1.0.0",
                    "api_version": ver,
                    "entrypoint": "main.py",
                    "tools": [],
                }
            )
            self.assertEqual(m.api_version, ver)
            self.assertEqual(supports_navigation_v16(ver), ver == "1.6")

        for schema_ver in ("1.4", "1.5", "1.6"):
            tree = validate_ui_tree(
                {
                    "ui_schema_version": schema_ver,
                    "type": "page",
                    "title": "Compat Page",
                    "children": [{"type": "notice", "tone": "ok", "title": "OK", "message": "Ready"}],
                }
            )
            self.assertEqual(tree["ui_schema_version"], schema_ver)

    def test_sdk16_manifest_localized_pages_and_supported_actions(self) -> None:
        m = ExtensionManifest.from_dict(
            {
                "id": "valid_sdk16",
                "name": "Valid SDK 1.6",
                "titles": {"ru": "Тест SDK 1.6", "en": "Valid SDK 1.6"},
                "version": "1.0.0",
                "api_version": "1.6",
                "entrypoint": "main.py",
                "dynamic_island": True,
                "permissions": ["read_metrics"],
                "tools": [],
                "ui_pages": [
                    {
                        "id": "hub",
                        "title": "Hub",
                        "titles": {"ru": "Центр", "en": "Hub"},
                        "descriptions": {"ru": "Описание", "en": "Description"},
                        "icon": "activity",
                        "pinnable": True,
                        "show_in_navigation": True,
                        "required_permissions": ["read_metrics"],
                    },
                    {
                        "id": "embedded_slot",
                        "title": "Embedded",
                        "pinnable": False,
                        "show_in_navigation": False,
                    },
                ],
                "supported_actions": [
                    {
                        "id": "cancel_job",
                        "title": "Cancel Job",
                        "titles": {"ru": "Отменить", "en": "Cancel Job"},
                        "page_id": "hub",
                        "kind": "cancel_task",
                        "icon": "stop",
                        "required_permissions": ["read_metrics"],
                    }
                ],
                "contributions": [
                    {
                        "id": "nav_hub",
                        "type": "navigation_page",
                        "target": "sidebar.extensions",
                        "page_id": "hub",
                        "title": "Hub",
                        "pinnable": True,
                    },
                    {
                        "id": "island_feed",
                        "type": "island_source",
                        "target": "global.dynamic_island",
                        "title": "Island Feed",
                    },
                ],
            }
        )
        self.assertTrue(m.dynamic_island)
        self.assertEqual(m.titles["ru"], "Тест SDK 1.6")
        self.assertEqual(len(m.supported_actions), 1)
        self.assertEqual(m.supported_actions[0].kind, "cancel_task")
        self.assertTrue(m.ui_pages[0].pinnable)
        self.assertFalse(m.ui_pages[1].show_in_navigation)

        reg = ExtensionContributionRegistry()
        reg.sync(
            [
                InstalledExtension(
                    manifest=m,
                    enabled=True,
                    install_dir="/tmp/valid_sdk16",
                    data_dir="/tmp/valid_sdk16_data",
                    source="local_zip",
                    verified_by="sha256_pin",
                    granted_permissions=("read_metrics",),
                )
            ]
        )
        nav_specs = reg.for_slot("navigation_page", "sidebar.extensions")
        self.assertEqual(len(nav_specs), 1)
        self.assertEqual(nav_specs[0].page_id, "hub")
        island_specs = reg.for_slot("island_source", "global.dynamic_island")
        self.assertEqual(len(island_specs), 1)

    def test_malicious_manifests_and_ui_trees_are_rejected(self) -> None:
        base = {
            "id": "evil_ext",
            "name": "Evil",
            "version": "1.0.0",
            "api_version": "1.6",
            "entrypoint": "main.py",
            "tools": [],
        }
        # 1. Arbitrary QWidget / Python GUI injection keys forbidden
        for forbidden_key in ("python_widgets", "qwidget_class", "override_system_pages", "auto_pin", "sidebar_order"):
            bad = dict(base)
            bad[forbidden_key] = True
            with self.assertRaises(ValueError):
                ExtensionManifest.from_dict(bad)

        # 2. System page ID hijacking forbidden
        for sys_id in ("home", "settings", "security", "extensions", "clients", "tasks"):
            bad_page = dict(base)
            bad_page["ui_pages"] = [{"id": sys_id, "title": "Hijack"}]
            with self.assertRaises(ValueError):
                ExtensionManifest.from_dict(bad_page)

        # 3. Extension self-pinning in ui_pages forbidden
        bad_self_pin = dict(base)
        bad_self_pin["ui_pages"] = [{"id": "legit", "title": "Legit", "force_pinned": True}]
        with self.assertRaises(ValueError):
            ExtensionManifest.from_dict(bad_self_pin)

        # 4. SDK < 1.6 cannot declare dynamic_island or supported_actions
        old_sdk = dict(base, api_version="1.5", dynamic_island=True)
        with self.assertRaises(ValueError):
            ExtensionManifest.from_dict(old_sdk)

        # 5. Forbidden UI schema keys (QWidget, pin mutation, fake confirm)
        for tree_evil_key in ("qwidget", "pyqt", "pin_page", "sidebar_order", "system_confirm"):
            with self.assertRaises(UiSchemaError):
                validate_ui_tree(
                    {
                        "ui_schema_version": "1.6",
                        "type": "page",
                        "title": "Evil",
                        tree_evil_key: "payload",
                        "children": [],
                    }
                )

    def test_island_event_validation_isolation_spoofing_and_redaction(self) -> None:
        redactor = SecretRedactor(["super-secret-token-9999"])
        actions = {
            "cancel_job": ExtensionSupportedActionSpec(
                id="cancel_job",
                title="Cancel Job",
                kind="cancel_task",
                page_id="hub",
                required_permissions=("read_metrics",),
            ),
            "not_cancel": ExtensionSupportedActionSpec(
                id="not_cancel",
                title="Not Cancel",
                kind="ui_action",
                page_id="hub",
                required_permissions=(),
            ),
        }
        ev = validate_extension_island_event(
            "my_ext",
            "My Extension",
            {
                "event_id": "job_42",
                "state": "background_task",
                "title": "Indexing super-secret-token-9999",
                "detail": "Running step",
                "page_id": "hub",
                "cancel_action_id": "cancel_job",
            },
            declared_pages={"hub"},
            declared_actions=actions,
            granted_permissions={"read_metrics"},
            redactor=redactor,
        )
        # Isolated namespaced ID & secret redacted
        self.assertEqual(ev["event_id"], "ext:my_ext:job_42")
        self.assertNotIn("super-secret-token-9999", ev["title"])
        self.assertTrue(ev["cancellable"])

        # Spoofing awaiting_confirmation or system states is blocked
        for spoof_state in ("awaiting_confirmation", "client_connecting", "connection_lost", "system_confirm"):
            with self.assertRaises(UiSchemaError):
                validate_extension_island_event(
                    "my_ext",
                    "My Extension",
                    {"event_id": "x1", "state": spoof_state, "title": "Fake prompt"},
                    declared_pages={"hub"},
                    declared_actions=actions,
                    granted_permissions={"read_metrics"},
                )

        # Inventing progress_percent is rejected
        with self.assertRaises(UiSchemaError):
            validate_extension_island_event(
                "my_ext",
                "My Extension",
                {"event_id": "x2", "state": "background_task", "title": "Job", "progress_percent": 55},
                declared_pages={"hub"},
                declared_actions=actions,
                granted_permissions={"read_metrics"},
            )

        # Cancel action missing granted permission is rejected
        with self.assertRaises(UiSchemaError):
            validate_extension_island_event(
                "my_ext",
                "My Extension",
                {
                    "event_id": "x3",
                    "state": "background_task",
                    "title": "Job",
                    "cancel_action_id": "cancel_job",
                },
                declared_pages={"hub"},
                declared_actions=actions,
                granted_permissions=set(),
            )

        # Cancel action that is not kind == 'cancel_task' is rejected
        with self.assertRaises(UiSchemaError):
            validate_extension_island_event(
                "my_ext",
                "My Extension",
                {
                    "event_id": "x4",
                    "state": "background_task",
                    "title": "Job",
                    "cancel_action_id": "not_cancel",
                },
                declared_pages={"hub"},
                declared_actions=actions,
                granted_permissions={"read_metrics"},
            )

        # Page activity bounds & redaction
        act = validate_page_activity_payload(
            "my_ext",
            {"page_id": "hub", "state": "attention", "count": 7, "tooltip": "tok=super-secret-token-9999"},
            declared_pages={"hub"},
            redactor=redactor,
        )
        self.assertEqual(act["state"], "attention")
        self.assertEqual(act["count"], 7)
        self.assertNotIn("super-secret-token-9999", act["tooltip"])

        with self.assertRaises(UiSchemaError):
            validate_page_activity_payload(
                "my_ext",
                {"page_id": "hub", "state": "active", "count": 150},
                declared_pages={"hub"},
            )

    def test_rate_limiter_and_manager_action_routing_and_uiless_exclusion(self) -> None:
        limiter = _BucketLimiter(tokens=4.0, capacity=4.0, rate_per_sec=1.0)
        self.assertTrue(limiter.allow(100.0))
        self.assertTrue(limiter.allow(100.0))
        self.assertTrue(limiter.allow(100.0))
        self.assertTrue(limiter.allow(100.0))
        self.assertFalse(limiter.allow(100.0))
        self.assertTrue(limiter.allow(102.0))

        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            store = ExtensionStore(base / "ext", secret_store=SecretStore(base / "secrets"))
            mgr = ExtensionManager(store, catalog_dir=REPO_ROOT / "extensions_official")
            try:
                # Production catalog hides template/demo extensions & legacy git_manager
                cat_ids = {c["id"] for c in mgr.list_catalog()}
                self.assertNotIn("sdk16_demo", cat_ids)
                self.assertNotIn("git_manager", cat_ids)

                # UI-less git_manager produces zero navigable UI pages
                git_zip = _zip_dir(REPO_ROOT / "extensions_official" / "git_manager", base / "git_manager.zip")
                mgr.install_zip(git_zip, expected_sha256=file_sha256(git_zip), owner_confirmed=True)
                mgr.enable("git_manager")
                self.assertEqual(mgr.list_navigable_ui_pages(), [])

                # Install sdk16_demo and verify navigable page + supported_actions + rate limiting
                demo_zip = _zip_dir(REPO_ROOT / "extensions_official" / "sdk16_demo", base / "sdk16_demo.zip")
                mgr.install_zip(
                    demo_zip,
                    expected_sha256=file_sha256(demo_zip),
                    owner_confirmed=True,
                    grant_permissions=("read_metrics",),
                )
                mgr.enable("sdk16_demo")
                pages = mgr.list_navigable_ui_pages()
                self.assertEqual(len(pages), 1)
                self.assertEqual(pages[0]["nav_page_id"], "ext:sdk16_demo:overview")
                self.assertTrue(pages[0]["pinnable"])

                island_events: list[dict] = []
                page_acts: list[dict] = []
                mgr.add_island_listener(island_events.append)
                mgr.add_page_activity_listener(page_acts.append)

                res = mgr.invoke_supported_action("sdk16_demo", "start_demo_task", {})
                self.assertTrue(res.get("ok"))
                self.assertTrue(any(e["state"] in ("running", "background_task") for e in island_events))
                self.assertTrue(any(a["state"] == "active" and a["count"] >= 1 for a in page_acts))

                cancel_res = mgr.invoke_supported_action("sdk16_demo", "cancel_demo_task", {})
                self.assertTrue(cancel_res.get("ok"))

                # Undeclared action is denied fail-closed
                with self.assertRaises(PermissionError):
                    mgr.invoke_supported_action("sdk16_demo", "undeclared_evil_action", {})

                # Notification flood triggers per-extension drop counter safely
                for i in range(25):
                    mgr._handle_worker_notification(
                        "sdk16_demo",
                        "ui.page_activity",
                        {"page_id": "overview", "state": "active", "count": (i % 5) + 1},
                    )
                self.assertGreater(mgr.dropped_notification_count("sdk16_demo"), 0)
            finally:
                mgr.shutdown_all()


if __name__ == "__main__":
    unittest.main()
