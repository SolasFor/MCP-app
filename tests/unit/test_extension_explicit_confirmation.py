"""Only the literal boolean True confirms a dangerous owner UI action."""
from __future__ import annotations

import unittest
from contextlib import nullcontext
from types import SimpleNamespace
from typing import Any
from unittest.mock import Mock

from backend.extensions.manager import ExtensionManager
from backend.extensions.sdk import ExtensionApp

_NOT_CONFIRMED: tuple[Any, ...] = (False, None, 0, 1, 1.0, "", "false", "true", [True], {"ok": True})


def _manager() -> Mock:
    manager = Mock(spec=ExtensionManager)
    manager.store = Mock()
    manager.store.lock.side_effect = nullcontext
    manager._lock = nullcontext()
    manager._redactor = None
    return manager


class ExplicitConfirmationTests(unittest.TestCase):
    def test_sdk_does_not_dispatch_a_dangerous_handler_without_literal_true(self) -> None:
        app = ExtensionApp("demo_ext", "1.0.0", api_version="1.6")
        handler = Mock(return_value={"ok": True})
        app.ui_action("submit", dangerous=True)(handler)
        params: dict[str, Any] = {"action_id": "submit", "ui_context": {"origin": "owner_local"}}

        with self.assertRaisesRegex(PermissionError, "explicit owner confirmation"):
            app._handle_request("ui.action", params)
        for value in _NOT_CONFIRMED:
            with self.subTest(value=value), self.assertRaisesRegex(PermissionError, "explicit owner confirmation"):
                app._handle_request("ui.action", {**params, "confirmed": value})
        handler.assert_not_called()
        app._handle_request("ui.action", {**params, "confirmed": True})
        handler.assert_called_once()

    def test_sdk_keeps_ordinary_actions_available(self) -> None:
        app = ExtensionApp("demo_ext", "1.0.0", api_version="1.6")
        handler = Mock(return_value={"ok": True})
        app.ui_action("inspect")(handler)
        app._handle_request("ui.action", {"action_id": "inspect", "ui_context": {"origin": "owner_local"}})
        handler.assert_called_once()

    def test_manager_sends_only_canonical_booleans_to_the_fake_host(self) -> None:
        manager = _manager()
        host = Mock()
        host.request.return_value = {"ok": True}
        manager._prepare_ui_dispatch_locked.return_value = (None, host, "")
        for value in (*_NOT_CONFIRMED, True):
            with self.subTest(value=value):
                host.request.reset_mock()
                ExtensionManager.invoke_ui_action(manager, "demo_ext", "status", "submit", confirmed=value)
                host.request.assert_called_once()
                method, params = host.request.call_args.args
                self.assertEqual(method, "ui.action")
                self.assertIs(params["confirmed"], value is True)

    def test_manager_rejects_non_boolean_support_action_confirmation_before_dispatch(self) -> None:
        manager = _manager()
        action = SimpleNamespace(id="submit", page_id="status", kind="ui_action", dangerous=True, required_permissions=())
        manager.store.get.return_value = SimpleNamespace(
            enabled=True, granted_permissions=(), manifest=SimpleNamespace(api_version="1.6", supported_actions=(action,))
        )
        for value in _NOT_CONFIRMED:
            with self.subTest(value=value), self.assertRaisesRegex(PermissionError, "explicit owner confirmation"):
                ExtensionManager.invoke_supported_action(manager, "demo_ext", "submit", confirmed=value)
        manager.invoke_ui_action.assert_not_called()
        ExtensionManager.invoke_supported_action(manager, "demo_ext", "submit", confirmed=True)
        manager.invoke_ui_action.assert_called_once()
        self.assertIs(manager.invoke_ui_action.call_args.kwargs["confirmed"], True)


if __name__ == "__main__":
    unittest.main()
