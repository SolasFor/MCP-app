"""Unit tests for Extension SDK 1.4 strict declarative UI schema validation and redaction."""
from __future__ import annotations

import math
import unittest

from app.core.redaction import SecretRedactor
from backend.extensions.ui_schema import (
    FORBIDDEN_KEYS,
    MAX_CHART_POINTS,
    MAX_CHART_SERIES,
    MAX_TABLE_COLS,
    MAX_TABLE_ROWS,
    MAX_TOTAL_NODES,
    MAX_TREE_DEPTH,
    UiSchemaError,
    validate_action_payload,
    validate_action_response,
    validate_dashboard_widget_payload,
    validate_ui_tree,
)


class ExtensionUiSchemaTests(unittest.TestCase):
    def _sample_valid_page(self) -> dict:
        return {
            "ui_schema_version": "1.4",
            "type": "page",
            "title": "Sample Extension Page",
            "subtitle": "Bounded declarative UI",
            "refresh_interval_ms": 5000,
            "children": [
                {
                    "type": "tabs",
                    "active_tab_id": "main",
                    "children": [
                        {
                            "type": "tab",
                            "id": "main",
                            "title": "Main",
                            "badge": "2",
                            "children": [
                                {"type": "status", "label": "Worker", "value": "Online", "tone": "ok", "detail": "pid 123"},
                                {"type": "metric", "label": "CPU", "value": "12%", "tone": "ok", "progress": 12.0},
                                {
                                    "type": "chart",
                                    "kind": "sparkline",
                                    "title": "Load",
                                    "unit": "%",
                                    "series": [{"name": "CPU", "tone": "accent", "points": [10, 12, 15]}],
                                },
                                {
                                    "type": "table",
                                    "columns": ["ID", "State"],
                                    "rows": [{"cells": ["one", "ok"], "tone": "ok"}],
                                },
                                {"type": "notice", "title": "Note", "message": "Safe plain text", "tone": "neutral"},
                                {"type": "progress", "label": "Sync", "value": 75.0, "detail": "Almost done"},
                                {"type": "log_view", "title": "Events", "lines": ["line 1", "line 2"]},
                                {
                                    "type": "form",
                                    "id": "save_form",
                                    "action_id": "save_cfg",
                                    "submit_label": "Apply",
                                    "variant": "danger",
                                    "confirm": {"title": "Confirm", "message": "Proceed?"},
                                    "fields": [
                                        {"type": "field", "id": "txt", "field_type": "text", "label": "Text", "required": True},
                                        {"type": "field", "id": "area", "field_type": "textarea", "label": "Area"},
                                        {
                                            "type": "field",
                                            "id": "sel",
                                            "field_type": "select",
                                            "label": "Select",
                                            "value": "a",
                                            "options": [{"value": "a", "label": "A"}],
                                        },
                                        {"type": "field", "id": "tog", "field_type": "toggle", "label": "Toggle", "value": True},
                                        {"type": "field", "id": "num", "field_type": "number", "label": "Number", "value": 3, "min_value": 1, "max_value": 10},
                                        {"type": "field", "id": "pth", "field_type": "path_readonly", "label": "Path", "value": "D:\\work"},
                                    ],
                                },
                                {"type": "action", "id": "ping_act", "label": "Ping", "variant": "secondary", "icon": "refresh"},
                            ],
                        }
                    ],
                },
                {
                    "type": "section",
                    "title": "States",
                    "collapsible": True,
                    "collapsed": True,
                    "children": [
                        {"type": "empty", "title": "Nothing here", "description": "Empty", "icon": "info"},
                        {"type": "error", "title": "Err", "message": "Failure"},
                        {"type": "loading", "message": "Fetching..."},
                    ],
                },
            ],
        }

    def test_valid_tree_passes_and_redacts_secrets(self) -> None:
        redactor = SecretRedactor(["super-secret-token-value-1234"])
        tree = self._sample_valid_page()
        tree["subtitle"] = "Leaked super-secret-token-value-1234"
        tree["children"][0]["children"][0]["children"][6]["lines"] = ["token super-secret-token-value-1234"]

        cleaned = validate_ui_tree(tree, redactor=redactor)
        self.assertEqual(cleaned["ui_schema_version"], "1.4")
        self.assertNotIn("super-secret-token-value-1234", cleaned["subtitle"])
        self.assertNotIn(
            "super-secret-token-value-1234",
            cleaned["children"][0]["children"][0]["children"][6]["lines"][0],
        )

    def test_rejects_wrong_version_root_types_and_forbidden_keys(self) -> None:
        bad_ver = self._sample_valid_page()
        bad_ver["ui_schema_version"] = "1.3"
        with self.assertRaises(UiSchemaError):
            validate_ui_tree(bad_ver)

        with self.assertRaises(UiSchemaError):
            validate_ui_tree({"ui_schema_version": "1.4", "type": "section", "title": "x"})

        for key in sorted(FORBIDDEN_KEYS):
            payload = self._sample_valid_page()
            payload["children"].append({"type": "notice", "message": "ok", key: "evil"})
            with self.subTest(forbidden=key), self.assertRaises(UiSchemaError):
                validate_ui_tree(payload)

        # Forbidden key used as a form field id must also fail closed
        bad_fid = self._sample_valid_page()
        bad_fid["children"].append({
            "type": "form",
            "id": "bad_form",
            "action_id": "do_bad",
            "fields": [{"type": "field", "id": "url", "field_type": "text", "label": "URL"}],
        })
        with self.assertRaises(UiSchemaError):
            validate_ui_tree(bad_fid)

        # Unknown node/field/tone/icon rejected
        for bad_node in (
            {"type": "webview", "title": "x"},
            {"type": "field", "id": "f1", "field_type": "file_picker", "label": "File"},
            {"type": "status", "label": "S", "value": "V", "tone": "rainbow"},
            {"type": "empty", "title": "E", "icon": "javascript"},
        ):
            p = self._sample_valid_page()
            p["children"].append(bad_node)
            with self.assertRaises(UiSchemaError):
                validate_ui_tree(p)

    def test_enforces_bounds_and_numeric_safety(self) -> None:
        # Depth overflow
        deep: dict = {"type": "notice", "message": "leaf"}
        for i in range(MAX_TREE_DEPTH + 1):
            deep = {"type": "section", "title": f"L{i}", "children": [deep]}
        with self.assertRaises(UiSchemaError):
            validate_ui_tree({"ui_schema_version": "1.4", "type": "page", "title": "Deep", "children": [deep]})

        # Node count overflow
        many = [{"type": "notice", "message": f"n{i}"} for i in range(MAX_TOTAL_NODES + 1)]
        with self.assertRaises(UiSchemaError):
            validate_ui_tree({"ui_schema_version": "1.4", "type": "page", "title": "Many", "children": many})

        # Payload byte cap overflow (>262_144)
        huge_lines = ["x" * 500] * 600
        with self.assertRaises(UiSchemaError):
            validate_ui_tree({
                "ui_schema_version": "1.4",
                "type": "page",
                "title": "Big",
                "children": [{"type": "section", "title": "S", "children": [{"type": "log_view", "lines": huge_lines[:200]}]} for _ in range(4)],
            })

        # Refresh bounds (0 or 1000..60000)
        for bad_ms in (-1, 500, 60001):
            with self.assertRaises(UiSchemaError):
                validate_ui_tree({"ui_schema_version": "1.4", "type": "page", "title": "R", "refresh_interval_ms": bad_ms})

        # Table col/row limits & mismatch
        with self.assertRaises(UiSchemaError):
            validate_ui_tree({
                "ui_schema_version": "1.4",
                "type": "page",
                "title": "T",
                "children": [{"type": "table", "columns": [f"c{i}" for i in range(MAX_TABLE_COLS + 1)], "rows": []}],
            })
        with self.assertRaises(UiSchemaError):
            validate_ui_tree({
                "ui_schema_version": "1.4",
                "type": "page",
                "title": "T",
                "children": [{"type": "table", "columns": ["a"], "rows": [["v"] for _ in range(MAX_TABLE_ROWS + 1)]}],
            })

        # Chart bounds & non-finite floats
        with self.assertRaises(UiSchemaError):
            validate_ui_tree({
                "ui_schema_version": "1.4",
                "type": "page",
                "title": "C",
                "children": [{"type": "chart", "series": [{"name": f"s{i}", "points": [1]} for i in range(MAX_CHART_SERIES + 1)]}],
            })
        with self.assertRaises(UiSchemaError):
            validate_ui_tree({
                "ui_schema_version": "1.4",
                "type": "page",
                "title": "C",
                "children": [{"type": "chart", "series": [{"name": "s", "points": [1] * (MAX_CHART_POINTS + 1)}]}],
            })
        with self.assertRaises(UiSchemaError):
            validate_ui_tree({
                "ui_schema_version": "1.4",
                "type": "page",
                "title": "C",
                "children": [{"type": "chart", "series": [{"name": "s", "points": [math.nan]}]}],
            })

    def test_action_and_widget_validation(self) -> None:
        self.assertEqual(validate_action_payload({"name": "ok", "count": 2, "flag": True}), {"name": "ok", "count": 2, "flag": True})
        with self.assertRaises(UiSchemaError):
            validate_action_payload({"url": "https://evil.example"})
        with self.assertRaises(UiSchemaError):
            validate_action_payload({"nested": {"a": 1}})

        redactor = SecretRedactor(["secret-abc-9999"])
        resp = validate_action_response({"ok": True, "message": "Done secret-abc-9999", "navigate_tab": "overview"}, redactor=redactor)
        self.assertNotIn("secret-abc-9999", resp["message"])

        w = validate_dashboard_widget_payload({
            "ui_schema_version": "1.4",
            "title": "Sys",
            "status": "OK",
            "tone": "ok",
            "metrics": [{"label": "CPU", "value": "5%"}, {"label": "RAM", "value": "30%"}],
        }, max_metrics=2)
        self.assertEqual(len(w["metrics"]), 2)
        with self.assertRaises(UiSchemaError):
            validate_dashboard_widget_payload({
                "ui_schema_version": "1.4",
                "title": "Sys",
                "metrics": [{"label": "1", "value": "1"}, {"label": "2", "value": "2"}, {"label": "3", "value": "3"}],
            }, max_metrics=2)

    def test_sdk_15_compact_nodes_forms_and_action_dialogs(self) -> None:
        tree = validate_ui_tree({
            "ui_schema_version": "1.5",
            "type": "page",
            "title": "Center",
            "subtitle": "2 providers · SDK 1.5",
            "icon": "bot",
            "compact_header": True,
            "header_status": {"label": "Ready", "tone": "ok"},
            "header_actions": [
                {"id": "open_settings", "label": "Settings", "icon": "settings", "icon_only": True, "tooltip": "Open settings"},
            ],
            "children": [
                {"type": "divider"},
                {
                    "type": "list",
                    "id": "providers",
                    "variant": "plain",
                    "items": [
                        {
                            "id": "opencode",
                            "title": "OpenCode",
                            "subtitle": "Existing Profile",
                            "status": "Ready",
                            "status_style": "text",
                            "tone": "ok",
                            "chevron": True,
                            "action_id": "open_provider",
                            "action_payload": {"provider": "opencode"},
                            "menu_actions": [
                                {"id": "pin_opencode", "label": "Pin"},
                            ],
                        }
                    ],
                },
                {
                    "type": "output_block",
                    "title": "Session",
                    "subtitle": "OpenCode · Plan",
                    "status": "Idle",
                    "tone": "ok",
                    "copy_text": "Result summary",
                    "turns": [{"prompt": "Hi", "response": "Ok", "state": "Done", "tone": "ok"}],
                    "actions": [{"id": "cancel_task", "label": "Stop", "icon": "stop"}],
                },
                {
                    "type": "form",
                    "id": "new_task",
                    "action_id": "dispatch",
                    "flat": True,
                    "columns": 2,
                    "submit_label": "Send",
                    "submit_icon": "send",
                    "submit_disabled": False,
                    "footer_hint": "Plan mode active",
                    "secondary_actions": [{"id": "pause_session", "label": "Pause", "icon": "pause"}],
                    "fields": [
                        {"type": "field", "id": "agent", "field_type": "select", "label": "Agent", "value": "auto", "options": [{"value": "auto", "label": "Auto"}]},
                        {
                            "type": "field",
                            "id": "model",
                            "field_type": "select",
                            "label": "Model",
                            "value": "default",
                            "depends_on": "agent",
                            "options_map": {"auto": [{"value": "default", "label": "Default"}]},
                        },
                        {"type": "field", "id": "prompt", "field_type": "textarea", "label": "Prompt", "col_span": 2, "hide_label": True},
                    ],
                },
            ],
        })
        self.assertEqual(tree["ui_schema_version"], "1.5")
        self.assertTrue(tree["compact_header"])
        self.assertEqual(tree["children"][0]["type"], "divider")
        self.assertEqual(tree["children"][1]["items"][0]["status_style"], "text")
        self.assertEqual(tree["children"][2]["turns"][0]["response"], "Ok")
        self.assertEqual(tree["children"][3]["columns"], 2)

        resp = validate_action_response({
            "ok": True,
            "message": "Opened",
            "clear_drafts": True,
            "copy_text": "Copied text",
            "close_dialog": False,
            "navigate_page": "ext:acp_connector:acp_hub",
            "dialog": {
                "title": "Provider Details",
                "subtitle": "OpenCode",
                "icon": "bot",
                "width": 560,
                "status": {"text": "Ready", "tone": "ok"},
                "children": [{"type": "notice", "message": "Connected"}],
            },
        })
        self.assertTrue(resp["clear_drafts"])
        self.assertEqual(resp["navigate_page"], "ext:acp_connector:acp_hub")
        self.assertEqual(resp["dialog"]["status"]["tone"], "ok")

        with self.assertRaises(UiSchemaError):
            validate_action_response({"ok": True, "navigate_page": "https://evil.example"})
        with self.assertRaises(UiSchemaError):
            validate_ui_tree({
                "ui_schema_version": "1.5",
                "type": "page",
                "title": "Bad",
                "children": [{"type": "list", "items": [{"title": "x", "html": "<b>no</b>"}]}],
            })


if __name__ == "__main__":
    unittest.main()
