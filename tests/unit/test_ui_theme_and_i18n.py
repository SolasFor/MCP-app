"""Unit tests for design tokens WCAG contrast, ThemeManager, RU/EN i18n, and UI settings."""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from app.config import Settings
from app.ui import theme, tokens
from app.ui.i18n import (
    LANG_EN,
    LANG_RU,
    LANG_SYSTEM,
    Translator,
    extension_tool_description,
    gateway_tool_description,
    i18n,
    keys_for,
    tool_description,
)
from backend.gateway.models import UpstreamToolEntry
from backend.tool_registry import DEFAULT_REGISTRY


class UiTokensAndI18nTests(unittest.TestCase):
    def tearDown(self) -> None:
        theme.manager().set_typography()
        theme.manager().set_mode(theme.THEME_DARK)

    def test_dark_and_light_tokens_meet_wcag_aa_contrast(self) -> None:
        for palette in (tokens.DARK_TOKENS, tokens.LIGHT_TOKENS):
            for surface in (palette.bg, palette.surface, palette.elevated):
                self.assertGreaterEqual(
                    tokens.contrast_ratio(palette.text_strong, surface), 4.5, f"{palette.name} text_strong on {surface}"
                )
                self.assertGreaterEqual(
                    tokens.contrast_ratio(palette.text, surface), 4.5, f"{palette.name} text on {surface}"
                )
                self.assertGreaterEqual(
                    tokens.contrast_ratio(palette.text_muted, surface), 4.5, f"{palette.name} text_muted on {surface}"
                )
                self.assertGreaterEqual(
                    tokens.contrast_ratio(palette.text_faint, surface), 4.5, f"{palette.name} text_faint on {surface}"
                )
            for bg_btn in (palette.accent_strong, palette.accent_hover, palette.accent_pressed):
                self.assertGreaterEqual(
                    tokens.contrast_ratio(palette.accent_text, bg_btn), 4.5, f"{palette.name} btn text on {bg_btn}"
                )

    def test_i18n_ru_and_en_have_exact_key_parity_and_live_signal(self) -> None:
        ru_keys = keys_for(LANG_RU)
        en_keys = keys_for(LANG_EN)
        self.assertEqual(ru_keys, en_keys)
        self.assertGreaterEqual(len(ru_keys), 100)

        translator = Translator(LANG_RU)
        events: list[str] = []
        translator.language_changed.connect(events.append)
        self.assertEqual(translator.t("nav.home"), "Главная")
        translator.set_language(LANG_EN)
        self.assertEqual(translator.t("nav.home"), "Home")
        self.assertEqual(events, [LANG_EN])
        translator.set_language("invalid")
        self.assertEqual(translator.language, LANG_RU)

    def test_theme_manager_system_mode_and_stylesheet_tokens(self) -> None:
        mgr = theme.manager()
        with patch("app.ui.theme.detect_system_theme", return_value=theme.THEME_LIGHT):
            mgr.set_mode(theme.THEME_SYSTEM)
            self.assertEqual(mgr.resolved, theme.THEME_LIGHT)
            self.assertEqual(theme.BG, tokens.LIGHT_TOKENS.bg)
        with patch("app.ui.theme.detect_system_theme", return_value=theme.THEME_DARK):
            mgr.set_mode(theme.THEME_SYSTEM)
            self.assertEqual(mgr.resolved, theme.THEME_DARK)
            self.assertEqual(theme.BG, tokens.DARK_TOKENS.bg)

    def test_settings_preserve_legacy_and_sanitize_new_ui_fields(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "settings.json"
            path.write_text(json.dumps({"tunnel_mode": "quick", "server_port": 8000}), encoding="utf-8")
            with patch.object(Settings, "path", return_value=path):
                loaded = Settings.load()
                self.assertEqual(loaded.theme_mode, "dark")
                self.assertEqual(loaded.language, "ru")
                self.assertFalse(loaded.sidebar_collapsed)
                self.assertEqual(loaded.window_width, 1120)

                path.write_text(
                    json.dumps(
                        {
                            "theme_mode": "neon",
                            "language": "fr",
                            "sidebar_collapsed": "yes",
                            "window_width": 100,
                            "window_height": "bad",
                        }
                    ),
                    encoding="utf-8",
                )
                broken = Settings.load()
                self.assertEqual(broken.theme_mode, "dark")
                self.assertEqual(broken.language, "ru")
                self.assertFalse(broken.sidebar_collapsed)
                self.assertEqual(broken.window_width, 1120)
                self.assertEqual(broken.window_height, 760)

    def test_font_settings_sanitize_and_theme_manager_typography(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "settings.json"
            path.write_text(json.dumps({"theme_mode": "dark"}), encoding="utf-8")
            with patch.object(Settings, "path", return_value=path):
                loaded = Settings.load()
                self.assertEqual(loaded.ui_font_family, "")
                self.assertEqual(loaded.mono_font_family, "")
                self.assertEqual(loaded.ui_font_size, 13)

                path.write_text(
                    json.dumps({
                        "ui_font_family": 'Segoe UI"; background: red;',
                        "ui_font_style": "Bold; color: red",
                        "mono_font_family": "Consolas\n{color:red}",
                        "mono_font_style": "Italic\n}",
                        "ui_font_size": 99,
                    }),
                    encoding="utf-8",
                )
                sanitized = Settings.load()
                self.assertEqual(sanitized.ui_font_family, "")
                self.assertEqual(sanitized.ui_font_style, "")
                self.assertEqual(sanitized.mono_font_family, "")
                self.assertEqual(sanitized.mono_font_style, "")
                self.assertEqual(sanitized.ui_font_size, 13)

                path.write_text(
                    json.dumps({
                        "ui_font_family": "Inter",
                        "ui_font_style": "Medium",
                        "mono_font_family": "Consolas",
                        "mono_font_style": "Bold Italic",
                        "ui_font_size": 16,
                    }),
                    encoding="utf-8",
                )
                custom = Settings.load()
                self.assertEqual(custom.ui_font_family, "Inter")
                self.assertEqual(custom.ui_font_style, "Medium")
                self.assertEqual(custom.mono_font_family, "Consolas")
                self.assertEqual(custom.mono_font_style, "Bold Italic")
                self.assertEqual(custom.ui_font_size, 16)

        mgr = theme.manager()
        applied = mgr.set_typography(
            "Inter",
            "Consolas",
            16,
            ui_font_style="Medium",
            mono_font_style="Bold Italic",
        )
        self.assertEqual(applied, ("Inter", "Consolas", 16))
        self.assertEqual(mgr.ui_font_style, "Medium")
        self.assertEqual(mgr.mono_font_style, "Bold Italic")
        qss_page = theme.page_stylesheet()
        self.assertIn('"Inter"', qss_page)
        self.assertIn('"Consolas"', qss_page)
        self.assertIn("font-size: 16px;", qss_page)
        self.assertIn("font-weight: 500;", qss_page)
        self.assertIn("font-style: italic;", qss_page)

        reset_res = mgr.set_typography()
        self.assertEqual(reset_res, ("", "", 13))
        self.assertEqual(mgr.ui_font_style, "")
        self.assertEqual(mgr.mono_font_style, "")
        self.assertIn("font-size: 13px;", theme.page_stylesheet())

    def test_builtin_tool_descriptions_cover_all_74_tools_ru_and_en(self) -> None:
        all_tools = set(DEFAULT_REGISTRY.registered_names()) | {
            "run_local_command",
            "run_ssh_command",
            "read_workspace_file",
            "write_workspace_file",
        }
        self.assertEqual(len(all_tools), 74)
        self.assertIn("codex_review", all_tools)
        try:
            for lang in (LANG_RU, LANG_EN):
                i18n.set_language(lang)
                for tool_name in sorted(all_tools):
                    desc = tool_description(tool_name)
                    self.assertTrue(desc.strip(), f"Missing {lang} description for {tool_name}")
                    self.assertNotIn("tool.desc.", desc)
            # Third-party Gateway/Extension tools fall back cleanly without fabricated text.
            self.assertEqual(tool_description("ext__custom_tool", "Upstream desc"), "Upstream desc")
            self.assertEqual(tool_description("ext__no_desc"), "")

            # acp_connector built-in localization & Gateway/Extension metadata + safe fallback.
            i18n.set_language(LANG_RU)
            self.assertTrue(
                extension_tool_description("acp_connector", {"name": "acp_prompt", "description": "Send prompt"}).strip()
            )
            self.assertNotIn(
                "ext_tool.desc.",
                extension_tool_description("acp_connector", {"name": "acp_prompt", "description": "Send prompt"}),
            )
            gw_entry = UpstreamToolEntry(
                "srv__foo",
                "srv",
                "foo",
                "Original upstream desc",
                {"type": "object", "properties": {"path": {"type": "string"}}},
                descriptions={"ru": "Локализованное описание foo", "en": "Localized foo desc"},
            )
            self.assertEqual(gateway_tool_description("srv", gw_entry), "Локализованное описание foo")
            i18n.set_language(LANG_EN)
            self.assertEqual(gateway_tool_description("srv", gw_entry), "Localized foo desc")
            gw_plain = UpstreamToolEntry("srv__bar", "srv", "bar", "English only bar", {})
            i18n.set_language(LANG_RU)
            self.assertEqual(gateway_tool_description("srv", gw_plain), "English only bar")
            gw_empty = UpstreamToolEntry("srv__empty", "srv", "empty", "", {})
            self.assertEqual(gateway_tool_description("srv", gw_empty), "")
        finally:
            i18n.set_language(LANG_RU)

    def test_system_language_mode_follows_os_locale_and_persists(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "settings.json"
            path.write_text(json.dumps({"language": "system"}), encoding="utf-8")
            with patch.object(Settings, "path", return_value=path):
                loaded = Settings.load()
                self.assertEqual(loaded.language, "system")

        translator = Translator(LANG_RU)
        events: list[str] = []
        translator.language_changed.connect(events.append)
        with patch("app.ui.i18n.detect_os_language", return_value=LANG_EN):
            translator.set_language(LANG_SYSTEM)
            self.assertEqual(translator.mode, LANG_SYSTEM)
            self.assertEqual(translator.language, LANG_EN)
            self.assertEqual(translator.t("nav.home"), "Home")
        with patch("app.ui.i18n.detect_os_language", return_value=LANG_RU):
            translator.set_language(LANG_SYSTEM)
            self.assertEqual(translator.mode, LANG_SYSTEM)
            self.assertEqual(translator.language, LANG_RU)
            self.assertEqual(translator.t("nav.home"), "Главная")
        self.assertEqual(events, [LANG_EN, LANG_RU])


if __name__ == "__main__":
    unittest.main()
