"""Render N07 demo states and assert responsive geometry without starting any service."""
from __future__ import annotations

import argparse
import os
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from PyQt6.QtCore import Qt  # noqa: E402
from PyQt6.QtGui import QGuiApplication  # noqa: E402
from PyQt6.QtWidgets import QApplication  # noqa: E402

from app.ui import theme  # noqa: E402
from app.ui.i18n import i18n  # noqa: E402
from app.ui.pages.connections_page import ConnectionsPage  # noqa: E402


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--scale", default="1.0")
    args = parser.parse_args()
    os.environ["QT_SCALE_FACTOR"] = args.scale
    QGuiApplication.setHighDpiScaleFactorRoundingPolicy(Qt.HighDpiScaleFactorRoundingPolicy.PassThrough)
    app = QApplication([])
    args.output.mkdir(parents=True, exist_ok=True)
    # Demo state only; no ServiceManager, provider, owner token or real profile is loaded.
    with tempfile.TemporaryDirectory() as tmp:
        os.environ["APPDATA"] = tmp
        os.environ["LOCALAPPDATA"] = tmp
        page = ConnectionsPage()
        page.token_edit.setText("")
        page.token_edit.setPlaceholderText("Demo — no credentials loaded")
        for mode in (theme.THEME_DARK, theme.THEME_LIGHT, theme.THEME_SYSTEM):
            theme.apply(app, mode)
            theme.apply_to_widget(page)
            for lang in ("ru", "en"):
                i18n.set_language(lang)
                for state in ("healthy", "backoff", "blocked", "unknown", "exhausted", "stopped"):
                    snapshot = {"state": state, "provider": "cloudflare_quick", "enabled": True,
                        "wanted": state != "stopped", "reason": "dns_error" if state == "backoff" else "",
                        "attempt": 3 if state == "backoff" else 0, "max_attempts": 5,
                        "next_delay": 8.2 if state == "backoff" else None,
                        "url": "https://demo-very-long-approved-connection-preview.trycloudflare.com/mcp" if state != "stopped" else "",
                        "url_changed": state == "backoff", "uptime": 123 if state == "healthy" else None,
                        "latency_ms": 42 if state == "healthy" else None, "failures": 3 if state == "backoff" else None,
                        "stale": state == "unknown", "history": []}
                    page.retranslate()
                    page.apply_theme()
                    page.refresh_providers(active_provider="cloudflare_quick")
                    page.refresh_recovery(snapshot)
                    for width, height in ((616, 500), (1182, 728)):
                        page.resize(width, height)  # content area after existing 184px sidebar
                        page.show()
                        app.processEvents()
                        assert page.width() == width, (mode, lang, state, "horizontal expansion")
                        assert page.endpoint.width() > 60
                        assert page.recovery_toggle.minimumSizeHint().width() < width - 70
                        if mode != theme.THEME_SYSTEM and state in ("healthy", "backoff") and width == 1182:
                            name = f"n07-{mode}-{lang}-{state}-{args.scale}.png"
                            assert page.grab().save(str(args.output / name))
        page.close()
        app.processEvents()
    print(f"N07_LAYOUT_OK scale={args.scale}: 3 themes x 2 languages x 6 states x 2 viewports")


if __name__ == "__main__":
    main()
