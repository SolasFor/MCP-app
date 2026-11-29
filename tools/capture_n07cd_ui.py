"""Capture native Qt redesign evidence using only disposable local fixtures."""
from __future__ import annotations

import os
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from app.core.logging_manager import configure_logging  # noqa: E402
from app.ui import theme  # noqa: E402
from app.ui.i18n import LANG_EN, LANG_RU  # noqa: E402
from app.ui.main_window import PAGE_IDS  # noqa: E402
from backend.tasks.models import STATUS_SUCCEEDED, TaskSpec  # noqa: E402
from backend.tasks.store import TaskStore  # noqa: E402
from tests.integration.test_n06b_navigation_simplification import (  # noqa: E402
    N06BNavigationSimplificationTests,
)


def main() -> None:
    output = ROOT / "docs" / "screenshots" / "n07cd"
    output.mkdir(parents=True, exist_ok=True)
    tempfile.tempdir = str(ROOT)
    with tempfile.TemporaryDirectory(prefix="n07-demo-logging-") as tmp:
        logger = configure_logging(base_dir=Path(tmp) / "logs", data_root=Path(tmp))
        fixture = N06BNavigationSimplificationTests()
        fixture.setUpClass()
        fixture.setUp()
        try:
            window = fixture.window
            store = TaskStore(fixture.root / "tasks" / "tasks.sqlite3")
            task, _ = store.create_task(
                owner_client_id="demo-client", profile="allowlist", title="Demo build",
                spec=TaskSpec(kind="windows", command="echo demo", timeout=10),
            )
            store.mark_finished(task.task_id, status=STATUS_SUCCEEDED, exit_code=0)
            window.show()
            count = 0
            for width, height, size in ((1366, 768, "desktop"), (800, 540, "compact")):
                window.resize(width, height)
                for mode, lang in ((theme.THEME_DARK, LANG_RU), (theme.THEME_LIGHT, LANG_EN)):
                    window.set_theme_mode(mode)
                    window.set_language(lang)
                    for index, page_id in enumerate(PAGE_IDS, 1):
                        window.show_page(page_id)
                        if page_id == "logs":
                            view = window.logs_page.viewer.log_view
                            view.append_line("backend", "Demo: local server readiness checked", stamp="12:00:00")
                            view._flush()
                        if page_id == "settings":
                            window.settings_page.show_category("general")
                        fixture.app.processEvents()
                        image = window.grab()
                        assert image.width() >= width and image.height() >= height
                        target = output / f"{index:02d}-{page_id}-{mode}-{size}.png"
                        assert image.save(str(target)), target
                        count += 1
            assert count == 44
            print(f"CAPTURE PASS: {count} native Qt screenshots")
        finally:
            fixture.tearDown()
            logger.shutdown()


if __name__ == "__main__":
    main()
