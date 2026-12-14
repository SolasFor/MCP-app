"""Async, cancellable native PageScaffold host for an SDK 1.4 extension UI page."""
from __future__ import annotations

from typing import Any, Callable

from PyQt6.QtCore import QThread, QTimer, pyqtSignal
from PyQt6.QtGui import QHideEvent, QShowEvent
from PyQt6.QtWidgets import QLabel, QPushButton, QWidget

from app.ui import icons, theme
from app.ui.components.cards import Badge, EmptyState, ErrorBanner
from app.ui.components.extension_ui_renderer import (
    ExtensionDeclarativeDialog,
    ExtensionUiRenderer,
    copy_text_to_clipboard,
)
from app.ui.i18n import LANG_EN, i18n, tr
from app.ui.pages.base import PageScaffold
from backend.extensions.manager import ExtensionManager


class _AsyncExtCallWorker(QThread):
    finished_ok = pyqtSignal(int, dict)
    finished_err = pyqtSignal(int, str)

    def __init__(self, generation: int, fn: Callable[[], dict[str, Any]], parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.generation = generation
        self._fn = fn

    def run(self) -> None:
        try:
            res = self._fn()
            self.finished_ok.emit(self.generation, dict(res or {}))
        except Exception as exc:  # noqa: BLE001
            self.finished_err.emit(self.generation, str(exc) or type(exc).__name__)


class ExtensionHostPage(PageScaffold):
    """Hosts one SDK 1.4/1.5 declarative native extension UI page inside MainWindow."""

    toast_requested = pyqtSignal(str)
    status_message = pyqtSignal(str, str)
    open_manager_requested = pyqtSignal(str)
    navigate_page_requested = pyqtSignal(str)
    pin_toggled = pyqtSignal(str, bool)

    def __init__(
        self,
        *,
        ext_id: str,
        ext_name: str,
        page_spec: dict[str, Any],
        manager: ExtensionManager,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(scroll=True, parent=parent)
        self.ext_id = ext_id
        self.ext_name = ext_name
        self.page_spec = dict(page_spec)
        self.page_id = str(page_spec["id"])
        self.nav_page_id = f"ext:{self.ext_id}:{self.page_id}"
        self._manager = manager
        self._generation = 0
        self._workers: list[_AsyncExtCallWorker] = []
        self._active_dialog: ExtensionDeclarativeDialog | None = None
        self._shutting_down = False
        self._loaded_once = False
        self._needs_refresh_on_show = False
        self._busy = False
        self._action_pending = False
        self._last_tree: dict[str, Any] | None = None
        self._preserve_drafts_on_render = True
        self._dynamic_action_btns: list[QPushButton] = []
        self._is_pinned = False
        self._open_params: dict[str, Any] = {}

        self.back_btn = QPushButton(f"← {tr('nav.extensions')}", self)
        self.back_btn.setObjectName("Ghost")
        self.back_btn.setFixedHeight(30)
        self.back_btn.clicked.connect(lambda: self.open_manager_requested.emit(self.ext_id))
        self.header_actions.addWidget(self.back_btn)

        self.sdk_badge = Badge(
            tr("ext.host.badge_sdk", version=str(page_spec.get("api_version") or "1.4")),
            variant="accent",
            parent=self,
        )
        self.header_actions.addWidget(self.sdk_badge)

        self.pin_btn = QPushButton(tr("ext.nav.pin"), self)
        self.pin_btn.setObjectName("Ghost")
        self.pin_btn.setFixedHeight(30)
        self.pin_btn.clicked.connect(lambda: self.pin_toggled.emit(self.nav_page_id, not self._is_pinned))
        self.pin_btn.setVisible(bool(self.page_spec.get("pinnable", True)))
        self.header_actions.addWidget(self.pin_btn)

        self.refresh_btn = QPushButton(tr("ext.host.refresh"), self)
        self.refresh_btn.setObjectName("ManagementAction")
        self.refresh_btn.setFixedHeight(30)
        self.refresh_btn.clicked.connect(lambda: self._request_render(force=True, owner_action=True))
        self.header_actions.addWidget(self.refresh_btn)

        self.manage_btn = QPushButton(tr("ext.host.manage"), self)
        self.manage_btn.setObjectName("Ghost")
        self.manage_btn.setFixedHeight(30)
        self.manage_btn.clicked.connect(lambda: self.open_manager_requested.emit(self.ext_id))
        self.header_actions.addWidget(self.manage_btn)

        self.error_banner = ErrorBanner("", parent=self)
        self.error_banner.hide()
        self.content.addWidget(self.error_banner)

        self.loading_lbl = QLabel(tr("ext.host.loading"), self)
        self.loading_lbl.setObjectName("Hint")
        self.loading_lbl.hide()
        self.content.addWidget(self.loading_lbl)

        self.unavailable_state = EmptyState(
            "extensions",
            tr("ext.host.unavailable_title"),
            tr("ext.host.unavailable_desc"),
            parent=self,
        )
        self.unavailable_state.hide()
        self.content.addWidget(self.unavailable_state)

        self.renderer = ExtensionUiRenderer(extension_name=self.ext_name, parent=self)
        self.renderer.action_triggered.connect(self._on_action_triggered)
        self.renderer.copy_feedback.connect(self.status_message.emit)
        self.content.addWidget(self.renderer, 1)

        self._auto_timer = QTimer(self)
        self._auto_timer.timeout.connect(self._on_auto_refresh)
        interval_ms = int(self.page_spec.get("refresh_interval_ms") or 0)
        if interval_ms >= 1000:
            self._auto_timer.setInterval(interval_ms)

        self.retranslate()
        self.apply_theme()

    def _localized_spec_texts(self) -> tuple[str, str]:
        lang = i18n.language
        title = str(
            self.page_spec.get("title_en" if lang == LANG_EN else "title_ru")
            or self.page_spec.get("title")
            or self.ext_name
        )
        desc = str(
            self.page_spec.get("description_en" if lang == LANG_EN else "description_ru")
            or self.page_spec.get("description")
            or self.ext_name
        )
        return title, desc

    def showEvent(self, event: QShowEvent | None) -> None:  # noqa: N802
        super().showEvent(event)
        if not self._shutting_down:
            if not self._loaded_once or self._needs_refresh_on_show or self._auto_timer.interval() >= 1000:
                self._needs_refresh_on_show = False
                self.refresh_now(force=False)
            if self._auto_timer.interval() >= 1000 and not self._auto_timer.isActive():
                self._auto_timer.start()

    def hideEvent(self, event: QHideEvent | None) -> None:  # noqa: N802
        self._auto_timer.stop()
        if (self._last_tree or {}).get("_host_controls") == "open":
            # Re-entering the page is not consent to re-start or re-query an exclusive worker.
            self._needs_refresh_on_show = True
            self._last_tree = None
            self.renderer.hide()
            self._clear_dynamic_header_actions()
        # Visibility alone cannot distinguish a reply from a previous visit.
        if self._busy:
            self._generation += 1
            self._busy = False
            self._action_pending = False
            self.renderer.setEnabled(True)
            self._needs_refresh_on_show = True
            self.refresh_btn.setEnabled(True)
        self._reject_active_dialog()
        super().hideEvent(event)

    def _reject_active_dialog(self) -> None:
        if self._active_dialog is not None:
            dialog, self._active_dialog = self._active_dialog, None
            dialog.reject()

    def _on_auto_refresh(self) -> None:
        if not self._shutting_down and self.isVisible() and not self._busy and self._active_dialog is None:
            self.refresh_now(force=False)

    def _start_worker(
        self,
        fn: Callable[[], dict[str, Any]],
        on_ok: Callable[[int, dict[str, Any]], None],
        on_err: Callable[[int, str], None],
    ) -> None:
        self._generation += 1
        gen = self._generation
        self._busy = True
        self.refresh_btn.setEnabled(False)
        worker = _AsyncExtCallWorker(gen, fn, self)
        self._workers.append(worker)

        def _cleanup() -> None:
            if worker in self._workers:
                self._workers.remove(worker)
            worker.deleteLater()

        worker.finished_ok.connect(on_ok)
        worker.finished_err.connect(on_err)
        worker.finished.connect(_cleanup)
        worker.start()

    def set_pinned(self, pinned: bool) -> None:
        self._is_pinned = bool(pinned)
        self.pin_btn.setVisible(bool(self.page_spec.get("pinnable", True)))
        self._sync_pin_button()

    def _sync_pin_button(self) -> None:
        label = tr("ext.nav.unpin" if self._is_pinned else "ext.nav.pin")
        icon_name = "pin_off" if self._is_pinned else "pin"
        self.pin_btn.setText(label)
        self.pin_btn.setToolTip(label)
        self.pin_btn.setIcon(icons.vector_icon(icon_name, theme.TEXT_MUTED, 14))

    def set_open_params(self, params: dict[str, Any] | None) -> None:
        self._open_params = dict(params or {})
        if self.isVisible() and not self._shutting_down:
            self.refresh_now(force=True, preserve_drafts=False)

    def refresh_now(self, *, force: bool = True, preserve_drafts: bool = True) -> None:
        self._request_render(force=force, preserve_drafts=preserve_drafts, owner_action=False)

    def _request_render(self, *, force: bool, owner_action: bool, preserve_drafts: bool = True) -> None:
        if self._shutting_down or self._action_pending or self._active_dialog is not None:
            return
        if self._busy and not force:
            return
        self._preserve_drafts_on_render = preserve_drafts
        self.error_banner.hide()
        if not self._loaded_once:
            self.loading_lbl.show()
        locale = i18n.language
        theme_mode = theme.manager().resolved
        mgr = self._manager
        ext_id = self.ext_id
        pid = self.page_id
        render_params = dict(self._open_params) if self._open_params else None
        self._open_params.clear()
        manual = owner_action and (self._last_tree or {}).get("_host_controls") in ("open", "closed")
        render = mgr._open_agent_controls if manual else mgr.render_ui_page
        self._start_worker(
            lambda: render(
                ext_id,
                pid,
                locale=locale,
                theme_mode=theme_mode,
                params=render_params,
                timeout_seconds=10.0,
            ),
            self._on_render_ok,
            self._on_render_err,
        )

    def _clear_dynamic_header_actions(self) -> None:
        for btn in self._dynamic_action_btns:
            self.header_actions.removeWidget(btn)
            btn.hide()
            btn.deleteLater()
        self._dynamic_action_btns.clear()

    def _apply_header_tree_chrome(self, tree: dict[str, Any]) -> None:
        compact = bool(tree.get("compact_header"))
        self.back_btn.setVisible(not compact)
        mode = tree.get("_host_controls")
        self.refresh_btn.setVisible(not compact or bool(mode))
        if mode == "closed":
            self.refresh_btn.setText("Open controls" if i18n.language == LANG_EN else "Открыть управление")
        else:
            self.refresh_btn.setText(tr("ext.host.refresh"))
        self.manage_btn.setVisible(not compact)

        fallback_title, fallback_desc = self._localized_spec_texts()
        title = str(tree.get("title") or fallback_title)
        subtitle = str(tree.get("subtitle") or ("" if compact else fallback_desc))
        self.set_header(title, subtitle)

        header_status = tree.get("header_status")
        if isinstance(header_status, dict) and (header_status.get("label") or header_status.get("text")):
            self.sdk_badge.setText(str(header_status.get("label") or header_status.get("text") or ""))
            tone = str(header_status.get("tone") or "accent")
            self.sdk_badge.set_variant(tone if tone in ("ok", "warn", "err", "accent", "neutral") else "accent")
        else:
            self.sdk_badge.setText(tr("ext.host.badge_sdk", version=str(self.page_spec.get("api_version") or "1.4")))
            self.sdk_badge.set_variant("accent")

        self._clear_dynamic_header_actions()
        raw_actions = tree.get("header_actions")
        if isinstance(raw_actions, list):
            for act in raw_actions:
                if not isinstance(act, dict):
                    continue
                icon_only = bool(act.get("icon_only"))
                label = str(act.get("label") or "")
                btn = QPushButton("" if icon_only else label, self)
                icon_name = str(act.get("icon") or "")
                if icon_name:
                    btn.setIcon(icons.vector_icon(icon_name, theme.TEXT, 14))
                if icon_only:
                    btn.setObjectName("ExtUiIconBtn")
                    btn.setFixedSize(30, 30)
                    tip = str(act.get("tooltip") or label)
                    if tip:
                        btn.setToolTip(tip)
                else:
                    variant = str(act.get("variant") or "ghost")
                    btn.setObjectName({"primary": "Primary", "danger": "Danger"}.get(variant, "Ghost"))
                    btn.setFixedHeight(30)
                    if act.get("tooltip"):
                        btn.setToolTip(str(act.get("tooltip")))
                btn.setEnabled(not bool(act.get("disabled")))
                btn.setAccessibleName(label or btn.toolTip())
                btn.clicked.connect(
                    lambda _checked=False, spec=act: self.renderer._dispatch_action(
                        str(spec.get("id") or spec.get("action_id") or ""),
                        str(spec.get("label") or ""),
                        dict(spec.get("payload") or {}),
                        dangerous=bool(spec.get("dangerous")),
                        confirm=spec.get("confirm"),
                    )
                )
                self.header_actions.addWidget(btn)
                self._dynamic_action_btns.append(btn)

        tree_interval = tree.get("refresh_interval_ms")
        if isinstance(tree_interval, int):
            if tree_interval >= 1000:
                if self._auto_timer.interval() != tree_interval:
                    self._auto_timer.setInterval(tree_interval)
                if self.isVisible() and not self._auto_timer.isActive():
                    self._auto_timer.start()
            elif tree_interval == 0 and int(self.page_spec.get("refresh_interval_ms") or 0) == 0:
                self._auto_timer.stop()

    def _on_render_ok(self, generation: int, tree: dict[str, Any]) -> None:
        if self._shutting_down or generation != self._generation:
            return
        self._busy = False
        self._loaded_once = True
        self.refresh_btn.setEnabled(True)
        self.loading_lbl.hide()
        self.unavailable_state.hide()
        self.error_banner.hide()
        scroll_bar = self._reference_scroll.verticalScrollBar() if self._reference_scroll is not None else None
        saved_scroll = scroll_bar.value() if scroll_bar is not None else 0
        self._last_tree = tree
        self._apply_header_tree_chrome(tree)
        self.renderer.show()
        preserve = self._preserve_drafts_on_render
        self._preserve_drafts_on_render = True
        self.renderer.render_tree(tree, extension_name=self.ext_name, preserve_drafts=preserve)
        if scroll_bar is not None and saved_scroll > 0:
            QTimer.singleShot(0, lambda v=saved_scroll, sb=scroll_bar: sb.setValue(min(v, sb.maximum())))

    def _on_render_err(self, generation: int, reason: str) -> None:
        if self._shutting_down or generation != self._generation:
            return
        self._busy = False
        self.refresh_btn.setEnabled(True)
        self.loading_lbl.hide()
        self.error_banner.message_label.setText(reason or tr("ext.host.unavailable_desc"))
        self.error_banner.show()
        if self._last_tree is None:
            self.renderer.hide()
            self.unavailable_state.show()

    def _on_action_triggered(self, action_id: str, payload: dict[str, Any], confirmed: bool) -> None:
        if self._shutting_down or self._busy or self._active_dialog is not None:
            return
        self._action_pending = True
        self.renderer.setEnabled(False)
        self.error_banner.hide()
        locale = i18n.language
        theme_mode = theme.manager().resolved
        mgr = self._manager
        ext_id = self.ext_id
        pid = self.page_id
        self._start_worker(
            lambda: mgr.invoke_ui_action(
                ext_id,
                pid,
                action_id,
                payload,
                locale=locale,
                theme_mode=theme_mode,
                confirmed=confirmed,
                timeout_seconds=20.0,
            ),
            self._on_action_ok,
            self._on_action_err,
        )

    def _on_action_ok(self, generation: int, result: dict[str, Any]) -> None:
        if self._shutting_down or generation != self._generation:
            return
        self._busy = False
        self._action_pending = False
        self.renderer.setEnabled(True)
        self.refresh_btn.setEnabled(True)
        if not self.isVisible():
            self._needs_refresh_on_show = True
            return
        msg = str(result.get("message") or "").strip()
        ok = bool(result.get("ok", True))
        copy_text = str(result.get("copy_text") or "")
        if copy_text:
            copy_text_to_clipboard(copy_text)
            msg = msg or tr("ext.host.copied")
        if msg:
            self.status_message.emit(msg, str(result.get("tone") or ("ok" if ok else "err")))
        if ok and result.get("clear_drafts"):
            self.renderer.clear_submitted_drafts()
        nav_tab = str(result.get("navigate_tab") or "").strip()
        if nav_tab:
            self.renderer.navigate_tab(nav_tab)
        nav_page = str(result.get("navigate_page") or "").strip()
        if nav_page:
            self.navigate_page_requested.emit(nav_page)
            return
        dialog_spec = result.get("dialog")
        if isinstance(dialog_spec, dict):
            manager, ext_id, page_id = self._manager, self.ext_id, self.page_id
            locale, mode = i18n.language, theme.manager().resolved

            def invoke(aid: str, payload: dict[str, Any], confirmed: bool) -> dict[str, Any]:
                return manager.invoke_ui_action(
                    ext_id, page_id, aid, payload, locale=locale, theme_mode=mode,
                    confirmed=confirmed, timeout_seconds=20.0,
                )

            dlg = ExtensionDeclarativeDialog(
                dialog_spec,
                action_invoker=invoke,
                parent=self.window() or self,
            )
            dlg.navigate_requested.connect(self.navigate_page_requested.emit)
            dlg.copy_feedback.connect(self.status_message.emit)
            self._active_dialog = dlg
            dlg.exec()
            if self._active_dialog is not dlg:
                return
            self._active_dialog = None
            if self._shutting_down or not self.isVisible() or generation != self._generation:
                return
            if dlg.was_mutated or result.get("refresh", True):
                self._request_render(force=True, preserve_drafts=True, owner_action=True)
            return
        if result.get("refresh", True):
            self._request_render(force=True, preserve_drafts=True, owner_action=True)

    def _on_action_err(self, generation: int, reason: str) -> None:
        if self._shutting_down or generation != self._generation:
            return
        self._busy = False
        self._action_pending = False
        self.renderer.setEnabled(True)
        self.refresh_btn.setEnabled(True)
        message = tr("ext.host.action_err", reason=reason)
        self.error_banner.message_label.setText(message)
        self.error_banner.show()
        self.status_message.emit(message, "err")

    def retranslate(self) -> None:
        title, desc = self._localized_spec_texts()
        self.set_header(title, desc)
        self.back_btn.setText(f"← {tr('nav.extensions')}")
        self.sdk_badge.setText(tr("ext.host.badge_sdk", version=str(self.page_spec.get("api_version") or "1.4")))
        self.pin_btn.setVisible(bool(self.page_spec.get("pinnable", True)))
        self._sync_pin_button()
        self.refresh_btn.setText(tr("ext.host.refresh"))
        self.manage_btn.setText(tr("ext.host.manage"))
        self.loading_lbl.setText(tr("ext.host.loading"))
        self.unavailable_state.set_content(tr("ext.host.unavailable_title"), tr("ext.host.unavailable_desc"))
        if self._loaded_once:
            if self.isVisible() and not self._busy:
                self.refresh_now(force=False, preserve_drafts=True)
            else:
                self._needs_refresh_on_show = True

    def apply_theme(self) -> None:
        self._sync_pin_button()
        self.error_banner.apply_theme()
        self.unavailable_state.apply_theme()
        if self._last_tree is not None:
            self._apply_header_tree_chrome(self._last_tree)
            self.renderer.render_tree(self._last_tree, extension_name=self.ext_name, preserve_drafts=True)
            if not self.isVisible():
                self._needs_refresh_on_show = True

    def shutdown(self) -> None:
        self._shutting_down = True
        self._generation += 1
        self._auto_timer.stop()
        self._reject_active_dialog()
        for worker in list(self._workers):
            if worker.isRunning():
                worker.wait(1500)
        self._workers.clear()
