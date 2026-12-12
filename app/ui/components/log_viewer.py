"""Session-only terminal viewer; persisted logs and security audit remain separate."""
from __future__ import annotations

from typing import Callable

from PyQt6.QtCore import Qt, QUrl, pyqtSignal
from PyQt6.QtGui import QAction, QDesktopServices
from PyQt6.QtWidgets import QFrame, QHBoxLayout, QLineEdit, QMenu, QPlainTextEdit, QPushButton, QSizePolicy, QVBoxLayout, QWidget

from app.core.logging_manager import LOG_COMPONENTS, get_logging_manager
from app.ui import icons, theme
from app.ui.components.cards import Badge
from app.ui.components.context_menu import menu_icon
from app.ui.components.safe_combo import SafeComboBox
from app.ui.i18n import tr
from app.ui.widgets import LogView


class LogViewerWidget(QWidget):
    """Filter in-memory records from the current application session only."""

    copy_requested = pyqtSignal(str, object)
    audit_requested = pyqtSignal()

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        root = QVBoxLayout(self)
        root.setContentsMargins(0, 0, 0, 0)
        root.setSpacing(12)
        self.toolbar = QFrame()
        self.toolbar.setObjectName("ReferenceToolbar")
        top = QHBoxLayout(self.toolbar)
        top.setContentsMargins(0, 0, 0, 0)
        top.setSpacing(8)
        self.log_view = LogView()
        self.search_edit = QLineEdit()
        self.search_edit.setObjectName("LogFilterInput")
        self.search_edit.setClearButtonEnabled(True)
        self.search_edit.setMinimumWidth(80)
        self.search_edit.setFixedHeight(34)
        self.search_edit.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Fixed)
        self._search_icon = QAction(self.search_edit)
        self.search_edit.addAction(self._search_icon, QLineEdit.ActionPosition.LeadingPosition)
        self.search_edit.textChanged.connect(lambda txt: self.log_view.set_filters(query=txt))
        top.addWidget(self.search_edit, 1)
        self.component_combo = SafeComboBox()
        self.component_combo.setObjectName("LogFilterCombo")
        self.component_combo.setFixedHeight(34)
        self.component_combo.addItem("", "all")
        for comp in LOG_COMPONENTS:
            self.component_combo.addItem(comp, comp)
        self.component_combo.currentIndexChanged.connect(self._on_component_changed)
        self._ext_log_fetcher: Callable[[str], list[str]] | None = None
        self._ext_sources: list[tuple[str, str]] = []
        top.addWidget(self.component_combo)
        self.level_combo = SafeComboBox()
        self.level_combo.setObjectName("LogFilterCombo")
        self.level_combo.setFixedHeight(34)
        for key in ("ALL", "WARN", "ERR"):
            self.level_combo.addItem("", key)
        self.level_combo.currentIndexChanged.connect(lambda _i: self.log_view.set_filters(level=str(self.level_combo.currentData() or "ALL")))
        top.addWidget(self.level_combo)
        self.more_sources = QPushButton("…")
        self.more_sources.setObjectName("ManagementAction")
        self.more_sources.setFixedSize(34, 34)
        self.more_sources.setProperty("iconOnly", True)
        self.more_sources.clicked.connect(self._open_menu)
        top.addWidget(self.more_sources)
        root.addWidget(self.toolbar)
        self.table_panel = QFrame()
        self.table_panel.setObjectName("ReferenceLogPanel")
        panel = QVBoxLayout(self.table_panel)
        panel.setContentsMargins(1, 1, 1, 1)
        panel.setSpacing(0)
        panel.addWidget(self.log_view, 1)
        self.ext_logs_view = QPlainTextEdit()
        self.ext_logs_view.setObjectName("ConsoleLog")
        self.ext_logs_view.setReadOnly(True)
        self.ext_logs_view.hide()
        panel.addWidget(self.ext_logs_view, 1)
        footer = QWidget()
        footer.setObjectName("ReferenceLogFooter")
        footer.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)
        footer_layout = QHBoxLayout(footer)
        footer_layout.setContentsMargins(10, 4, 10, 4)
        self.count_badge = Badge("", variant="neutral")
        self.errors_badge = Badge("", variant="neutral")
        self.count_badge.setObjectName("LogCount")
        self.errors_badge.setObjectName("LogCount")
        footer_layout.addWidget(self.count_badge)
        footer_layout.addStretch(1)
        footer_layout.addWidget(self.errors_badge)
        panel.addWidget(footer)
        self.table_panel.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Expanding)
        root.addWidget(self.table_panel, 1)
        self.clear_btn = QPushButton()
        self.clear_btn.setObjectName("ManagementAction")
        self.clear_btn.clicked.connect(self.clear_logs)
        self.log_view.counts_changed.connect(self._update_count)
        self.retranslate()
        self.apply_theme()

    def _on_component_changed(self, _index: int) -> None:
        src = str(self.component_combo.currentData() or "all")
        if src.startswith("ext:"):
            ext_id = src[4:]
            lines: list[str] = []
            if self._ext_log_fetcher is not None:
                try:
                    lines = self._ext_log_fetcher(ext_id)
                except Exception as exc:  # noqa: BLE001
                    lines = [str(exc)]
            self.ext_logs_view.setPlainText("\n".join(lines))
            self.log_view.hide()
            self.ext_logs_view.show()
            return
        self.ext_logs_view.hide()
        self.log_view.show()
        self.log_view.set_filters(source=src)

    def set_dynamic_sources(
        self,
        sources: list[tuple[str, str]],
        fetcher: Callable[[str], list[str]] | None = None,
    ) -> None:
        self._ext_log_fetcher = fetcher
        self._ext_sources = list(sources)
        cur = str(self.component_combo.currentData() or "all")
        self.component_combo.blockSignals(True)
        try:
            base_count = 1 + len(LOG_COMPONENTS)
            while self.component_combo.count() > base_count:
                self.component_combo.removeItem(self.component_combo.count() - 1)
            for ext_id, label in self._ext_sources:
                self.component_combo.addItem(label, f"ext:{ext_id}")
            idx = self.component_combo.findData(cur)
            self.component_combo.setCurrentIndex(idx if idx >= 0 else 0)
        finally:
            self.component_combo.blockSignals(False)
        self._on_component_changed(self.component_combo.currentIndex())

    def _open_menu(self) -> None:
        menu = QMenu(self.more_sources)
        editor = self.log_view if self.ext_logs_view.isHidden() else self.ext_logs_view
        selected = editor.textCursor().hasSelection()

        def copy_displayed() -> None:
            cursor = editor.textCursor()
            # A refresh during the nested menu loop must never silently expand
            # a selection into the whole document or expose another source.
            if editor.isHidden() or (selected and not cursor.hasSelection()):
                return
            text = cursor.selection().toPlainText() if selected else editor.toPlainText()
            if text:
                self.copy_requested.emit(text, self.more_sources)

        label = tr("logs.copy_selection" if selected else "logs.copy_visible")
        copy = menu.addAction(menu_icon("copy"), label)
        copy.setEnabled(not editor.document().isEmpty())
        copy.triggered.connect(copy_displayed)
        menu.addSeparator()
        menu.addAction(menu_icon("folder"), tr("logs.open_folder"), self.open_logs_folder)
        menu.addAction(menu_icon("shield"), tr("logs.open_audit"), self.audit_requested.emit)
        menu.exec(self.more_sources.mapToGlobal(self.more_sources.rect().bottomLeft()))
        menu.deleteLater()

    def clear_logs(self) -> None:
        # Clear the session display only, not retained files or security audit.
        self.log_view.clear_log()

    def open_logs_folder(self) -> None:
        QDesktopServices.openUrl(QUrl.fromLocalFile(str(get_logging_manager().base_dir)))

    def _update_count(self, shown: int, total: int) -> None:
        self.count_badge.setText(tr("logs.count", shown=shown, total=total))
        err = self.log_view.error_count()
        self.errors_badge.setText(tr("logs.errors_count", count=err))
        self.errors_badge.set_variant("err" if err else "neutral")

    def retranslate(self) -> None:
        self.search_edit.setPlaceholderText(tr("logs.search"))
        self.component_combo.setItemText(0, tr("logs.session.all_sources"))
        self.component_combo.setAccessibleName(tr("logs.filter.source"))
        self.level_combo.setAccessibleName(tr("logs.filter.level"))
        self.more_sources.setAccessibleName(tr("common.actions"))
        for i, key in enumerate(("all", "warn", "err")):
            self.level_combo.setItemText(i, tr(f"logs.session.{key}"))
        self.clear_btn.setText(tr("logs.session.clear"))
        self.clear_btn.setToolTip(tr("logs.session.clear_hint"))
        self.more_sources.setToolTip(tr("common.actions"))
        self.log_view.re_render()
        self._update_count(*self.log_view.records_count())

    def apply_theme(self) -> None:
        self._search_icon.setIcon(icons.vector_icon("search", theme.TEXT_MUTED, 15))
        self.ext_logs_view.setStyleSheet(theme.mono_font_css_rule(-2))
        self.log_view.re_render()
        self._update_count(*self.log_view.records_count())
