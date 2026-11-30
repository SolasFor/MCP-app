"""Compact structured log viewer panel backed by %APPDATA%\\MCPApp\\logs\\."""
from __future__ import annotations

import threading
from pathlib import Path

from PyQt6.QtCore import QAbstractTableModel, QModelIndex, Qt, QUrl, pyqtSignal
from PyQt6.QtGui import QAction, QColor, QDesktopServices, QFont, QPainter
from PyQt6.QtWidgets import (
    QCheckBox,
    QButtonGroup,
    QFrame,
    QBoxLayout,
    QFileDialog,
    QAbstractItemView,
    QHeaderView,
    QTableView,
    QStyledItemDelegate,
    QStyleOptionViewItem,
    QStyle,
    QLabel,
    QHBoxLayout,
    QLineEdit,
    QPlainTextEdit,
    QPushButton,
    QSizePolicy,
    QVBoxLayout,
    QWidget,
)

from app.core.logging_manager import LOG_COMPONENTS, LOG_LEVELS, get_logging_manager
from app.core.atomic_io import atomic_write_text
from app.paths import user_data_dir
from app.ui.components.silent_dialog import SilentMessageBox
from app.ui import icons, theme
from app.ui.components.cards import Badge, FlowLayout
from app.ui.components.safe_combo import SafeComboBox
from app.ui.i18n import tr
from app.ui.widgets import LogView


_ROOT_INDEX = QModelIndex()


class LogEventModel(QAbstractTableModel):
    """Read-only structured view of the existing filtered and redacted log records."""

    def __init__(self, parent: QWidget) -> None:
        super().__init__(parent)
        self.records: list[tuple[str, str, str, str]] = []

    def rowCount(self, parent: QModelIndex = _ROOT_INDEX) -> int:  # noqa: N802
        return 0 if parent.isValid() else len(self.records)

    def columnCount(self, parent: QModelIndex = _ROOT_INDEX) -> int:  # noqa: N802
        return 0 if parent.isValid() else 4

    def data(self, index: QModelIndex, role: int = int(Qt.ItemDataRole.DisplayRole)) -> object:
        if not index.isValid() or not 0 <= index.row() < len(self.records):
            return None
        stamp, source, level, message = self.records[index.row()]
        if role == Qt.ItemDataRole.DisplayRole:
            return (stamp, level, tr(f"logs.reference.source.{source}") if source in ("backend", "tunnel", "oauth", "computer_use") else source, message)[index.column()]
        if role == Qt.ItemDataRole.ToolTipRole:
            return message
        if role == Qt.ItemDataRole.FontRole and index.column() == 0:
            font = QFont("Consolas")
            font.setPixelSize(12)
            return font
        if role == Qt.ItemDataRole.ForegroundRole and index.column() == 1:
            return QColor(theme.ERR if level in ("ERROR", "CRITICAL") else theme.WARN if level == "WARNING" else theme.REFERENCE_BLUE if level == "INFO" else theme.TEXT_MUTED)
        return None

    def headerData(self, section: int, orientation: Qt.Orientation, role: int = int(Qt.ItemDataRole.DisplayRole)) -> object:  # noqa: N802
        if role == Qt.ItemDataRole.DisplayRole and orientation == Qt.Orientation.Horizontal and 0 <= section < 4:
            return tr(("logs.reference.time", "logs.reference.level", "logs.reference.source", "logs.reference.message")[section])
        return None

    def update_records(self, records: list[tuple[str, str, str, str]]) -> None:
        if self.records == records:
            return
        self.beginResetModel()
        self.records = records
        self.endResetModel()


class ReferenceLogLevelDelegate(QStyledItemDelegate):
    """Keep severity colors on selected rows, matching the reference table."""

    def paint(self, painter: QPainter | None, option: QStyleOptionViewItem, index: QModelIndex) -> None:
        if painter is None:
            return
        color = index.data(Qt.ItemDataRole.ForegroundRole)
        if not isinstance(color, QColor):
            super().paint(painter, option, index)
            return
        painter.save()
        selected = bool(option.state & QStyle.StateFlag.State_Selected)
        painter.fillRect(option.rect, QColor(theme.ACTIVE if selected else theme.SURFACE))
        painter.setPen(QColor(theme.HAIRLINE))
        painter.drawLine(option.rect.bottomLeft(), option.rect.bottomRight())
        painter.setFont(option.font)
        painter.setPen(color)
        level = str(index.data(Qt.ItemDataRole.DisplayRole) or "")
        text = "WARN" if level == "WARNING" else level
        rect = option.rect.adjusted(12, 0, -8, 0)
        painter.drawText(rect, Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignLeft,
                         painter.fontMetrics().elidedText(text, Qt.TextElideMode.ElideRight, rect.width()))
        painter.restore()


class LogViewerWidget(QWidget):
    """Compact structured log viewer maximizing vertical space for log output."""

    copy_requested = pyqtSignal(str, object)
    audit_requested = pyqtSignal()
    _page_loaded = pyqtSignal(int, list, int, bool)  # token, records, next_offset, has_more

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._load_token = 0
        self._next_offset = 0
        self._has_more = False
        self.protected_data_root = user_data_dir()

        root = QVBoxLayout(self)
        root.setContentsMargins(0, 0, 0, 0)
        root.setSpacing(12)

        # One compact toolbar with distinct filter and action groups.
        toolbar = QFrame()
        self.toolbar = toolbar
        toolbar.setObjectName("ReferenceToolbar")
        toolbar_layout = QVBoxLayout(toolbar)
        toolbar_layout.setContentsMargins(0, 0, 0, 0)
        toolbar_layout.setSpacing(9)
        root.addWidget(toolbar)
        top = QHBoxLayout()
        top.setSpacing(8)
        self.search_edit = QLineEdit()
        self.search_edit.setObjectName("LogFilterInput")
        self.search_edit.setFixedHeight(36)
        self._search_icon = QAction(self.search_edit)
        self.search_edit.addAction(self._search_icon, QLineEdit.ActionPosition.LeadingPosition)
        self.search_edit.setMinimumWidth(100)
        self.search_edit.setClearButtonEnabled(True)
        self.search_edit.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Fixed)
        self.search_edit.textChanged.connect(lambda txt: self.log_view.set_filters(query=txt))
        search_group = QVBoxLayout()
        search_group.setSpacing(3)
        self.search_label = QLabel()
        self.search_label.setObjectName("Hint")
        self.search_label.setBuddy(self.search_edit)
        self.search_label.hide()
        search_group.addWidget(self.search_edit)
        top.addLayout(search_group, 1)

        self.component_combo = SafeComboBox()
        self.component_combo.setMinimumWidth(100)
        self.component_combo.setFixedHeight(36)
        self.component_combo.setObjectName("LogFilterCombo")
        self.component_combo.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Fixed)
        self.component_combo.addItem("", "all")
        for comp in LOG_COMPONENTS:
            self.component_combo.addItem(f"{comp}.log", comp)
        self.component_combo.currentIndexChanged.connect(self._on_component_changed)
        source_group = QVBoxLayout()
        source_group.setSpacing(3)
        self.source_label = QLabel()
        self.source_label.setObjectName("Hint")
        self.source_label.setBuddy(self.component_combo)
        self.source_label.hide()
        self.component_combo.hide()

        self.level_combo = SafeComboBox()
        self.level_combo.setMinimumWidth(100)
        self.level_combo.setFixedHeight(36)
        self.level_combo.setObjectName("LogFilterCombo")
        self.level_combo.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Fixed)
        self.level_combo.addItem("", "ALL")
        for lvl in LOG_LEVELS:
            self.level_combo.addItem(lvl, lvl)
        self.level_combo.currentIndexChanged.connect(self._on_level_changed)
        level_group = QVBoxLayout()
        level_group.setSpacing(3)
        self.level_label = QLabel()
        self.level_label.setObjectName("Hint")
        self.level_label.setBuddy(self.level_combo)
        self.level_label.hide()
        level_group.addWidget(self.level_combo)
        top.addLayout(level_group, 0)
        toolbar_layout.addLayout(top)
        toolbar_layout.addSpacing(4)

        # Compact actions + counts row (wraps cleanly at 800px)
        actions_bar = QHBoxLayout()
        actions_bar.setSpacing(8)
        actions = FlowLayout(spacing=6)

        self.auto_scroll_check = QCheckBox()
        self.auto_scroll_check.setChecked(True)
        self.auto_scroll_check.toggled.connect(self.log_view_auto_scroll)
        self.pause_button = QPushButton()
        self.pause_button.setObjectName("ReferenceFilterButton")
        self.pause_button.setFixedHeight(34)
        self.pause_button.clicked.connect(lambda: self.auto_scroll_check.setChecked(not self.auto_scroll_check.isChecked()))
        self.auto_scroll_check.toggled.connect(self._sync_pause)
        top.addWidget(self.pause_button)

        self.open_folder_btn = QPushButton()
        self.open_folder_btn.setObjectName("LogAction")
        self.open_folder_btn.clicked.connect(self.open_logs_folder)

        self.copy_btn = QPushButton()
        self.copy_btn.setObjectName("LogAction")
        self.copy_btn.clicked.connect(
            lambda: self.copy_requested.emit(self.log_view.plain_text(), self.copy_btn)
        )

        self.clear_btn = QPushButton()
        self.clear_btn.setObjectName("ManagementAction")
        self.clear_btn.clicked.connect(self.clear_logs)

        self.load_more_btn = QPushButton()
        self.load_more_btn.setObjectName("LogAction")
        self.load_more_btn.clicked.connect(self.load_more)
        self.load_more_btn.hide()

        for btn in (
            self.open_folder_btn,
            self.copy_btn,
            self.clear_btn,
            self.load_more_btn,
        ):
            btn.setFixedHeight(25)
            actions.addWidget(btn)
        actions_bar.addLayout(actions, 1)
        actions_bar.addWidget(self.auto_scroll_check)

        badges = QHBoxLayout()
        badges.setSpacing(6)
        self.errors_badge = Badge("", variant="neutral")
        self.count_badge = Badge("", variant="neutral")
        self.errors_badge.setObjectName("LogCount")
        self.count_badge.setObjectName("LogCount")
        badges.addStretch(1)
        badges.addWidget(self.errors_badge)
        badges.addWidget(self.count_badge)
        self.source_strip = QWidget()
        self.source_strip.setObjectName("ReferenceFilterStrip")
        self.source_strip.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)
        source_row = QHBoxLayout(self.source_strip)
        source_row.setContentsMargins(0, 0, 0, 0)
        source_row.setSpacing(18)
        self.source_buttons = {}
        self.source_group = QButtonGroup(self)
        for key in ("all", "backend", "tunnel", "oauth"):
            button = QPushButton()
            button.setObjectName("ReferenceFilterTab")
            button.setCheckable(True)
            button.clicked.connect(lambda _checked=False, k=key: self.component_combo.setCurrentIndex(self.component_combo.findData(k)))
            self.source_group.addButton(button)
            self.source_buttons[key] = button
            source_row.addWidget(button)
        self.source_buttons["all"].setChecked(True)
        self.audit_button = QPushButton()
        self.audit_button.setObjectName("ReferenceFilterTab")
        self.audit_button.clicked.connect(self.audit_requested.emit)
        source_row.addWidget(self.audit_button)
        source_row.addStretch(1)
        self.more_sources = QPushButton("...")
        self.more_sources.setObjectName("ReferenceFilterTab")
        self.more_sources.clicked.connect(self._open_source_menu)
        source_row.addWidget(self.more_sources)
        toolbar_layout.addWidget(self.source_strip)
        self._reference_footer_actions = actions_bar

        self.log_view = LogView()
        self.log_view.counts_changed.connect(self._update_count)
        self.event_model = LogEventModel(self)
        self.event_table = QTableView()
        self.event_table.setObjectName("ReferenceLogTable")
        self.event_table.setModel(self.event_model)
        self.event_table.setItemDelegateForColumn(1, ReferenceLogLevelDelegate(self.event_table))
        self.event_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.event_table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.event_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.event_table.setWordWrap(False)
        self.event_table.setShowGrid(False)
        self.event_table.verticalHeader().hide()
        self.event_table.verticalHeader().setDefaultSectionSize(30)
        header = self.event_table.horizontalHeader()
        header.setFixedHeight(34)
        header.setSectionResizeMode(0, QHeaderView.ResizeMode.Interactive)
        header.setSectionResizeMode(1, QHeaderView.ResizeMode.Interactive)
        header.setSectionResizeMode(2, QHeaderView.ResizeMode.Interactive)
        header.setDefaultAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
        header.setSectionResizeMode(3, QHeaderView.ResizeMode.Stretch)
        self.event_table.selectionModel().currentChanged.connect(self._select_event)
        self.table_panel = QFrame()
        self.table_panel.setObjectName("ReferenceLogPanel")
        table_layout = QVBoxLayout(self.table_panel)
        table_layout.setContentsMargins(1, 1, 1, 1)
        table_layout.setSpacing(0)
        table_layout.addWidget(self.event_table, 1)
        table_layout.addWidget(self.log_view, 1)
        # Match the reference table footer. Less frequent actions are preserved
        # in the source overflow menu, not another full-width toolbar.
        badges.removeWidget(self.count_badge)
        badges.insertWidget(0, self.count_badge)
        badges.addWidget(self.auto_scroll_check)
        self.log_footer = QWidget()
        self.log_footer.setObjectName("ReferenceLogFooter")
        self.log_footer.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)
        self.log_footer.setMinimumHeight(34)
        badges.setContentsMargins(11, 4, 11, 4)
        self.log_footer.setLayout(badges)
        table_layout.addWidget(self.log_footer)
        self.event_table.hide()
        self.text_mode = QPushButton()
        self.text_mode.setObjectName("LogAction")
        self.text_mode.setCheckable(True)
        self.text_mode.toggled.connect(self._toggle_text_mode)
        self.text_mode.setObjectName("ReferenceFilterButton")
        self.text_mode.setFixedHeight(34)
        top.addWidget(self.text_mode)
        self._overflow_actions = (self.open_folder_btn, self.copy_btn, self.load_more_btn)
        for button in self._overflow_actions:
            actions.removeWidget(button)
            button.setParent(self)
            button.hide()
        self.export_redacted_btn = QPushButton()
        self.export_redacted_btn.setObjectName("ManagementAction")
        self.export_redacted_btn.setFixedHeight(34)
        self.export_redacted_btn.clicked.connect(self._export_redacted_interactive)
        self.log_view.counts_changed.connect(self._refresh_event_table)

        self.detail_title = QLabel()
        self.detail_title.setObjectName("SectionTitle")
        self.detail_title.setWordWrap(True)
        self.detail_title.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        self.detail_copy = QPushButton()
        self.detail_copy.setObjectName("LogAction")
        self.detail_copy.clicked.connect(
            lambda: self.copy_requested.emit(self.detail_text.toPlainText(), self.detail_copy)
        )
        detail_header = QHBoxLayout()
        detail_header.addWidget(self.detail_title, 1)
        detail_header.addWidget(self.detail_copy)
        detail_panel = QFrame()
        detail_panel.setObjectName("ReferenceInspector")
        detail_layout = QVBoxLayout(detail_panel)
        detail_layout.setContentsMargins(15, 13, 15, 13)
        detail_layout.addLayout(detail_header)
        self.detail_text = QPlainTextEdit()
        self.detail_text.setReadOnly(True)
        self.detail_text.setUndoRedoEnabled(False)
        self.detail_text.setMinimumHeight(68)
        self.detail_text.setMaximumHeight(180)
        self.detail_text.setObjectName("ReferenceLogDetail")
        detail_layout.addWidget(self.detail_text, 1)
        self.detail_note = QLabel()
        self.detail_note.setObjectName("Hint")
        self.detail_note.setWordWrap(True)
        detail_layout.addWidget(self.detail_note)
        self.detail_panel = detail_panel
        self.log_columns = QBoxLayout(QBoxLayout.Direction.LeftToRight)
        self.log_columns.setSpacing(14)
        self.log_columns.addWidget(self.table_panel, 65)
        self.log_columns.addWidget(detail_panel, 35)
        root.addLayout(self.log_columns)
        root.addStretch(1)
        self.text_mode.setChecked(True)
        self._fit_log_columns()
        self.log_view.cursorPositionChanged.connect(self._sync_selected_line)
        self.log_view.textChanged.connect(self._sync_selected_line)
        self._sync_selected_line()

        self._page_loaded.connect(self._apply_loaded_page)
        self.retranslate()
        self._update_count(0, 0)
        self.apply_theme()

    def _sync_pause(self, enabled: bool) -> None:
        self.pause_button.setText(tr("logs.reference.pause" if enabled else "logs.reference.resume"))

    def export_redacted_to(self, path: Path) -> None:
        # Export only the currently displayed normal log text, never the audit
        # store, credentials, diagnostics bundle or other application files.
        destination = path.resolve()
        manager = get_logging_manager()
        for root in (self.protected_data_root, user_data_dir(), manager.base_dir):
            if destination.is_relative_to(Path(root).resolve()):
                raise ValueError("Cannot export into protected application storage")
        self.log_view.flush_now()
        text = manager.redactor.redact_text(self.log_view.plain_text())
        atomic_write_text(destination, text, restrict_acl=True)

    def _export_redacted_interactive(self) -> None:
        filename, _ = QFileDialog.getSaveFileName(self, tr("logs.reference.export"), "mcp-app-logs.txt", "Text (*.txt);;All files (*)")
        if not filename:
            return
        try:
            self.export_redacted_to(Path(filename))
        except (OSError, ValueError):
            SilentMessageBox.warning(self, tr("logs.reference.export"), tr("logs.reference.export_error"))

    def _open_source_menu(self) -> None:
        from PyQt6.QtWidgets import QMenu
        menu = QMenu(self.more_sources)
        for i in range(self.component_combo.count()):
            action = menu.addAction(self.component_combo.itemText(i))
            action.setCheckable(True)
            action.setChecked(i == self.component_combo.currentIndex())
            action.triggered.connect(lambda _checked=False, index=i: self.component_combo.setCurrentIndex(index))
        menu.addSeparator()
        for button in self._overflow_actions:
            action = menu.addAction(button.text())
            action.setEnabled(button.isEnabled() and (button is not self.load_more_btn or self._has_more))
            if button is self.text_mode:
                action.setCheckable(True)
                action.setChecked(button.isChecked())
            action.triggered.connect(lambda _checked=False, b=button: b.click())
        menu.exec(self.more_sources.mapToGlobal(self.more_sources.rect().bottomLeft()))
        menu.deleteLater()

    def _fit_log_columns(self) -> None:
        compact = self.width() < 850
        terminal = self.text_mode.isChecked()
        side_by_side = terminal and self.width() >= 600
        self.log_columns.setDirection(QBoxLayout.Direction.LeftToRight if side_by_side else QBoxLayout.Direction.TopToBottom)
        available = max(130, self.height() - self.toolbar.sizeHint().height() - 24)
        if side_by_side:
            height = min(available, 235 if compact else 345)
            self.table_panel.setFixedHeight(height)
            self.detail_panel.setFixedHeight(height)
        else:
            detail_height = 126 if compact else 144
            table_height = min(235 if compact else 345, max(100, available - detail_height - self.log_columns.spacing()))
            self.table_panel.setFixedHeight(table_height)
            self.detail_panel.setFixedHeight(detail_height)

    def resizeEvent(self, event) -> None:  # noqa: N802, ANN001
        super().resizeEvent(event)
        if hasattr(self, "log_columns"):
            self._fit_log_columns()
        if hasattr(self, "event_table"):
            width = self.event_table.viewport().width()
            for column, fraction in enumerate((.14, .12, .21)):
                self.event_table.setColumnWidth(column, max(74, int(width * fraction)))

    def _toggle_text_mode(self, text_mode: bool) -> None:
        self.log_view.setVisible(text_mode)
        self.event_table.setVisible(not text_mode)
        if hasattr(self, "log_columns"):
            self._fit_log_columns()
        self.text_mode.setText(tr("logs.reference.table_mode" if text_mode else "logs.reference.text_mode"))
        if text_mode:
            self._sync_selected_line()
        else:
            self._select_event(self.event_table.currentIndex(), QModelIndex())

    def _refresh_event_table(self, _shown: int, _total: int) -> None:
        old = self.event_table.currentIndex().row()
        old_record = self.event_model.records[old] if 0 <= old < len(self.event_model.records) else None
        follow_tail = self.auto_scroll_check.isChecked() and (old_record is None or old == len(self.event_model.records) - 1)
        records = self.log_view.visible_records()
        self.event_model.update_records(records)
        if not records:
            if not self.text_mode.isChecked():
                self.detail_text.clear()
                self.detail_copy.setEnabled(False)
            return
        if follow_tail:
            row = len(records) - 1
        elif old_record in records:
            row = records.index(old_record)
        else:
            row = len(records) - 1 if self.auto_scroll_check.isChecked() else 0
        self.event_table.selectRow(row)
        self._select_event(self.event_model.index(row, 0), QModelIndex())
        if follow_tail:
            self.event_table.scrollToBottom()

    def _select_event(self, current: QModelIndex, _previous: QModelIndex) -> None:
        if self.text_mode.isChecked():
            return
        row = current.row()
        if 0 <= row < len(self.event_model.records):
            stamp, source, level, message = self.event_model.records[row]
            self.detail_text.setPlainText(f"{stamp} · {level} · {source}" + chr(10) + message)
            self.detail_copy.setEnabled(True)
        else:
            self.detail_text.clear()
            self.detail_copy.setEnabled(False)

    def _sync_selected_line(self) -> None:
        if hasattr(self, "text_mode") and not self.text_mode.isChecked():
            return
        cursor = self.log_view.textCursor()
        block = cursor.block().text()
        offset = cursor.positionInBlock()
        # LogView batches HTML using line separators in a single QTextBlock.
        start = max(block.rfind(chr(0x2028), 0, offset), block.rfind(chr(10), 0, offset)) + 1
        ends = [pos for sep in (chr(0x2028), chr(10)) if (pos := block.find(sep, offset)) >= 0]
        line = block[start:min(ends) if ends else len(block)]
        if self.detail_text.toPlainText() != line:
            self.detail_text.setPlainText(line)
        self.detail_copy.setEnabled(bool(line))

    def log_view_auto_scroll(self, enabled: bool) -> None:
        self.log_view.set_auto_scroll(enabled)

    def _on_component_changed(self, _index: int) -> None:
        comp = str(self.component_combo.currentData() or "all")
        for key, button in self.source_buttons.items():
            button.setChecked(comp == key)
        self.log_view.set_filters(source=comp)
        self.reload_from_disk(comp)

    def _on_level_changed(self, _index: int) -> None:
        lvl = str(self.level_combo.currentData() or "ALL")
        self.log_view.set_filters(level=lvl)

    def reload_from_disk(self, component: str | None = None) -> None:
        comp = component or str(self.component_combo.currentData() or "all")
        self._load_token += 1
        tok = self._load_token
        self._next_offset = 0
        self._has_more = False
        self.load_more_btn.hide()

        def worker() -> None:
            lm = get_logging_manager()
            lm.flush(timeout=0.5)
            records, next_off, has_more = lm.read_tail_page(comp, offset_from_end=0, max_lines=400)
            self._page_loaded.emit(tok, records, next_off, has_more)

        threading.Thread(target=worker, name="log-tail-loader", daemon=True).start()

    def load_more(self) -> None:
        if not self._has_more:
            return
        comp = str(self.component_combo.currentData() or "all")
        tok = self._load_token
        offset = self._next_offset
        self.load_more_btn.setEnabled(False)

        def worker() -> None:
            lm = get_logging_manager()
            records, next_off, has_more = lm.read_tail_page(
                comp,
                offset_from_end=offset,
                max_lines=400,
            )
            self._page_loaded.emit(-tok, records, next_off, has_more)

        threading.Thread(target=worker, name="log-page-loader", daemon=True).start()

    def _apply_loaded_page(self, tok: int, records: list, next_off: int, has_more: bool) -> None:
        prepend = tok < 0
        if abs(tok) != self._load_token:
            return
        self._next_offset = next_off
        self._has_more = has_more
        self.load_more_btn.setEnabled(True)
        self.load_more_btn.hide()
        if records or not prepend:
            if prepend:
                self.log_view.load_records(records, prepend=True)
            elif not self.log_view.plain_text().strip() or self.component_combo.currentData() != "all":
                self.log_view.load_records(records, prepend=False)

    def _update_count(self, shown: int, total: int) -> None:
        self.count_badge.setText(tr("logs.count", shown=shown, total=total))
        err_cnt = self.log_view.error_count()
        self.errors_badge.setText(tr("logs.errors_count", count=err_cnt))
        self.errors_badge.set_variant("err" if err_cnt > 0 else "neutral")

    def open_logs_folder(self) -> None:
        QDesktopServices.openUrl(QUrl.fromLocalFile(str(get_logging_manager().base_dir)))

    def clear_logs(self) -> None:
        comp = str(self.component_combo.currentData() or "all")
        get_logging_manager().clear_normal_logs(comp)
        self.log_view.clear_log()

    def retranslate(self) -> None:
        self.detail_title.setText(tr("logs.reference.event_details"))
        self.detail_note.setText(tr("logs.reference.redacted_note"))
        self.audit_button.setText(tr("logs.reference.security"))
        self.audit_button.setToolTip(tr("logs.tab.audit"))
        self.export_redacted_btn.setText(tr("logs.reference.export"))
        self._sync_pause(self.auto_scroll_check.isChecked())
        for key, button in self.source_buttons.items():
            button.setText(tr(f"logs.reference.source.{key}"))
        self.text_mode.setText(tr("logs.reference.table_mode" if self.text_mode.isChecked() else "logs.reference.text_mode"))
        self.event_model.headerDataChanged.emit(Qt.Orientation.Horizontal, 0, 3)
        self.detail_copy.setText(tr("common.copy"))
        self.detail_text.setPlaceholderText(tr("logs.select_event"))
        self.search_label.setText(tr("logs.filter.search"))
        self.source_label.setText(tr("logs.filter.source"))
        self.level_label.setText(tr("logs.filter.level"))
        self.search_edit.setPlaceholderText(tr("logs.search"))
        self.auto_scroll_check.setText(tr("logs.autoscroll"))
        self.open_folder_btn.setText(tr("logs.open_folder"))
        self.copy_btn.setText(tr("logs.copy"))
        self.clear_btn.setText(tr("logs.clear"))
        self.load_more_btn.setText(tr("logs.load_more"))
        if self.component_combo.count() > 0:
            self.component_combo.setItemText(0, tr("logs.source.all"))
        if self.level_combo.count() > 0:
            self.level_combo.setItemText(0, tr("logs.level.all"))
        shown, total = self.log_view.records_count()
        self._update_count(shown, total)
        self.log_view.re_render()

    def apply_theme(self) -> None:
        self._search_icon.setIcon(icons.vector_icon("search", theme.TEXT_MUTED, 15))
        self.log_view.re_render()
        err_cnt = self.log_view.error_count()
        self.errors_badge.set_variant("err" if err_cnt > 0 else "neutral")
        self.count_badge.set_variant("neutral")
