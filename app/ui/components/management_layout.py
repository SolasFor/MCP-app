"""Shared compact management-page layouts using the application's theme primitives."""
from __future__ import annotations

from collections.abc import Sequence
from html import escape

from PyQt6.QtCore import QModelIndex, QRect, QSize, Qt, QTimer
from PyQt6.QtGui import QColor, QFont, QPainter, QResizeEvent
from PyQt6.QtWidgets import (
    QFrame,
    QHeaderView,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPushButton,
    QSplitter,
    QSizePolicy,
    QTabWidget,
    QStyledItemDelegate,
    QStyle,
    QStyleOptionViewItem,
    QTextBrowser,
    QVBoxLayout,
    QWidget,
)

from app.ui import icons, theme
from app.ui.components.cards import FlowLayout, SectionHeader
from app.ui.components.silent_dialog import SilentDialog
from app.ui.components.table import DataTable, TableCellCombo
from app.ui.i18n import tr


class ManagementPanel(QFrame):
    """A theme-aware surface with a consistent inset and vertical rhythm."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("Card")
        self.body = QVBoxLayout(self)
        self.body.setContentsMargins(10, 10, 10, 10)
        self.body.setSpacing(8)


def management_toolbar(
    search: QLineEdit,
    actions: Sequence[QWidget],
    *,
    filters: Sequence[QWidget] = (),
    compact: bool = False,
) -> ManagementPanel:
    """Separate searching/filtering from actions; wrap actions on narrow windows."""
    panel = ManagementPanel()
    panel.setObjectName("ReferenceToolbar")
    panel.body.setContentsMargins(0, 0, 0, 0)
    fields = QHBoxLayout()
    fields.setSpacing(8)
    search.setClearButtonEnabled(True)
    search.setMinimumWidth(80)
    if compact:
        search.setFixedHeight(36)
        search.setObjectName("LogFilterInput")
    fields.addWidget(search, 1)
    for control in filters:
        fields.addWidget(control)
    panel.body.addLayout(fields)

    action_row = FlowLayout(spacing=6)
    for action in actions:
        if compact and isinstance(action, QPushButton):
            compact_management_button(action, primary=action.objectName() == "Accent")
        action_row.addWidget(action)
    panel.body.addLayout(action_row)
    return panel


def compact_management_button(button: QPushButton, *, primary: bool = False) -> None:
    button.setObjectName("ManagementPrimary" if primary else "ManagementAction")
    button.setFixedHeight(28)
    button.setCursor(Qt.CursorShape.ArrowCursor)


class ManagementGuideDialog(SilentDialog):
    """Readable localized instructions, including the original security notice."""

    def __init__(self, topic: str, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setWindowTitle(tr(f"{topic}.title"))
        self.resize(640, 520)
        self.setMinimumSize(440, 320)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(16, 16, 16, 16)
        layout.setSpacing(10)
        title = QLabel(tr(f"{topic}.title"))
        title.setObjectName("PageTitle")
        title.setWordWrap(True)
        layout.addWidget(title)

        self.browser = QTextBrowser()
        self.browser.setOpenExternalLinks(False)
        notice_key = "extensions.isolation_notice" if topic == "extensions" else "devices.security_notice"
        sections = [
            ("management.guide.purpose", f"{topic}.guide.purpose"),
            ("management.guide.setup", f"{topic}.guide.setup"),
            ("management.guide.usage", f"{topic}.guide.usage"),
            ("management.guide.security", notice_key),
        ]
        body = "".join(
            f"<h3>{escape(tr(heading))}</h3><p>{escape(tr(text)).replace(chr(10), '<br>')}</p>"
            for heading, text in sections
        )
        self.browser.setHtml(body)
        layout.addWidget(self.browser, 1)
        close = QPushButton(tr("management.guide.close"))
        compact_management_button(close)
        close.clicked.connect(self.accept)
        layout.addWidget(close, 0, Qt.AlignmentFlag.AlignRight)


def management_guide_button(topic: str, parent: QWidget) -> QPushButton:
    button = QPushButton(tr("management.guide.open"), parent)
    compact_management_button(button)
    button.clicked.connect(lambda: ManagementGuideDialog(topic, parent).exec())
    return button


def management_list(table: QWidget, empty: QWidget) -> ManagementPanel:
    """Keep the table and its existing empty state in one resizable surface."""
    panel = ManagementPanel()
    panel.setObjectName("ReferenceToolbar")
    panel.body.setContentsMargins(0, 0, 0, 0)
    panel.body.addWidget(table, 1)
    panel.body.addWidget(empty, 1)
    return panel


class ManagementTabs(QTabWidget):
    """Full-width inspectors; translated tabs avoid cramped side-by-side panes."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._translation_keys: list[str] = []
        self._section_headers: list[tuple[SectionHeader | None, bool]] = []
        self.setUsesScrollButtons(True)

    def add_section(
        self,
        pane: QWidget,
        title_key: str,
        header: SectionHeader | None = None,
        *,
        controls: bool = False,
    ) -> None:
        self._section_headers.append((header, controls))
        self._hide_duplicate_header(header, controls)
        self._translation_keys.append(title_key)
        self.addTab(pane, tr(title_key))

    @staticmethod
    def _hide_duplicate_header(header: SectionHeader | None, controls: bool) -> None:
        if header is not None:
            if controls:
                header.title_label.hide()
                header.subtitle_label.hide()
            else:
                header.hide()

    def retranslate(self) -> None:
        for index, key in enumerate(self._translation_keys):
            self.setTabText(index, tr(key))
            self._hide_duplicate_header(*self._section_headers[index])


class ReferenceRowDelegate(QStyledItemDelegate):
    """Draw the reference two-line list without replacing the table or its actions."""

    def __init__(self, table: DataTable, title_column: int, fields: tuple[int, ...]) -> None:
        super().__init__(table)
        self.table = table
        self.title_column = title_column
        self.fields = fields

    def paint(self, painter: QPainter | None, option: QStyleOptionViewItem, index: QModelIndex) -> None:
        if painter is None:
            return
        if not self.table.property("referenceCompact") or index.column() != self.title_column:
            super().paint(painter, option, index)
            return
        painter.save()
        rect = option.rect
        selected = bool(option.state & QStyle.StateFlag.State_Selected)
        painter.fillRect(rect, QColor(theme.ACTIVE if selected else theme.SURFACE))
        painter.setPen(QColor(theme.HAIRLINE))
        painter.drawLine(rect.bottomLeft(), rect.bottomRight())
        title_font = QFont(option.font)
        title_font.setPixelSize(13)
        title_font.setWeight(QFont.Weight.DemiBold)
        painter.setFont(title_font)
        painter.setPen(QColor(theme.TEXT_STRONG))
        tile_icon = self.table.property("referenceIcon") or ""
        left = 12
        if tile_icon:
            tile = QRect(rect.x() + 10, rect.y() + (rect.height() - 28) // 2, 28, 28)
            painter.setPen(Qt.PenStyle.NoPen)
            painter.setBrush(QColor(theme.CONTROL))
            painter.drawRoundedRect(tile, 6, 6)
            icons.vector_icon(str(tile_icon), theme.TEXT_MUTED, 16).paint(painter, tile.adjusted(6, 6, -6, -6))
            painter.setPen(QColor(theme.TEXT_STRONG))
            left = 48
        width = max(0, rect.width() - left - 12)
        value = str(index.data(Qt.ItemDataRole.DisplayRole) or "")
        fm = painter.fontMetrics()
        painter.drawText(QRect(rect.x() + left, rect.y() + 9, width, 20),
                         Qt.AlignmentFlag.AlignVCenter, fm.elidedText(value, Qt.TextElideMode.ElideRight, width))
        sub = []
        for col in self.fields:
            item = self.table.item(index.row(), col)
            if item is not None and item.text():
                sub.append(item.text())
        caption_font = QFont(option.font)
        caption_font.setPixelSize(11)
        painter.setFont(caption_font)
        painter.setPen(QColor(theme.TEXT_MUTED))
        caption = painter.fontMetrics().elidedText("  ·  ".join(sub), Qt.TextElideMode.ElideRight, width)
        painter.drawText(QRect(rect.x() + left, rect.y() + 30, width, 20), Qt.AlignmentFlag.AlignVCenter, caption)
        painter.restore()

    def sizeHint(self, option: QStyleOptionViewItem, index: QModelIndex) -> QSize:  # noqa: N802
        size = super().sizeHint(option, index)
        if self.table.property("referenceCompact"):
            size.setHeight(max(60, size.height()))
        return size


class SelectionSummary(QWidget):
    """Compact selected-row context from the displayed model, not raw stored records."""

    def __init__(self, table: DataTable, title_column: int, fields: tuple[int, ...],
                 compact_columns: tuple[int, ...], *, icon: str = "") -> None:
        super().__init__()
        self.table = table
        self.title_column = title_column
        self.fields = fields
        self.compact_columns = compact_columns
        table.setProperty("referenceIcon", icon)
        root = QVBoxLayout(self)
        root.setContentsMargins(0, 0, 0, 0)
        root.setSpacing(4)
        row = QHBoxLayout()
        self.title = QLabel()
        self.title.setObjectName("ReferenceInspectorTitle")
        self.title.setTextFormat(Qt.TextFormat.PlainText)
        self.title.setWordWrap(True)
        self.title.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        self.all_columns = QPushButton()
        self.all_columns.setCheckable(True)
        self.all_columns.setObjectName("ManagementAction")
        self.all_columns.toggled.connect(self._apply_columns)
        row.addWidget(self.title, 1)
        row.addWidget(self.all_columns)
        root.addLayout(row)
        self.meta = QLabel()
        self.meta.setObjectName("Hint")
        self.meta.setTextFormat(Qt.TextFormat.PlainText)
        self.meta.setWordWrap(True)
        self.meta.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        root.addWidget(self.meta)
        self.meta.hide()
        self.value_rows: list[tuple[QWidget, QLabel, QLabel]] = []
        for _ in fields:
            field = QWidget()
            field.setObjectName("ReferenceKV")
            line = QHBoxLayout(field)
            line.setContentsMargins(0, 7, 0, 7)
            line.setSpacing(10)
            key = QLabel()
            key.setObjectName("Hint")
            key.setTextFormat(Qt.TextFormat.PlainText)
            val = QLabel()
            val.setObjectName("ReferenceValue")
            val.setTextFormat(Qt.TextFormat.PlainText)
            val.setWordWrap(True)
            val.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
            val.setAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
            field.setMinimumHeight(38)
            line.addWidget(key, 1)
            line.addWidget(val, 1)
            root.addWidget(field)
            self.value_rows.append((field, key, val))
        self.row_delegate = ReferenceRowDelegate(table, title_column, fields)
        table.setItemDelegateForColumn(title_column, self.row_delegate)
        self._refresh_timer = QTimer(self)
        self._refresh_timer.setSingleShot(True)
        self._refresh_timer.setInterval(0)
        self._refresh_timer.timeout.connect(self.refresh)
        table.itemSelectionChanged.connect(self._schedule_refresh)
        table.itemChanged.connect(self._schedule_refresh)
        table.rows_filtered.connect(self._schedule_refresh)
        model = table.model()
        if model is not None:
            model.rowsInserted.connect(self._schedule_refresh)
            model.rowsRemoved.connect(self._schedule_refresh)
            model.headerDataChanged.connect(self._schedule_refresh)
        self._apply_columns(False)
        self.refresh()

    def _schedule_refresh(self, *_args: object) -> None:
        self._refresh_timer.start()

    def _apply_columns(self, expanded: bool) -> None:
        self.table.setProperty("referenceCompact", not expanded)
        self._apply_row_height()
        for col in range(self.table.columnCount()):
            self.table.setColumnHidden(col, not expanded and col not in self.compact_columns)
        self.table.horizontalHeader().setSectionResizeMode(self.title_column, QHeaderView.ResizeMode.Stretch)

    def _apply_row_height(self) -> None:
        if not self.table.property("referenceCompact"):
            self.table._sync_metrics()
            height = self.table.verticalHeader().defaultSectionSize()
        else:
            height = max(60, self.table.fontMetrics().height() * 2 + 18)
            self.table.verticalHeader().setDefaultSectionSize(height)
        for row in range(self.table.rowCount()):
            self.table.setRowHeight(row, height)

    def _value(self, row: int, col: int) -> str:
        widget = self.table.cellWidget(row, col)
        if isinstance(widget, TableCellCombo):
            return widget.currentText()
        item = self.table.item(row, col)
        return item.text() if item is not None else ""

    def refresh(self) -> None:
        self.all_columns.setText(tr("management.all_columns"))
        self._apply_row_height()
        self.table.horizontalHeader().setSectionResizeMode(self.title_column, QHeaderView.ResizeMode.Stretch)
        container = self.table.parentWidget()
        layout = container.layout() if container is not None else None
        if self.table.property("referenceCompact"):
            if layout is not None:
                layout.setAlignment(self.table, Qt.AlignmentFlag.AlignTop)
            visible = [r for r in range(self.table.rowCount()) if not self.table.isRowHidden(r)]
            height = self.table.horizontalHeader().height() + sum(self.table.rowHeight(r) for r in visible[:7]) + 6
            self.table.setMaximumHeight(max(self.table.minimumHeight(), 100, height))
        else:
            if layout is not None:
                layout.setAlignment(self.table, Qt.AlignmentFlag(0))
            self.table.setMaximumHeight(16777215)
        self.table.updateGeometry()
        row = self.table.currentRow()
        selection = self.table.selectionModel()
        if (row < 0 or row >= self.table.rowCount() or self.table.isRowHidden(row)
                or selection is None or not selection.hasSelection()):
            self.title.setText(tr("management.select_item"))
            self.meta.clear()
            for field, _, _ in self.value_rows:
                field.hide()
            return
        name = self._value(row, self.title_column)
        self.title.setText(name[:160] or tr("management.select_item"))
        values = []
        for col in self.fields:
            header = self.table.horizontalHeaderItem(col)
            value = self._value(row, col)
            if header is not None and value:
                values.append(f"{header.text()}: {value[:100]}")
        self.meta.setText("  |  ".join(values))
        for col, (field, key, val) in zip(self.fields, self.value_rows, strict=True):
            header = self.table.horizontalHeaderItem(col)
            value = self._value(row, col)
            field.setVisible(bool(header is not None and value))
            key.setText(header.text() if header is not None else "")
            val.setText(value[:300])


def collection_with_toolbar(toolbar: QWidget, collection: QWidget) -> QWidget:
    host = QWidget()
    layout = QVBoxLayout(host)
    layout.setContentsMargins(0, 0, 0, 0)
    layout.setSpacing(12)
    layout.addWidget(toolbar)
    layout.addWidget(collection, 1)
    return host


def selection_inspector(summary: SelectionSummary, detail: QWidget) -> QWidget:
    """Keep selected context above an existing inspector without recreating its controls."""
    host = QFrame()
    host.setObjectName("ReferenceInspector")
    layout = QVBoxLayout(host)
    layout.setContentsMargins(16, 16, 16, 16)
    layout.setSpacing(12)
    layout.addWidget(summary)
    layout.addWidget(detail, 1)
    return host


class AdaptiveManagementSplit(QSplitter):
    """Two panes on wide canvases, stacked on narrow ones; never recreate children."""

    def __init__(self, primary: QWidget, inspector: QWidget) -> None:
        super().__init__(Qt.Orientation.Vertical)
        self.setChildrenCollapsible(False)
        self.setHandleWidth(18)
        self.addWidget(primary)
        self.addWidget(inspector)
        self.setStretchFactor(0, 3)
        self.setStretchFactor(1, 2)
        self.setSizes([300, 220])

    def resizeEvent(self, event: QResizeEvent | None) -> None:  # noqa: N802
        super().resizeEvent(event)
        primary = self.widget(0)
        inspector = self.widget(1)
        if primary is None or inspector is None:
            return
        required = sum(max(w.minimumWidth(), w.minimumSizeHint().width())
                       for w in (primary, inspector)) + self.handleWidth()
        wide = self.width() >= max(860, required)
        orientation = Qt.Orientation.Horizontal if wide else Qt.Orientation.Vertical
        if self.orientation() == orientation:
            return
        self.setOrientation(orientation)
        extent = self.width() if wide else self.height()
        ratio = 0.40 if wide else 0.58
        self.setSizes([int(extent * ratio), int(extent * (1 - ratio))])


def management_split(primary: QWidget, inspector: QWidget) -> QSplitter:
    return AdaptiveManagementSplit(primary, inspector)
