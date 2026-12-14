"""Minimalist data table with DPI-aware row heights, aligned cell combos, and row context menus."""
from __future__ import annotations

from typing import Callable

from PyQt6.QtCore import QEvent, QPoint, QRect, QSize, Qt, pyqtSignal
from PyQt6.QtGui import QWheelEvent
from PyQt6.QtWidgets import (
    QAbstractItemView,
    QComboBox,
    QHBoxLayout,
    QHeaderView,
    QPushButton,
    QStyledItemDelegate,
    QTableWidget,
    QTableWidgetItem,
    QWidget,
)

from app.ui.components.context_menu import AppContextMenu, MenuActionSpec, make_row_menu_button
from app.ui.components.safe_combo import SafeComboBox


class TableCellCombo(QWidget):
    """Vertically and horizontally centered SafeComboBox inside a table cell."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, False)
        layout = QHBoxLayout(self)
        layout.setContentsMargins(6, 3, 6, 3)
        layout.setSpacing(0)
        self.combo = SafeComboBox(self)
        self.combo.setObjectName("TableCombo")
        self.combo.setSizeAdjustPolicy(QComboBox.SizeAdjustPolicy.AdjustToContents)
        layout.addWidget(self.combo, 1, Qt.AlignmentFlag.AlignVCenter)

    @property
    def currentIndexChanged(self):  # noqa: N802, ANN201
        return self.combo.currentIndexChanged

    def addItem(self, text: str, userData: object = None) -> None:  # noqa: N802, N803
        self.combo.addItem(text, userData)
        self._sync_min_width()

    def _sync_min_width(self) -> None:
        hint_w = self.combo.sizeHint().width()
        fm_pad = max(130, self.fontMetrics().horizontalAdvance("Полный доступ") + 44)
        self.combo.setMinimumWidth(max(hint_w, fm_pad))
        self.setMinimumWidth(self.combo.minimumWidth() + 12)

    def count(self) -> int:
        return self.combo.count()

    def currentData(self) -> object:  # noqa: N802
        return self.combo.currentData()

    def currentText(self) -> str:  # noqa: N802
        return self.combo.currentText()

    def currentIndex(self) -> int:  # noqa: N802
        return self.combo.currentIndex()

    def setCurrentIndex(self, index: int) -> None:  # noqa: N802
        self.combo.setCurrentIndex(index)

    def findData(self, data: object) -> int:  # noqa: N802
        return self.combo.findData(data)

    def itemData(self, index: int) -> object:  # noqa: N802
        return self.combo.itemData(index)

    def itemText(self, index: int) -> str:  # noqa: N802
        return self.combo.itemText(index)

    def setToolTip(self, tip: str) -> None:  # noqa: N802
        super().setToolTip(tip)
        self.combo.setToolTip(tip)

    def setEnabled(self, enabled: bool) -> None:  # noqa: N802
        super().setEnabled(enabled)
        self.combo.setEnabled(enabled)

    def blockSignals(self, block: bool) -> bool:  # noqa: N802
        return self.combo.blockSignals(block)

    def wheelEvent(self, event: QWheelEvent | None) -> None:  # noqa: N802
        if event is not None:
            event.ignore()


class _ActionCellDelegate(QStyledItemDelegate):
    def updateEditorGeometry(self, editor, option, index) -> None:  # noqa: N802, ANN001
        # The normal editor rect subtracts text padding, cutting off the final dot.
        # The action host already centres its button inside the complete cell.
        editor.setGeometry(option.rect)


class DataTable(QTableWidget):
    """Read-only row-selectable table with clean headers, filtering, and row context menus."""

    rows_filtered = pyqtSignal()

    def __init__(self, headers: list[str], parent: QWidget | None = None, *, minimum_rows: int = 0) -> None:
        super().__init__(0, len(headers), parent)
        # Only for lists inside an outer scroll area, not unscrollable split panes.
        self.minimum_rows = minimum_rows
        self.setHorizontalHeaderLabels(headers)
        self._reference_predicate: Callable[[int], bool] | None = None
        self._row_menu_provider: Callable[[int], list[MenuActionSpec] | tuple[MenuActionSpec, ...]] | None = None
        self.verticalHeader().setVisible(False)
        self.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.setAlternatingRowColors(False)
        self.setShowGrid(False)
        self.setWordWrap(False)
        self.setTextElideMode(Qt.TextElideMode.ElideRight)
        self.setVerticalScrollMode(QAbstractItemView.ScrollMode.ScrollPerPixel)
        self.setHorizontalScrollMode(QAbstractItemView.ScrollMode.ScrollPerPixel)
        self.setFocusPolicy(Qt.FocusPolicy.StrongFocus)
        header = self.horizontalHeader()
        header.setHighlightSections(False)
        header.setDefaultAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
        if headers:
            header.setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
            for col in range(1, len(headers)):
                header.setSectionResizeMode(col, QHeaderView.ResizeMode.ResizeToContents)
        self._sync_metrics()

    def sizeHint(self) -> QSize:  # noqa: N802
        size = super().sizeHint()
        if self.property("referenceCompact"):
            size.setHeight(self.maximumHeight())
        return size

    def _sync_metrics(self) -> None:
        fm_h = self.fontMetrics().height()
        self.verticalHeader().setMinimumSectionSize(max(32, fm_h + 16))
        self.verticalHeader().setDefaultSectionSize(max(38, fm_h + 22))
        self.horizontalHeader().setFixedHeight(max(34 if self.property("referenceCompact") else 30, fm_h + 14))
        if self.minimum_rows and not self.property("referenceCompact"):
            # Wide, full-column tables can also have a horizontal scrollbar.
            chrome = self.horizontalHeader().height() + self.horizontalScrollBar().sizeHint().height() + 2 * self.frameWidth()
            self.setMinimumHeight(chrome + self.minimum_rows * self.verticalHeader().defaultSectionSize())

    def changeEvent(self, event: QEvent | None) -> None:  # noqa: N802
        super().changeEvent(event)
        if event is not None and event.type() in (QEvent.Type.FontChange, QEvent.Type.StyleChange):
            self._sync_metrics()

    def set_row_menu_provider(
        self,
        provider: Callable[[int], list[MenuActionSpec] | tuple[MenuActionSpec, ...]] | None,
    ) -> None:
        """Bind a per-row context menu callback used on right-click and Menu/Shift+F10."""
        self._row_menu_provider = provider
        if provider is None:
            self.setContextMenuPolicy(Qt.ContextMenuPolicy.DefaultContextMenu)
            return
        self.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        try:
            self.customContextMenuRequested.disconnect(self._on_context_menu_requested)
        except (TypeError, RuntimeError):
            pass
        self.customContextMenuRequested.connect(self._on_context_menu_requested)

    def row_menu_specs(self, row: int) -> list[MenuActionSpec] | tuple[MenuActionSpec, ...]:
        if self._row_menu_provider is None or not 0 <= row < self.rowCount() or self.isRowHidden(row):
            return ()
        return self._row_menu_provider(row)

    def _on_context_menu_requested(self, pos: QPoint) -> None:
        if self._row_menu_provider is None:
            return
        idx = self.indexAt(pos)
        row = idx.row()
        if row < 0:
            return
        self.selectRow(row)
        self._open_row_menu(row, self.viewport().mapToGlobal(pos))

    def keyPressEvent(self, event) -> None:  # noqa: N802, ANN001
        if (
            self._row_menu_provider is not None
            and event is not None
            and (
                event.key() == Qt.Key.Key_Menu
                or (event.key() == Qt.Key.Key_F10 and bool(event.modifiers() & Qt.KeyboardModifier.ShiftModifier))
            )
        ):
            row = self.currentRow()
            if row >= 0 and not self.isRowHidden(row):
                # The last column is often hidden in the compact table. Anchor to
                # the visible row, rather than a null last-cell rect at (0, 0).
                self.scrollTo(self.currentIndex())
                viewport = self.viewport()
                rect = QRect(0, self.rowViewportPosition(row), viewport.width(), self.rowHeight(row))
                self._open_row_menu(row, viewport.mapToGlobal(rect.intersected(viewport.rect()).center()), keyboard=True)
                return
        super().keyPressEvent(event)

    def _open_row_menu(self, row: int, global_pos: QPoint, *, keyboard: bool = False) -> None:
        specs = self.row_menu_specs(row)
        if not specs:
            return
        menu = AppContextMenu.from_specs(specs, self)
        if keyboard:
            menu.focus_first_safe_action()
        menu.exec_clamped(global_pos)

    def clear_cell_widgets(self) -> None:
        """Immediately detach and delete existing cell widgets so reloads never leave ghost controls."""
        for r in range(self.rowCount()):
            for c in range(self.columnCount()):
                w = self.cellWidget(r, c)
                if w is not None:
                    self.removeCellWidget(r, c)
                    w.hide()
                    w.setParent(None)
                    w.deleteLater()

    def set_row_actions_cell(
        self,
        row: int,
        col: int,
        *,
        tooltip: str = "",
    ) -> QPushButton:
        """Install a centered compact '⋯' button bound strictly to ``row``."""
        old = self.cellWidget(row, col)
        if old is not None:
            self.removeCellWidget(row, col)
            old.hide()
            old.setParent(None)
            old.deleteLater()
        if self.item(row, col) is None:
            self.setItem(row, col, QTableWidgetItem(""))
        if self.itemDelegateForColumn(col) is None:
            self.setItemDelegateForColumn(col, _ActionCellDelegate(self))
        host = QWidget()
        lay = QHBoxLayout(host)
        lay.setContentsMargins(4, 0, 4, 0)
        lay.setAlignment(Qt.AlignmentFlag.AlignCenter)
        btn = make_row_menu_button(tooltip=tooltip, parent=host)

        def _show() -> None:
            self.selectRow(row)
            pos = btn.mapToGlobal(QPoint(btn.width(), btn.height()))
            self._open_row_menu(row, pos)

        btn.clicked.connect(_show)
        lay.addWidget(btn)
        self.setCellWidget(row, col, host)
        return btn

    def set_reference_predicate(self, predicate: Callable[[int], bool] | None) -> None:
        self._reference_predicate = predicate

    def filter_rows(self, query: str) -> int:
        needle = query.strip().lower()
        visible = 0
        for row in range(self.rowCount()):
            if self._reference_predicate is not None and not self._reference_predicate(row):
                self.setRowHidden(row, True)
                continue
            if not needle:
                self.setRowHidden(row, False)
                visible += 1
                continue
            row_text = " ".join(
                (self.item(row, col).text() if self.item(row, col) is not None else "")
                for col in range(self.columnCount())
            ).lower()
            match = needle in row_text
            self.setRowHidden(row, not match)
            if match:
                visible += 1
        self.rows_filtered.emit()
        return visible
