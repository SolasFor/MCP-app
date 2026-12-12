"""Shared compact management-page layouts using the application's theme primitives."""
from __future__ import annotations

from collections.abc import Callable, Sequence
from html import escape
from itertools import islice

from PyQt6 import sip
from PyQt6.QtCore import QEvent, QModelIndex, QRect, QSize, Qt, QTimer, pyqtSignal
from PyQt6.QtGui import QAction, QColor, QFont, QFontMetrics, QPainter, QResizeEvent, QWheelEvent
from PyQt6.QtWidgets import (
    QButtonGroup,
    QComboBox,
    QFrame,
    QMenu,
    QHeaderView,
    QHBoxLayout,
    QLabel,
    QScrollArea,
    QLineEdit,
    QPushButton,
    QSplitter,
    QSizePolicy,
    QTabWidget,
    QTabBar,
    QStyledItemDelegate,
    QStyle,
    QStyleOptionViewItem,
    QTextBrowser,
    QVBoxLayout,
    QWidget,
)

from app.ui import icons, theme
from app.ui.components.cards import FlowLayout, SectionHeader
from app.ui.components.context_menu import AppContextMenu, OverflowButton
from app.ui.components.silent_dialog import SilentDialog
from app.ui.components.table import DataTable, TableCellCombo
from app.ui.components.wheel_guard import install_tab_wheel_guard
from app.ui.i18n import tr


def _start_live_timer(timer: QTimer | None) -> None:
    # Qt can dispatch teardown signals after SIP cleared Python attributes or deleted a child timer.
    if timer is not None and not sip.isdeleted(timer):
        timer.start(0)


class ManagementPanel(QFrame):
    """A theme-aware surface with a consistent inset and vertical rhythm."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("Card")
        self.body = QVBoxLayout(self)
        self.body.setContentsMargins(10, 10, 10, 10)
        self.body.setSpacing(8)


class ReferenceToolbar(ManagementPanel):
    """Reference search row with optional filter menu or directly visible actions."""

    def __init__(
        self,
        search: QLineEdit,
        actions: Sequence[QWidget],
        filters: Sequence[QWidget] = (),
        *,
        compact: bool = False,
        show_filter_button: bool = True,
    ) -> None:
        super().__init__()
        self.setObjectName("ReferenceToolbar")
        self.body.setContentsMargins(0, 0, 0, 0)
        self.body.setSpacing(13)
        self._actions = tuple(actions)
        self._filters = tuple(filters)
        self.filter_button: QPushButton | None = None
        row = QHBoxLayout()
        row.setSpacing(8)
        search.setClearButtonEnabled(True)
        search.setMinimumWidth(80)
        search.setFixedHeight(36 if compact else 34)
        self.search_action = QAction(search)
        search.addAction(self.search_action, QLineEdit.ActionPosition.LeadingPosition)
        row.addWidget(search, 1)
        if show_filter_button:
            self.filter_button = QPushButton()
            self.filter_button.setObjectName("ReferenceFilterButton")
            self.filter_button.setFixedHeight(34)
            self.filter_button.setMinimumWidth(76)
            self.filter_button.clicked.connect(self._open)
            row.addWidget(self.filter_button)
        else:
            for control in (*self._actions, *self._filters):
                control.setParent(self)
                if compact and isinstance(control, QPushButton):
                    compact_management_button(control, primary=control.objectName() == "Accent")
                row.addWidget(control)
        self.body.addLayout(row)
        if show_filter_button:
            for control in (*self._actions, *self._filters):
                control.setParent(self)
                control.hide()
                if compact and isinstance(control, QPushButton):
                    compact_management_button(control, primary=control.objectName() == "Accent")
        self.retranslate()
        self.apply_theme()

    def retranslate(self) -> None:
        if self.filter_button is not None:
            self.filter_button.setText(tr("management.reference.filter"))

    def apply_theme(self) -> None:
        self.search_action.setIcon(icons.vector_icon("search", theme.TEXT_MUTED, 15))

    def _open(self) -> None:
        if self.filter_button is None:
            return
        menu = QMenu(self.filter_button)
        for control in self._filters:
            if isinstance(control, QComboBox):
                title = control.currentText() or tr("management.reference.filter")
                name = control.accessibleName()
                submenu = menu.addMenu(f"{name}: {title}" if name and name != title else title)
                submenu.setEnabled(control.isEnabled())
                model = control.model()
                for index in range(control.count()):
                    action = submenu.addAction(control.itemText(index))
                    flags = model.index(index, control.modelColumn(), control.rootModelIndex()).flags()
                    action.setEnabled(control.isEnabled() and bool(flags & Qt.ItemFlag.ItemIsEnabled)
                                      and bool(flags & Qt.ItemFlag.ItemIsSelectable))
                    action.setCheckable(True)
                    action.setChecked(index == control.currentIndex())
                    action.triggered.connect(lambda _checked=False, c=control, i=index: c.setCurrentIndex(i))
        if self._filters:
            menu.addSeparator()
        for control in self._actions:
            if isinstance(control, QPushButton):
                action = menu.addAction(control.text() or control.toolTip() or tr("common.actions"))
                action.setEnabled(control.isEnabled())
                action.setIcon(control.icon())
                action.triggered.connect(lambda _checked=False, c=control: c.click())
        menu.exec(self.filter_button.mapToGlobal(self.filter_button.rect().bottomLeft()))
        menu.deleteLater()


class ReferenceFilterStrip(QWidget):
    """Underline tabs that filter existing rows, not synthetic record collections."""

    def __init__(self, choices: Sequence[tuple[str, str]], callback) -> None:  # noqa: ANN001
        super().__init__()
        self.setObjectName("ReferenceFilterStrip")
        self.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)
        self._choices = tuple(choices)
        self._group = QButtonGroup(self)
        self.buttons: dict[str, QPushButton] = {}
        row = QHBoxLayout(self)
        row.setContentsMargins(0, 0, 0, 0)
        row.setSpacing(6)  # Each tab now has horizontal breathing room for its focus fill.
        for key, label in self._choices:
            button = QPushButton(tr(label))
            button.setObjectName("ReferenceFilterTab")
            button.setCheckable(True)
            button.clicked.connect(lambda _checked=False, k=key: callback(k))
            self._group.addButton(button)
            row.addWidget(button)
            self.buttons[key] = button
        row.addStretch(1)
        next(iter(self.buttons.values())).setChecked(True)

    def retranslate(self) -> None:
        for key, label in self._choices:
            self.buttons[key].setText(tr(label))


def management_toolbar(
    search: QLineEdit,
    actions: Sequence[QWidget],
    *,
    filters: Sequence[QWidget] = (),
    compact: bool = False,
    reference: bool = False,
    show_filter_button: bool = True,
) -> ManagementPanel:
    """Build a compact search row with either a filter menu or directly visible actions."""
    if reference:
        return ReferenceToolbar(
            search, actions, filters, compact=compact, show_filter_button=show_filter_button,
        )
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
        from app.ui.components.cards import Divider
        layout.addWidget(Divider(self))
        close = QPushButton(tr("management.guide.close"))
        close.setObjectName("ModalSecondary")
        close.setMinimumHeight(34)
        close.setAutoDefault(False)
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


class AdaptiveTabBar(QTabBar):
    """Use complete labels when they fit; proportionally compress only on overflow."""

    def _visible_indices(self) -> list[int]:
        return [
            i
            for i in range(self.count())
            if not hasattr(self, "isTabVisible") or self.isTabVisible(i)
        ]

    def tabSizeHint(self, index: int) -> QSize:  # noqa: N802
        hint = super().tabSizeHint(index)
        parent = self.parentWidget()
        visible = self._visible_indices()
        if parent is None or len(visible) < 2 or not 0 <= index < self.count():
            return hint
        widths = [super(AdaptiveTabBar, self).tabSizeHint(i).width() for i in visible]
        available = max(1, parent.contentsRect().width() - 4)
        if sum(widths) > available:
            own_w = super(AdaptiveTabBar, self).tabSizeHint(index).width()
            hint.setWidth(max(1, int(own_w * available / sum(widths))))
        return hint

    def minimumTabSizeHint(self, index: int) -> QSize:  # noqa: N802
        return self.tabSizeHint(index)

    def wheelEvent(self, event: QWheelEvent | None) -> None:  # noqa: N802
        if event is not None:
            event.ignore()

    def fit_labels(self) -> None:
        parent = self.parentWidget()
        if parent is None:
            return
        # The native tab size already incorporates QSS font and padding.
        # Generic widget font metrics overestimate this and truncate labels early.
        previous = self.elideMode()
        if previous != Qt.TextElideMode.ElideNone:
            self.setElideMode(Qt.TextElideMode.ElideNone)
        total = sum(
            super(AdaptiveTabBar, self).tabSizeHint(i).width()
            for i in self._visible_indices()
        )
        if total > parent.contentsRect().width() - 4:
            self.setElideMode(Qt.TextElideMode.ElideRight)


class ManagementTabs(QTabWidget):
    """Full-width inspectors; translated tabs avoid cramped side-by-side panes."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._translation_keys: list[str] = []
        self._section_headers: list[tuple[SectionHeader | None, bool]] = []
        self._dynamic_labels: dict[str, tuple[str, str]] = {}
        self.setTabBar(AdaptiveTabBar(self))
        self.setUsesScrollButtons(False)
        self.setElideMode(Qt.TextElideMode.ElideNone)
        self.tabBar().setExpanding(False)
        self.tabBar().setDocumentMode(True)
        self.tabBar().setDrawBase(False)
        install_tab_wheel_guard(self.tabBar())

    def resizeEvent(self, event: QResizeEvent | None) -> None:  # noqa: N802
        super().resizeEvent(event)
        bar = self.tabBar()
        if isinstance(bar, AdaptiveTabBar):
            bar.fit_labels()

    def insert_section(self, index: int, pane: QWidget, title_key: str, header: SectionHeader | None = None, *, controls: bool = False) -> None:
        self._translation_keys.insert(index, title_key)
        self._section_headers.insert(index, (header, controls))
        self._hide_duplicate_header(header, controls)
        self.insertTab(index, pane, self._tab_label(title_key))
        self.setTabToolTip(index, tr(title_key))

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
        index = self.addTab(pane, self._tab_label(title_key))
        self.setTabToolTip(index, self._tab_tooltip(title_key))

    def add_dynamic_section(self, pane: QWidget, key: str, title_ru: str, title_en: str) -> None:
        self._dynamic_labels[key] = (title_ru or key, title_en or title_ru or key)
        self.add_section(pane, key)

    def remove_section(self, pane: QWidget) -> bool:
        idx = self.indexOf(pane)
        if idx < 0:
            return False
        key = self._translation_keys.pop(idx) if idx < len(self._translation_keys) else ""
        if idx < len(self._section_headers):
            self._section_headers.pop(idx)
        self._dynamic_labels.pop(key, None)
        self.removeTab(idx)
        self._sync_tab_bar_visibility()
        return True

    def set_section_available(self, section: QWidget | int, available: bool) -> None:
        idx = section if isinstance(section, int) else self.indexOf(section)
        if idx < 0 or idx >= self.count():
            return
        if hasattr(self, "setTabVisible"):
            self.setTabVisible(idx, bool(available))
            if not available and self.currentIndex() == idx:
                for cand in range(self.count()):
                    if self.isTabVisible(cand):
                        self.setCurrentIndex(cand)
                        break
        self._sync_tab_bar_visibility()

    def _sync_tab_bar_visibility(self) -> None:
        visible_count = sum(
            1
            for i in range(self.count())
            if not hasattr(self, "isTabVisible") or self.isTabVisible(i)
        )
        bar = self.tabBar()
        bar.setVisible(visible_count > 1)
        if isinstance(bar, AdaptiveTabBar):
            bar.fit_labels()

    def _tab_label(self, key: str) -> str:
        if key in self._dynamic_labels:
            from app.ui.i18n import LANG_EN, i18n

            ru_t, en_t = self._dynamic_labels[key]
            return en_t if i18n.language == LANG_EN else ru_t
        short = {
            "extensions.installed.title": "reference.tab.installed",
            "extensions.catalog.title": "reference.tab.catalog",
            "extensions.details.ui": "reference.tab.ui",
            "extensions.details.logs": "reference.tab.logs",
            "workspaces.details.server_logs_title": "reference.tab.logs",
            "workspaces.details.server_info_title": "reference.tab.health",
        }
        return tr(short.get(key, key))

    def _tab_tooltip(self, key: str) -> str:
        if key in self._dynamic_labels:
            return self._tab_label(key)
        return tr(key)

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
            self.setTabText(index, self._tab_label(key))
            self.setTabToolTip(index, self._tab_tooltip(key))
            self._hide_duplicate_header(*self._section_headers[index])


class ReferenceRowDelegate(QStyledItemDelegate):
    """Draw the reference two-line list without replacing the table or its actions."""

    def __init__(self, table: DataTable, title_column: int, fields: tuple[int, ...]) -> None:
        super().__init__(table)
        self.table = table
        self.title_column = title_column
        self.fields = fields

    _LINE_GAP = 3
    _MIN_HEIGHT = 60

    def _title_font(self, base: QFont) -> QFont:
        font = theme.role_font("body", base)
        if font.weight() < QFont.Weight.DemiBold:
            font.setWeight(QFont.Weight.DemiBold)
        return font

    def compact_height(self, base: QFont) -> int:
        device = self.table.viewport()
        title_h = QFontMetrics(self._title_font(base), device).height()
        caption_h = QFontMetrics(theme.role_font("caption", base), device).height()
        return max(self._MIN_HEIGHT, title_h + caption_h + self._LINE_GAP + 18)

    def paint(self, painter: QPainter | None, option: QStyleOptionViewItem, index: QModelIndex) -> None:
        if painter is None:
            return
        tone = index.data(Qt.ItemDataRole.UserRole + 42)
        status = tone in ("ok", "warn", "err", "idle", "info")
        if not self.table.property("referenceCompact") or (not status and index.column() != self.title_column):
            super().paint(painter, option, index)
            return

        tokens = theme.manager().tokens
        rect = option.rect
        selected = bool(option.state & QStyle.StateFlag.State_Selected)
        enabled = bool(option.state & QStyle.StateFlag.State_Enabled)
        hot = enabled and bool(option.state & QStyle.StateFlag.State_MouseOver)
        background = tokens.active if selected else tokens.control_hover if hot else tokens.workspace_panel
        foreground = tokens.selection_text if selected else tokens.text_strong if enabled else tokens.text_muted
        secondary = tokens.selection_text if selected else tokens.text_muted
        painter.save()
        painter.fillRect(rect, QColor(background))
        painter.setPen(QColor(tokens.hairline))
        painter.drawLine(rect.bottomLeft(), rect.bottomRight())
        caption_font = theme.role_font("caption", option.font)
        if status:
            color = {"ok": tokens.ok, "warn": tokens.warn, "err": tokens.err,
                     "idle": tokens.text_muted, "info": theme.REFERENCE_BLUE}[tone]
            if selected and tokens.forced_colors:
                color = tokens.selection_text
            painter.setFont(caption_font)
            fm = painter.fontMetrics()
            label = fm.elidedText(str(index.data() or ""), Qt.TextElideMode.ElideRight, max(0, rect.width() - 26))
            width = fm.horizontalAdvance(label)
            x = max(rect.x() + 4, rect.right() - width - 17)
            painter.setPen(Qt.PenStyle.NoPen)
            painter.setBrush(QColor(color if enabled else tokens.text_muted))
            painter.drawEllipse(QRect(x, rect.center().y() - 3, 7, 7))
            painter.setPen(QColor(secondary if selected or not enabled else color))
            painter.drawText(QRect(x + 13, rect.y(), width + 2, rect.height()), Qt.AlignmentFlag.AlignVCenter, label)
        else:
            left = 12
            tile_icon = self.table.property("referenceIcon") or ""
            if tile_icon and self.table.window().width() > 1000:
                tile = QRect(rect.x() + left, rect.y() + (rect.height() - 29) // 2, 29, 29)
                painter.setPen(Qt.PenStyle.NoPen)
                painter.setBrush(QColor(tokens.active))
                painter.drawRoundedRect(tile, 6, 6)
                icons.vector_icon(str(tile_icon), tokens.selection_text, 16).paint(painter, tile.adjusted(6, 6, -7, -7))
                left = 51
            width = max(0, rect.width() - left - 12)
            title_font = self._title_font(option.font)
            painter.setFont(title_font)
            fm = painter.fontMetrics()
            caption_h = QFontMetrics(caption_font, self.table.viewport()).height()
            y = rect.y() + max(0, (rect.height() - fm.height() - caption_h - self._LINE_GAP) // 2)
            painter.setPen(QColor(foreground))
            painter.drawText(QRect(rect.x() + left, y, width, fm.height()), Qt.AlignmentFlag.AlignVCenter,
                             fm.elidedText(str(index.data() or ""), Qt.TextElideMode.ElideRight, width))
            y += fm.height() + self._LINE_GAP
            pieces = []
            for col in self.fields:
                item = self.table.item(index.row(), col)
                if item is not None and item.text():
                    pieces.append(item.text())
            painter.setFont(caption_font)
            painter.setPen(QColor(secondary))
            painter.drawText(QRect(rect.x() + left, y, width, caption_h), Qt.AlignmentFlag.AlignVCenter,
                             painter.fontMetrics().elidedText("  ·  ".join(pieces), Qt.TextElideMode.ElideRight, width))
        # The table owns the rounded focus frame; selection already spans the entire row.
        painter.restore()

    def sizeHint(self, option: QStyleOptionViewItem, index: QModelIndex) -> QSize:  # noqa: N802
        size = super().sizeHint(option, index)
        if self.table.property("referenceCompact"):
            size.setHeight(max(size.height(), self.compact_height(option.font)))
        return size


class SelectionSummary(QWidget):
    """Compact selected-row context from the displayed model, not raw stored records."""

    selection_changed = pyqtSignal(bool)

    def __init__(self, table: DataTable, title_column: int, fields: tuple[int, ...],
                 compact_columns: tuple[int, ...], *, icon: str = "") -> None:
        super().__init__()
        self.table = table
        self.title_column = title_column
        self.fields = fields
        self.compact_columns = compact_columns
        table.setProperty("referenceIcon", icon)
        self.setSizePolicy(QSizePolicy.Policy.Preferred, QSizePolicy.Policy.Maximum)
        root = QVBoxLayout(self)
        root.setContentsMargins(0, 0, 0, 0)
        root.setSpacing(8)
        row = QHBoxLayout()
        row.setSpacing(10)
        self.avatar = QLabel()
        self.avatar.setObjectName("ReferenceAvatar")
        self.avatar.setFixedSize(34, 34)
        self.avatar.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.avatar.setVisible(bool(icon))
        row.addWidget(self.avatar)
        identity = QVBoxLayout()
        identity.setSpacing(3)
        self.title = QLabel()
        self.title.setObjectName("ReferenceInspectorTitle")
        self.title.setTextFormat(Qt.TextFormat.PlainText)
        self.title.setWordWrap(True)
        self.title.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        self.all_columns = QPushButton(self)
        self.all_columns.setCheckable(True)
        self.all_columns.setObjectName("ManagementAction")
        self.all_columns.toggled.connect(self._apply_columns)
        self.all_columns.toggled.connect(self._schedule_refresh)
        identity.addWidget(self.title)
        self.menu_button = OverflowButton("ReferenceInspectorMenu")
        self.menu_button.setFixedSize(28, 28)
        self.menu_button.clicked.connect(self._open_menu)
        self.all_columns.hide()
        self.meta = QLabel()
        self.meta.setObjectName("Hint")
        self.meta.setTextFormat(Qt.TextFormat.PlainText)
        self.meta.setWordWrap(True)
        self.meta.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        identity.addWidget(self.meta)
        row.addLayout(identity, 1)
        row.addWidget(self.menu_button)
        root.addLayout(row)
        self.field_panel = QWidget()
        self.field_panel.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        self.field_layout = QVBoxLayout(self.field_panel)
        self.field_layout.setContentsMargins(0, 0, 0, 0)
        self.field_layout.setSpacing(0)
        root.addWidget(self.field_panel)
        self.value_rows: list[tuple[QWidget, QLabel, QLabel]] = []
        self._reference_fields: Callable[[int], list[tuple[str, str]]] | None = None
        for _ in range(max(5, len(fields))):
            field = QWidget()
            field.setObjectName("ReferenceKV")
            line = QHBoxLayout(field)
            line.setContentsMargins(0, 4, 0, 4)
            line.setSpacing(10)
            key = QLabel()
            key.setObjectName("Hint")
            key.setTextFormat(Qt.TextFormat.PlainText)
            key.setWordWrap(True)
            key.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
            val = QLabel()
            val.setObjectName("ReferenceValue")
            val.setTextFormat(Qt.TextFormat.PlainText)
            val.setWordWrap(True)
            val.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
            val.setAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
            field.setMinimumHeight(28)
            line.addWidget(key, 2)
            line.addWidget(val, 3)
            self.field_layout.addWidget(field)
            self.value_rows.append((field, key, val))
        self.overview_extra = QWidget()
        extra = QVBoxLayout(self.overview_extra)
        extra.setContentsMargins(0, 0, 0, 0)
        extra.setSpacing(8)
        self.extra_heading = QLabel()
        self.extra_heading.setObjectName("ReferenceDetailHeading")
        self.extra_text = QLabel()
        self.extra_text.setObjectName("ReferenceWorkspaceCode" if icon == "workspaces" else "ReferenceDetailCode" if icon == "tasks" else "ReferenceDetailText")
        self.extra_text.setWordWrap(True)
        self.extra_text.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        self.extra_text.setTextFormat(Qt.TextFormat.PlainText)
        self.extra_note = QLabel()
        self.extra_note.setObjectName("ReferenceCallout")
        self.extra_note.setWordWrap(True)
        self.extra_note.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        self.extra_note.setTextFormat(Qt.TextFormat.PlainText)
        extra.addSpacing(6)
        extra.addWidget(self.extra_heading)
        extra.addWidget(self.extra_text)
        extra.addSpacing(4)
        extra.addWidget(self.extra_note)
        extra.addSpacing(4)
        self.field_layout.addWidget(self.overview_extra)
        self.overview_extra.hide()
        self._overview_spec: tuple[str, str, str, Callable[[], str] | None] | None = None
        self.action_host = QWidget()
        self.action_row = FlowLayout(self.action_host, spacing=8)
        self.field_layout.addWidget(self.action_host)
        self.action_host.hide()
        self.empty_hint = QLabel()
        self.empty_hint.setObjectName("Hint")
        self.empty_hint.setWordWrap(True)
        self.empty_hint.setTextFormat(Qt.TextFormat.PlainText)
        self.field_layout.addWidget(self.empty_hint)
        self.empty_hint.hide()
        self.action_buttons: dict[str, QPushButton] = {}
        self.row_delegate = ReferenceRowDelegate(table, title_column, fields)
        for column in compact_columns:
            if column != table.columnCount() - 1:
                table.setItemDelegateForColumn(column, self.row_delegate)
        self._metric_timer = QTimer(self)
        self._metric_timer.setSingleShot(True)
        self._metric_timer.setInterval(0)
        self._metric_timer.timeout.connect(self._reflow_compact)
        table.installEventFilter(self)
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
        self.record_count = QLabel()
        self.record_count.setObjectName("ReferenceRecordCount")
        self.record_count.setFixedHeight(20)
        self.record_count.setSizePolicy(QSizePolicy.Policy.Preferred, QSizePolicy.Policy.Fixed)
        self._list_spacer: QWidget | None = None
        parent = table.parentWidget()
        parent_layout = parent.layout() if parent is not None else None
        if isinstance(parent_layout, QVBoxLayout):
            parent_layout.insertWidget(parent_layout.indexOf(table) + 1, self.record_count, 0, Qt.AlignmentFlag.AlignTop)
            self._list_spacer = QWidget(parent)
            self._list_spacer.setSizePolicy(QSizePolicy.Policy.Preferred, QSizePolicy.Policy.Expanding)
            parent_layout.addWidget(self._list_spacer, 1)
        else:
            self.record_count.setParent(self)
            self.record_count.hide()
        self._apply_columns(False)
        self.refresh()

    def _open_menu(self) -> None:
        row = self.table.currentRow()
        selection = self.table.selectionModel()
        specs = self.table.row_menu_specs(row) if selection is not None and selection.hasSelection() else ()
        menu = AppContextMenu.from_specs(specs, self.menu_button)
        first = next(iter(menu.actions()), None)
        action = menu.addAction(tr("management.all_columns"))
        action.setCheckable(True)
        action.setChecked(self.all_columns.isChecked())
        action.toggled.connect(self.all_columns.setChecked)
        if first is not None:
            menu.insertAction(first, action)
            menu.insertSeparator(first)
        menu.exec_clamped(self.menu_button.mapToGlobal(self.menu_button.rect().bottomLeft()))

    def set_reference_fields(self, provider: Callable[[int], list[tuple[str, str]]]) -> None:
        self._reference_fields = provider
        self._schedule_refresh()

    def set_overview_extra(self, heading_key: str, text_key: str, note_key: str, preview: Callable[[], str] | None = None) -> None:
        self._overview_spec = (heading_key, text_key, note_key, preview)
        self._schedule_refresh()

    def _refresh_overview_extra(self, selected: bool) -> None:
        if self._overview_spec is None:
            return
        heading, text, note, preview = self._overview_spec
        self.overview_extra.setVisible(selected)
        self.extra_heading.setText(tr(heading))
        content = preview() if selected and preview is not None else tr(text)
        self.extra_text.setText(content)
        self.extra_note.setText(tr(note))

    def set_actions(self, keys: tuple[str, ...]) -> None:
        for key in keys:
            button = QPushButton()
            button.setObjectName("ManagementAction")
            button.clicked.connect(lambda _checked=False, k=key: self._invoke_action(k))
            self.action_row.addWidget(button)
            self.action_buttons[key] = button
        self.refresh()

    def _invoke_action(self, key: str) -> None:
        row = self.table.currentRow()
        selection = self.table.selectionModel()
        if row < 0 or self.table.isRowHidden(row) or selection is None or not selection.hasSelection():
            return
        spec = next((s for s in self.table.row_menu_specs(row) if s.key == key), None)
        if spec is not None and spec.enabled and spec.callback is not None:
            spec.callback()

    def _refresh_actions(self, row: int) -> None:
        specs = {s.key: s for s in self.table.row_menu_specs(row)} if row >= 0 else {}
        self.action_host.setVisible(any(key in specs for key in self.action_buttons))
        for key, button in self.action_buttons.items():
            spec = specs.get(key)
            button.setVisible(spec is not None)
            if spec is not None:
                button.setText(spec.label)
                button.setEnabled(spec.enabled)
                button.setObjectName("Danger" if spec.danger else "ManagementAction")
                button.ensurePolished()
                button.updateGeometry()
                button.adjustSize()
        self.action_row.invalidate()
        self.action_host.updateGeometry()
        self.action_host.adjustSize()

    def _live_table(self) -> DataTable | None:
        table = getattr(self, "table", None)
        return table if table is not None and not sip.isdeleted(table) else None

    def _schedule_refresh(self, *_args: object) -> None:
        _start_live_timer(getattr(self, "_refresh_timer", None))

    def _apply_columns(self, expanded: bool) -> None:
        self.table.setProperty("referenceCompact", not expanded)
        if not expanded:
            self.table.horizontalHeader().setMinimumHeight(34)
            self.table.horizontalHeader().setFixedHeight(34)
        else:
            self.table.horizontalHeader().setMinimumHeight(0)
            self.table.horizontalHeader().setMaximumHeight(16777215)
        self._apply_row_height()
        for col in range(self.table.columnCount()):
            self.table.setColumnHidden(col, not expanded and col not in self.compact_columns)
        self.table.horizontalHeader().setSectionResizeMode(self.title_column, QHeaderView.ResizeMode.Stretch)

    def _apply_row_height(self) -> None:
        if not self.table.property("referenceCompact"):
            self.table._sync_metrics()
            height = self.table.verticalHeader().defaultSectionSize()
        else:
            height = self.row_delegate.compact_height(self.table.font())
            self.table.verticalHeader().setDefaultSectionSize(height)
        for row in range(self.table.rowCount()):
            if self.table.rowHeight(row) != height:
                self.table.setRowHeight(row, height)

    def eventFilter(self, watched, event) -> bool:  # noqa: N802, ANN001
        if sip.isdeleted(self) or sip.isdeleted(watched):
            return False
        if event.type() in (QEvent.Type.FontChange, QEvent.Type.StyleChange) and watched is self._live_table():
            _start_live_timer(getattr(self, "_metric_timer", None))
        return super().eventFilter(watched, event)

    def _fit_compact_rows(self) -> None:
        visible = (r for r in range(self.table.rowCount()) if not self.table.isRowHidden(r))
        heights = [self.table.rowHeight(r) for r in islice(visible, 7)]
        chrome = self.table.horizontalHeader().height() + 6
        if self.table.minimum_rows:
            # Filtering to one match should not leave a tall, empty panel.
            self.table.setMinimumHeight(chrome + sum(heights[:self.table.minimum_rows]))
        self.table.setMaximumHeight(max(self.table.minimumHeight(), 100, chrome + sum(heights)))

    def _reflow_compact(self) -> None:
        table = self._live_table()
        if table is not None and table.property("referenceCompact"):
            self._apply_row_height()
            self._fit_compact_rows()
            self.table.updateGeometry()

    def _value(self, row: int, col: int) -> str:
        widget = self.table.cellWidget(row, col)
        if isinstance(widget, TableCellCombo):
            return widget.currentText()
        item = self.table.item(row, col)
        return item.text() if item is not None else ""

    def has_selection(self) -> bool:
        row = self.table.currentRow()
        selection = self.table.selectionModel()
        return not (
            row < 0
            or row >= self.table.rowCount()
            or self.table.isRowHidden(row)
            or selection is None
            or not selection.hasSelection()
        )

    def refresh(self) -> None:
        if self._live_table() is None:
            return
        self.all_columns.setText(tr("management.all_columns"))
        self.menu_button.setToolTip(tr("common.actions"))
        self.menu_button.setAccessibleName(tr("common.actions"))
        glyph = self.table.property("referenceIcon")
        if glyph:
            self.avatar.setPixmap(icons.vector_icon(str(glyph), theme.TEXT_STRONG, 19).pixmap(19, 19))
        self._apply_row_height()
        self.table.horizontalHeader().setSectionResizeMode(self.title_column, QHeaderView.ResizeMode.Stretch)
        container = self.table.parentWidget()
        layout = container.layout() if container is not None else None
        if self.table.property("referenceCompact"):
            if layout is not None:
                layout.setAlignment(self.table, Qt.AlignmentFlag.AlignTop)
                if isinstance(layout, QVBoxLayout):
                    layout.setStretch(layout.indexOf(self.table), 0)
            if self._list_spacer is not None:
                self._list_spacer.show()
            self._fit_compact_rows()
        else:
            if layout is not None:
                layout.setAlignment(self.table, Qt.AlignmentFlag(0))
                if isinstance(layout, QVBoxLayout):
                    layout.setStretch(layout.indexOf(self.table), 1)
            if self._list_spacer is not None:
                self._list_spacer.hide()
            self.table.setMaximumHeight(16777215)
        self.table.updateGeometry()
        shown = sum(not self.table.isRowHidden(r) for r in range(self.table.rowCount()))
        self.visible_row_count = shown
        self.record_count.setText(tr("management.reference.count", count=shown))
        self.record_count.setVisible(bool(shown) and self._list_spacer is not None and not self.table.isHidden())
        if self._list_spacer is not None:
            self._list_spacer.setVisible(bool(shown) and bool(self.table.property("referenceCompact")) and not self.table.isHidden())
        row = self.table.currentRow()
        selection = self.table.selectionModel()
        has_selection = not (
            row < 0
            or row >= self.table.rowCount()
            or self.table.isRowHidden(row)
            or selection is None
            or not selection.hasSelection()
        )
        self.menu_button.setVisible(has_selection)
        if not has_selection:
            self.title.setText(tr("management.select_item"))
            self.meta.clear()
            self._refresh_actions(-1)
            self._refresh_overview_extra(False)
            for field, _, _ in self.value_rows:
                field.hide()
            self.empty_hint.setText(
                tr("management.empty_list_hint") if shown == 0 else tr("management.select_item_hint")
            )
            self.empty_hint.setVisible(True)
            self.selection_changed.emit(False)
            return
        self.empty_hint.hide()
        self.selection_changed.emit(True)
        name = self._value(row, self.title_column)
        self.title.setText(name[:160] or tr("management.select_item"))
        values = []
        for col in self.fields:
            header = self.table.horizontalHeaderItem(col)
            value = self._value(row, col)
            if header is not None and value:
                values.append(f"{header.text()}: {value[:100]}")
        self.meta.setText("  ·  ".join(values[:2]))
        self._refresh_actions(row)
        self._refresh_overview_extra(True)
        data = self._reference_fields(row) if self._reference_fields is not None else [
            (self.table.horizontalHeaderItem(col).text(), self._value(row, col))
            for col in self.fields if self.table.horizontalHeaderItem(col) is not None
        ]
        for index, (field, key, val) in enumerate(self.value_rows):
            field.setVisible(index < len(data))
            if index < len(data):
                label, value = data[index]
                key.setText(label)
                val.setText(value[:300] or "—")


def inspector_scroll(content: QWidget) -> QScrollArea:
    """Allow wrapped toolbar rows to stay reachable in a short inspector."""
    area = QScrollArea()
    area.setObjectName("ReferenceOverview")
    area.setWidgetResizable(True)
    area.setFrameShape(QFrame.Shape.NoFrame)
    area.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
    area.setWidget(content)
    return area


def collection_with_toolbar(toolbar: QWidget, collection: QWidget) -> QWidget:
    host = QWidget()
    layout = QVBoxLayout(host)
    layout.setContentsMargins(0, 0, 0, 0)
    layout.setSpacing(12)
    layout.addWidget(toolbar)
    layout.addWidget(collection, 1)
    return host


def selection_inspector(summary: SelectionSummary, detail: QWidget, *,
                        overview_index: int | None = None, actions: tuple[str, ...] = ()) -> QWidget:
    """Keep selected context above an existing inspector without recreating its controls."""
    host = QFrame()
    host.setObjectName("ReferenceInspector")
    layout = QVBoxLayout(host)
    layout.setContentsMargins(16, 16, 16, 16)
    layout.setSpacing(10)
    layout.addWidget(summary)
    if actions:
        summary.set_actions(actions)
    if isinstance(detail, ManagementTabs) and overview_index is not None:
        pane = QWidget()
        pane.setObjectName("ReferenceOverview")
        pane_layout = QVBoxLayout(pane)
        pane_layout.setContentsMargins(0, 0, 0, 0)
        pane_layout.setSpacing(8)
        overview = QScrollArea()
        overview.setObjectName("ReferenceOverview")
        overview.setWidgetResizable(True)
        overview.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        overview.setFrameShape(QFrame.Shape.NoFrame)
        content = QWidget()
        content_layout = QVBoxLayout(content)
        compact_extension = summary.table.property("referenceIcon") == "extensions"
        content_layout.setContentsMargins(0, 2 if compact_extension else 8, 0, 0)
        if compact_extension:
            for field, _key, _val in summary.value_rows:
                field.setMinimumHeight(24)
                if field.layout() is not None:
                    field.layout().setContentsMargins(0, 2, 0, 2)
            summary.extra_heading.setObjectName("ReferenceCompactHeading")
            summary.extra_note.setObjectName("ReferenceCompactCallout")
            extra_layout = summary.overview_extra.layout()
            if extra_layout is not None:
                extra_layout.setSpacing(2)
                for index in (0, 3, 5):
                    item = extra_layout.itemAt(index)
                    spacer = item.spacerItem() if item is not None else None
                    if spacer is not None:
                        spacer.changeSize(0, 1)
            summary.extra_heading.setMinimumHeight(21)
            summary.extra_text.setMinimumHeight(17)
            summary.extra_note.setMinimumHeight(26)
            pane_layout.setSpacing(4)
        content_layout.addWidget(summary.field_panel)
        content_layout.addStretch(1)
        overview.setWidget(content)
        pane_layout.addWidget(overview, 1)
        # Keep actions reachable even when the overview needs vertical scrolling.
        summary.field_layout.removeWidget(summary.action_host)
        pane_layout.addWidget(summary.action_host)
        detail.insert_section(overview_index, pane, "management.reference.overview")
        detail.setCurrentIndex(0)
    layout.addWidget(detail, 1)
    empty_spacer = QWidget(host)
    empty_spacer.setObjectName("ReferenceEmptySpacer")
    empty_spacer.setSizePolicy(QSizePolicy.Policy.Preferred, QSizePolicy.Policy.Expanding)
    layout.addWidget(empty_spacer, 1)
    has_sel = summary.has_selection()
    detail.setVisible(has_sel)
    empty_spacer.setVisible(not has_sel)
    summary.selection_changed.connect(detail.setVisible)
    summary.selection_changed.connect(lambda sel: empty_spacer.setVisible(not sel))
    return host


class AdaptiveManagementSplit(QSplitter):
    """Two panes on wide canvases, stacked on narrow ones; never recreate children."""

    def __init__(self, primary: QWidget, inspector: QWidget, *, wide_from: int = 650) -> None:
        super().__init__(Qt.Orientation.Vertical)
        self._wide_from = wide_from
        self.setChildrenCollapsible(False)
        self.setHandleWidth(18)
        self.addWidget(primary)
        self._reference_host = inspector if inspector.objectName() == "ReferenceInspector" else None
        if self._reference_host is not None:
            shell = QWidget()
            shell_layout = QVBoxLayout(shell)
            shell_layout.setContentsMargins(0, 0, 0, 0)
            shell_layout.setSpacing(0)
            shell_layout.addWidget(inspector, 1)
            self.addWidget(shell)
            tabs = inspector.findChild(ManagementTabs)
            if tabs is not None:
                tabs.currentChanged.connect(lambda _index: self._fit_reference_inspector())
            self._summaries = inspector.findChildren(SelectionSummary)
            self._selection_hint = QLabel(primary)
            self._selection_hint.setObjectName("ManagementListHint")
            self._selection_hint.setProperty("muted", True)
            self._selection_hint.setWordWrap(True)
            self._selection_hint.setTextFormat(Qt.TextFormat.PlainText)
            self._selection_hint.hide()
            primary_layout = primary.layout()
            if isinstance(primary_layout, QVBoxLayout):
                primary_layout.addWidget(self._selection_hint)
            self._state_timer = QTimer(self)
            self._state_timer.setSingleShot(True)
            self._state_timer.timeout.connect(self._fit_reference_inspector)
            for entry in self._summaries:
                entry.selection_changed.connect(self._queue_inspector_fit)
                entry.table.installEventFilter(self)
            for collection in primary.findChildren(ManagementTabs):
                collection.currentChanged.connect(self._queue_inspector_fit)
            self._queue_inspector_fit()
        else:
            self.addWidget(inspector)
        self.setStretchFactor(0, 96)
        self.setStretchFactor(1, 145)
        self._ratios: dict[Qt.Orientation, float] = {}
        self.splitterMoved.connect(self._remember_ratio)
        self.setSizes([300, 220])

    def _queue_inspector_fit(self, *_args: object) -> None:
        _start_live_timer(getattr(self, "_state_timer", None))

    def eventFilter(self, watched, event) -> bool:  # noqa: N802, ANN001
        if sip.isdeleted(self) or sip.isdeleted(watched):
            return False
        if event.type() in (QEvent.Type.ShowToParent, QEvent.Type.HideToParent,
                            QEvent.Type.Show, QEvent.Type.Hide):
            self._queue_inspector_fit()
        return super().eventFilter(watched, event)

    def _remember_ratio(self, _position: int, _index: int) -> None:
        sizes = self.sizes()
        if len(sizes) == 2 and all(sizes):
            self._ratios[self.orientation()] = sizes[0] / sum(sizes)

    def _fit_reference_inspector(self) -> None:
        host = getattr(self, "_reference_host", None)
        if host is None or sip.isdeleted(host):
            return
        primary, shell = self.widget(0), self.widget(1)
        if primary is None or shell is None:
            return
        # isVisibleTo(primary) ignores the window visibility, but respects inactive tabs
        # and the collection's own empty/error view. Never replace that view's actions.
        active = next((s for s in self._summaries
                       if not sip.isdeleted(s) and (table := s._live_table()) is not None and table.isVisibleTo(primary)), None)
        selected = active is not None and active.has_selection()
        if selected == shell.isHidden():
            shell.setVisible(selected)
            if selected:
                self._size_panes()
        hint = ""
        if active is not None and not selected:
            if active.visible_row_count:
                hint = tr("management.select_item_hint")
            elif active.table.rowCount():
                hint = tr("management.filtered_empty")
        self._selection_hint.setText(hint)
        self._selection_hint.setVisible(bool(hint))

    def _size_panes(self) -> None:
        if self.widget(1).isHidden():
            return
        wide = self.orientation() == Qt.Orientation.Horizontal
        extent = (self.width() if wide else self.height()) - self.handleWidth()
        compact = self.window().width() <= 1000
        default = (0.9 / 2.2 if compact else 0.96 / 2.41) if wide else 0.58
        ratio = self._ratios.get(self.orientation(), default)
        if extent > 0:
            self.setSizes([round(extent * ratio), round(extent * (1 - ratio))])

    def resizeEvent(self, event: QResizeEvent | None) -> None:  # noqa: N802
        super().resizeEvent(event)
        primary = self.widget(0)
        inspector = self.widget(1)
        if primary is None or inspector is None:
            return
        compact = self.window().width() <= 1000
        self.setHandleWidth(12 if compact else 18)
        required = sum(w.minimumWidth() for w in (primary, inspector)) + self.handleWidth()
        wide = self.width() >= max(self._wide_from, required)
        orientation = Qt.Orientation.Horizontal if wide else Qt.Orientation.Vertical
        if self.orientation() != orientation:
            self.setOrientation(orientation)
        self._size_panes()
        self._fit_reference_inspector()


def management_split(primary: QWidget, inspector: QWidget, *, wide_from: int = 650) -> QSplitter:
    return AdaptiveManagementSplit(primary, inspector, wide_from=wide_from)
