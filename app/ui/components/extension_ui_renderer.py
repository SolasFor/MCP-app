"""Native PyQt6 renderer for Extension SDK 1.4 validated declarative UI trees."""
from __future__ import annotations

from collections.abc import Callable
from functools import partial
from threading import Event
from typing import Any

from PyQt6.QtCore import QEvent, QObject, QPointF, QRectF, QSignalBlocker, QSize, Qt, QThreadPool, pyqtSignal, pyqtSlot
from PyQt6.QtGui import QColor, QKeyEvent, QMouseEvent, QPainter, QPainterPath, QPaintEvent, QPen, QShowEvent, QTextOption
from PyQt6.QtWidgets import (
    QApplication,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QPlainTextEdit,
    QProgressBar,
    QPushButton,
    QScrollArea,
    QSizePolicy,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from app.ui import icons, theme
from app.ui.components.cards import Badge, Divider, EmptyState, ErrorBanner, FlowLayout
from app.ui.components.context_menu import AppContextMenu, MenuActionSpec, OverflowButton
from app.ui.components.management_layout import ManagementTabs
from app.ui.components.modal_shell import CollapsibleSection, ModalFooter, ModalHeaderBar
from app.ui.components.safe_combo import SafeComboBox
from app.ui.components.safe_spin import SafeSpinBox
from app.ui.components.silent_dialog import SilentDialog, SilentMessageBox
from app.ui.components.table import DataTable
from app.ui.components.toggle_switch import ToggleSwitch
from app.ui.i18n import i18n, tr


def _tone_color(tone: str) -> str:
    return {
        "ok": theme.OK,
        "warn": theme.WARN,
        "err": theme.ERR,
        "accent": theme.ACCENT,
        "neutral": theme.TEXT_MUTED,
    }.get(tone, theme.TEXT_MUTED)


def _tone_badge_variant(tone: str) -> str:
    return tone if tone in ("ok", "warn", "err", "accent", "neutral") else "neutral"


def _plain_label(text: str = "", obj_name: str = "", *, wrap: bool = True) -> QLabel:
    lbl = QLabel(text)
    lbl.setTextFormat(Qt.TextFormat.PlainText)
    lbl.setWordWrap(wrap)
    if obj_name:
        lbl.setObjectName(obj_name)
    return lbl


class _DirectoryConfirmation(SilentMessageBox):
    """Keep the original selectable text, even for a single long path component."""

    def __init__(self, *, detailed_text: str, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        path = QPlainTextEdit(self)
        path.setReadOnly(True)
        path.setTabChangesFocus(True)
        path.setPlainText(detailed_text)
        path.setWordWrapMode(QTextOption.WrapMode.WrapAnywhere)
        path.setMinimumHeight(80)
        path.setMaximumHeight(136)
        body = self.layout()
        if not isinstance(body, QVBoxLayout):
            raise RuntimeError("Cannot display directory confirmation")
        body.insertWidget(1, path)
        self.resize(self.width(), min(self.height() + 116, self.maximumHeight()))


def copy_text_to_clipboard(text: str) -> None:
    """Copy non-empty plain text to the system clipboard."""
    if not text:
        return
    cb = QApplication.clipboard()
    if cb is not None:
        cb.setText(text)


class DeclarativeChartWidget(QFrame):
    """Lightweight native QPainter sparkline / bar chart for bounded SDK 1.4 series."""

    def __init__(self, spec: dict[str, Any], parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("ExtUiSection")
        self._spec = dict(spec)
        self._series: list[dict[str, Any]] = list(spec.get("series") or [])
        self._kind = str(spec.get("kind") or "sparkline")
        self._unit = str(spec.get("unit") or "")

        root = QVBoxLayout(self)
        root.setContentsMargins(12, 10, 12, 10)
        root.setSpacing(6)

        hdr = QHBoxLayout()
        hdr.setContentsMargins(0, 0, 0, 0)
        hdr.setSpacing(8)
        title = _plain_label(str(spec.get("title") or ""), "SectionTitle", wrap=False)
        hdr.addWidget(title, 1)

        latest_parts: list[str] = []
        for s in self._series:
            pts = s.get("points") or []
            if pts:
                val = pts[-1]
                num_str = f"{val:.1f}" if isinstance(val, float) and not val.is_integer() else str(int(val))
                name = str(s.get("name") or "").strip()
                prefix = f"{name}: " if name else ""
                latest_parts.append(f"{prefix}{num_str}{(' ' + self._unit) if self._unit else ''}")
        summary = _plain_label(" · ".join(latest_parts), "Hint", wrap=False)
        hdr.addWidget(summary, 0)
        root.addLayout(hdr)

        self._canvas = _ChartPlotCanvas(self._kind, self._series, str(spec.get("empty_message") or tr("ext.host.empty_title")))
        self._canvas.setMinimumHeight(112)
        root.addWidget(self._canvas)


class _ChartPlotCanvas(QWidget):
    def __init__(self, kind: str, series: list[dict[str, Any]], empty_msg: str, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._kind = kind
        self._series = series
        self._empty_msg = empty_msg
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
        self.setFixedHeight(112)

    def paintEvent(self, event: QPaintEvent | None) -> None:  # noqa: N802
        super().paintEvent(event)
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        rect = QRectF(self.rect()).adjusted(4, 6, -4, -6)
        has_pts = any(len(s.get("points") or []) > 0 for s in self._series)
        if not has_pts:
            p.setPen(QColor(theme.TEXT_MUTED))
            p.drawText(rect, Qt.AlignmentFlag.AlignCenter, self._empty_msg)
            p.end()
            return

        # Subtle baseline grid
        p.setPen(QPen(QColor(theme.HAIRLINE), 1.0))
        p.drawLine(QPointF(rect.left(), rect.bottom()), QPointF(rect.right(), rect.bottom()))
        p.drawLine(QPointF(rect.left(), rect.center().y()), QPointF(rect.right(), rect.center().y()))

        all_vals = [float(v) for s in self._series for v in (s.get("points") or [])]
        lo = min(0.0, min(all_vals))
        hi = max(all_vals)
        span = (hi - lo) if hi > lo else 1.0

        for s_idx, s in enumerate(self._series):
            pts = [float(v) for v in (s.get("points") or [])]
            if not pts:
                continue
            color = QColor(_tone_color(str(s.get("tone") or "accent")))
            if self._kind == "bar" and len(self._series) == 1:
                n = len(pts)
                slot_w = rect.width() / max(1, n)
                bar_w = max(2.0, slot_w * 0.65)
                p.setPen(Qt.PenStyle.NoPen)
                p.setBrush(color)
                for idx, val in enumerate(pts):
                    norm = max(0.04, (val - lo) / span)
                    h = norm * rect.height()
                    x = rect.left() + idx * slot_w + (slot_w - bar_w) / 2.0
                    p.drawRoundedRect(QRectF(x, rect.bottom() - h, bar_w, h), 2.0, 2.0)
            else:
                path = QPainterPath()
                count = len(pts)
                for idx, val in enumerate(pts):
                    x = rect.left() if count == 1 else rect.left() + (rect.width() * idx / (count - 1))
                    y = rect.bottom() - ((val - lo) / span) * rect.height()
                    if idx == 0:
                        path.moveTo(x, y)
                    else:
                        path.lineTo(x, y)
                pen = QPen(color, 2.0 if s_idx == 0 else 1.5)
                p.setPen(pen)
                p.setBrush(Qt.BrushStyle.NoBrush)
                p.drawPath(path)
        p.end()


class _ClickableListRow(QFrame):
    """Interactive list row supporting left-click trigger and right-click context menu."""

    clicked = pyqtSignal()
    context_requested = pyqtSignal(object)

    def __init__(self, *, has_action: bool, has_menu: bool, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._has_action = has_action
        self._has_menu = has_menu
        self._press_pos = None
        interactive = has_action or has_menu
        self.setProperty("interactive", interactive)
        self.setFocusPolicy(Qt.FocusPolicy.StrongFocus if interactive else Qt.FocusPolicy.NoFocus)
        if has_menu:
            self.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
            self.customContextMenuRequested.connect(self.context_requested.emit)

    def keyPressEvent(self, event: QKeyEvent | None) -> None:  # noqa: N802
        if event is not None and self.isEnabled():
            key = event.key()
            mods = event.modifiers() & ~Qt.KeyboardModifier.KeypadModifier
            primary = self._has_action and not mods and key in (Qt.Key.Key_Return, Qt.Key.Key_Enter, Qt.Key.Key_Space)
            menu = self._has_menu and (
                (key == Qt.Key.Key_Menu and not mods)
                or (key == Qt.Key.Key_F10 and mods == Qt.KeyboardModifier.ShiftModifier)
            )
            if primary or menu:
                if not event.isAutoRepeat():
                    if primary:
                        self.clicked.emit()
                    else:
                        self.context_requested.emit(self.rect().center())
                event.accept()
                return
        super().keyPressEvent(event)

    def mousePressEvent(self, event: QMouseEvent | None) -> None:  # noqa: N802
        if event is not None and event.button() == Qt.MouseButton.LeftButton and self._has_action:
            self._press_pos = event.position()
            event.accept()
            return
        super().mousePressEvent(event)

    def mouseReleaseEvent(self, event: QMouseEvent | None) -> None:  # noqa: N802
        if (
            event is not None
            and event.button() == Qt.MouseButton.LeftButton
            and self._has_action
            and self._press_pos is not None
            and self.rect().contains(event.position().toPoint())
        ):
            self._press_pos = None
            self.clicked.emit()
            event.accept()
            return
        self._press_pos = None
        super().mouseReleaseEvent(event)


class ExtensionUiRenderer(QWidget):
    """Renders a core-validated SDK 1.4/1.5 UI tree strictly via native PyQt6 widgets."""

    action_triggered = pyqtSignal(str, dict, bool)
    copy_feedback = pyqtSignal(str, str)

    def __init__(self, *, extension_name: str = "", parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._extension_name = extension_name
        self._root_layout = QVBoxLayout(self)
        self._root_layout.setContentsMargins(0, 0, 0, 0)
        self._root_layout.setSpacing(12)
        self._tab_widgets: list[tuple[ManagementTabs, list[str]]] = []
        self._saved_tab_ids: dict[int, str] = {}
        self._draft_values: dict[str, Any] = {}
        self._dirty_fields: set[str] = set()
        self._submitted_form: str | None = None

    def set_extension_name(self, name: str) -> None:
        self._extension_name = name

    def clear_drafts(self, form_id: str | None = None) -> None:
        if form_id is None:
            self._draft_values.clear()
            self._dirty_fields.clear()
            return
        prefix = f"{form_id}:"
        for key in list(self._draft_values):
            if key.startswith(prefix):
                self._draft_values.pop(key, None)
        for key in list(self._dirty_fields):
            if key.startswith(prefix):
                self._dirty_fields.discard(key)

    def clear_submitted_drafts(self) -> None:
        """Clear only the accepted form, preserving in-progress drafts for other sessions."""
        self.clear_drafts(self._submitted_form)
        self._submitted_form = None

    def clear(self) -> None:
        for idx, (tab_w, ids) in enumerate(self._tab_widgets):
            cur = tab_w.currentIndex()
            if 0 <= cur < len(ids):
                self._saved_tab_ids[idx] = ids[cur]
        self._tab_widgets.clear()
        while self._root_layout.count():
            item = self._root_layout.takeAt(0)
            w = item.widget() if item is not None else None
            if w is not None:
                w.hide()
                w.deleteLater()

    def navigate_tab(self, tab_id: str) -> None:
        clean = (tab_id or "").strip()
        if not clean:
            return
        for idx, (tab_w, ids) in enumerate(self._tab_widgets):
            if clean in ids:
                tab_idx = ids.index(clean)
                tab_w.setCurrentIndex(tab_idx)
                self._saved_tab_ids[idx] = clean

    def render_tree(
        self,
        tree: dict[str, Any],
        *,
        extension_name: str = "",
        preserve_drafts: bool = False,
    ) -> None:
        if extension_name:
            self._extension_name = extension_name
        if not preserve_drafts:
            self.clear_drafts()
        self.clear()
        children = list(tree.get("children") or [])
        if not children:
            empty = EmptyState("extensions", tr("ext.host.empty_title"), "", parent=self)
            self._root_layout.addWidget(empty)
            return
        self._populate_children(self._root_layout, children)
        self._root_layout.addStretch(1)

    def _populate_children(self, layout: QVBoxLayout, nodes: list[dict[str, Any]]) -> None:
        idx = 0
        while idx < len(nodes):
            node = nodes[idx]
            if node.get("type") == "metric":
                metric_run: list[dict[str, Any]] = []
                while idx < len(nodes) and nodes[idx].get("type") == "metric":
                    metric_run.append(nodes[idx])
                    idx += 1
                layout.addWidget(self._build_metric_grid(metric_run))
                continue
            if node.get("type") == "action":
                action_run: list[dict[str, Any]] = []
                while idx < len(nodes) and nodes[idx].get("type") == "action":
                    action_run.append(nodes[idx])
                    idx += 1
                flow_host = QWidget(self)
                flow = FlowLayout(flow_host, margin=0, spacing=8)
                for act in action_run:
                    flow.addWidget(self._build_action_button(act))
                layout.addWidget(flow_host)
                continue
            widget = self._build_node(node)
            if widget is not None:
                layout.addWidget(widget)
            idx += 1

    def _build_node(self, node: dict[str, Any]) -> QWidget | None:
        ntype = str(node.get("type") or "")
        if ntype == "divider":
            return Divider(self)
        if ntype == "list":
            return self._build_list(node)
        if ntype == "output_block":
            return self._build_output_block(node)
        if ntype == "tabs":
            return self._build_tabs(node)
        if ntype == "section":
            return self._build_section(node)
        if ntype == "status":
            return self._build_status(node)
        if ntype == "metric":
            return self._build_metric_grid([node])
        if ntype == "chart":
            return DeclarativeChartWidget(node, self)
        if ntype == "table":
            return self._build_table(node)
        if ntype == "notice":
            return self._build_notice(node)
        if ntype == "form":
            return self._build_form(node)
        if ntype == "field":
            box, _getter, _widget = self._build_field_row(node)
            return box
        if ntype == "action":
            return self._build_action_button(node)
        if ntype == "progress":
            return self._build_progress(node)
        if ntype == "log_view":
            return self._build_log_view(node)
        if ntype == "empty":
            return EmptyState(
                str(node.get("icon") or "extensions"),
                str(node.get("title") or tr("ext.host.empty_title")),
                str(node.get("description") or ""),
                parent=self,
            )
        if ntype == "error":
            return self._build_error(node)
        if ntype == "loading":
            frame = QFrame(self)
            frame.setObjectName("ExtUiLoading")
            lay = QHBoxLayout(frame)
            lay.setContentsMargins(14, 12, 14, 12)
            lay.addWidget(_plain_label(str(node.get("message") or tr("ext.host.loading")), "Hint"))
            return frame
        return None

    def _build_tabs(self, node: dict[str, Any]) -> QWidget:
        tabs = ManagementTabs(self)
        tab_ids: list[str] = []
        tab_group_idx = len(self._tab_widgets)
        for tab in node.get("children") or []:
            tid = str(tab.get("id") or "")
            title = str(tab.get("title") or tid)
            badge = str(tab.get("badge") or "").strip()
            label = f"{title} ({badge})" if badge else title
            pane = QWidget(tabs)
            pane_lay = QVBoxLayout(pane)
            pane_lay.setContentsMargins(0, 8, 0, 0)
            pane_lay.setSpacing(10)
            self._populate_children(pane_lay, list(tab.get("children") or []))
            pane_lay.addStretch(1)
            tabs.addTab(pane, label)
            tab_ids.append(tid)
        self._tab_widgets.append((tabs, tab_ids))
        desired = self._saved_tab_ids.get(tab_group_idx) or str(node.get("active_tab_id") or "")
        if desired and desired in tab_ids:
            tabs.setCurrentIndex(tab_ids.index(desired))
        return tabs

    def _make_menu_button(self, actions: list[dict[str, Any]], parent: QWidget) -> QPushButton:
        btn = OverflowButton("ExtUiIconBtn", parent)

        def _open_menu() -> None:
            specs = self._menu_specs_from_actions(actions)
            if not specs:
                return
            menu = AppContextMenu.from_specs(specs, btn)
            menu.exec_clamped(btn.mapToGlobal(btn.rect().bottomLeft()))

        btn.clicked.connect(_open_menu)
        return btn

    def _menu_specs_from_actions(self, actions: list[dict[str, Any]]) -> list[MenuActionSpec]:
        specs: list[MenuActionSpec] = []
        for idx, act in enumerate(actions):
            aid = str(act.get("id") or "")
            label = str(act.get("label") or aid)
            payload = dict(act.get("payload") or {})
            dangerous = bool(act.get("dangerous", False) or act.get("variant") == "danger")
            confirm = act.get("confirm")
            icon_name = str(act.get("icon") or "").strip() or None
            specs.append(
                MenuActionSpec(
                    key=f"{aid}_{idx}",
                    label=label,
                    icon_name=icon_name,
                    enabled=not bool(act.get("disabled", False)),
                    danger=dangerous,
                    callback=partial(
                        self._dispatch_action,
                        aid,
                        label,
                        payload,
                        dangerous=dangerous,
                        confirm=confirm,
                    ),
                )
            )
        return specs

    def _build_section(self, node: dict[str, Any]) -> QWidget:
        if node.get("collapsible"):
            sec = CollapsibleSection(str(node.get("title") or ""), expanded=not bool(node.get("collapsed", False)), parent=self)
            sub = str(node.get("subtitle") or "").strip()
            if sub:
                sec.content_layout.addWidget(_plain_label(sub, "Hint"))
            self._populate_children(sec.content_layout, list(node.get("children") or []))
            return sec
        flat = bool(node.get("flat", False))
        frame = QFrame(self)
        frame.setObjectName("ExtUiSection")
        if flat:
            frame.setProperty("flat", True)
        lay = QVBoxLayout(frame)
        lay.setContentsMargins(*(0, 2, 0, 2) if flat else (14, 12, 14, 12))
        lay.setSpacing(8)
        hdr = QHBoxLayout()
        hdr.setContentsMargins(0, 0, 0, 0)
        hdr.setSpacing(6)
        hdr.addWidget(_plain_label(str(node.get("title") or ""), "SectionTitle"), 1)
        for act in node.get("header_actions") or []:
            hdr.addWidget(self._build_action_button(act))
        hmenu = list(node.get("header_menu") or [])
        if hmenu:
            hdr.addWidget(self._make_menu_button(hmenu, frame))
        lay.addLayout(hdr)
        sub = str(node.get("subtitle") or "").strip()
        if sub:
            lay.addWidget(_plain_label(sub, "Hint"))
        self._populate_children(lay, list(node.get("children") or []))
        return frame

    def _build_list(self, node: dict[str, Any]) -> QWidget:
        host = QWidget(self)
        lay = QVBoxLayout(host)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(6)
        title = str(node.get("title") or "").strip()
        h_actions = list(node.get("header_actions") or [])
        h_menu = list(node.get("header_menu") or [])
        if title or h_actions or h_menu:
            hdr = QHBoxLayout()
            hdr.setContentsMargins(0, 0, 0, 0)
            hdr.setSpacing(6)
            if title:
                hdr.addWidget(_plain_label(title, "SectionTitle"), 1)
            else:
                hdr.addStretch(1)
            for act in h_actions:
                hdr.addWidget(self._build_action_button(act))
            if h_menu:
                hdr.addWidget(self._make_menu_button(h_menu, host))
            lay.addLayout(hdr)

        items = list(node.get("items") or [])
        variant = str(node.get("variant") or "cards")
        if not items:
            empty_title = str(node.get("empty_title") or tr("ext.host.empty_title"))
            empty_desc = str(node.get("empty_description") or "")
            if variant == "plain":
                lay.addWidget(_plain_label(empty_title, "Hint"))
            else:
                lay.addWidget(EmptyState("extensions", empty_title, empty_desc, parent=host))
            return host

        for item in items:
            aid = str(item.get("action_id") or "").strip()
            apayload = dict(item.get("action_payload") or {})
            menu_actions = list(item.get("menu_actions") or [])
            row = _ClickableListRow(has_action=bool(aid), has_menu=bool(menu_actions), parent=host)
            row.setObjectName("ExtUiPlainRow" if variant == "plain" else "ExtUiCardRow")
            row.setProperty("selected", bool(item.get("selected", False)))
            row_lay = QHBoxLayout(row)
            row_lay.setContentsMargins(*(6, 8, 6, 8) if variant == "plain" else (12, 10, 12, 10))
            row_lay.setSpacing(10)

            icon_name = str(item.get("icon") or "").strip()
            if icon_name:
                ic_lbl = QLabel(row)
                ic_lbl.setPixmap(icons.vector_icon(icon_name, theme.TEXT_MUTED, 16).pixmap(16, 16))
                row_lay.addWidget(ic_lbl, 0, Qt.AlignmentFlag.AlignVCenter)

            text_col = QVBoxLayout()
            text_col.setContentsMargins(0, 0, 0, 0)
            text_col.setSpacing(2)
            title_lbl = _plain_label(str(item.get("title") or ""), "SettingTitle")
            text_col.addWidget(title_lbl)
            row.setAccessibleName(title_lbl.text())
            sub_txt = str(item.get("subtitle") or "").strip()
            row.setAccessibleDescription(sub_txt)
            if sub_txt:
                text_col.addWidget(_plain_label(sub_txt, "Hint"))
            meta_txt = str(item.get("meta") or "").strip()
            if meta_txt:
                text_col.addWidget(_plain_label(meta_txt, "Caption"))
            row_lay.addLayout(text_col, 1)

            status_txt = str(item.get("status") or "").strip()
            tone = str(item.get("tone") or "neutral")
            if status_txt:
                if item.get("status_style") == "text":
                    st_lbl = _plain_label(status_txt, "ExtUiStatusText", wrap=False)
                    st_lbl.setStyleSheet(f"color: {_tone_color(tone)};")
                    row_lay.addWidget(st_lbl, 0, Qt.AlignmentFlag.AlignVCenter)
                else:
                    badge = Badge(status_txt, variant=_tone_badge_variant(tone), parent=row)
                    row_lay.addWidget(badge, 0, Qt.AlignmentFlag.AlignVCenter)

            if item.get("chevron"):
                chev = QLabel(row)
                chev.setPixmap(icons.vector_icon("chevron-right", theme.TEXT_FAINT, 14).pixmap(14, 14))
                row_lay.addWidget(chev, 0, Qt.AlignmentFlag.AlignVCenter)

            if aid:
                row.clicked.connect(
                    partial(
                        self._dispatch_action,
                        aid,
                        str(item.get("title") or aid),
                        apayload,
                    )
                )
            if menu_actions:
                def _show_row_menu(pos: Any, r: QFrame = row, acts: list[dict[str, Any]] = menu_actions) -> None:
                    specs = self._menu_specs_from_actions(acts)
                    if not specs:
                        return
                    menu = AppContextMenu.from_specs(specs, r)
                    menu.exec_clamped(r.mapToGlobal(pos))

                row.context_requested.connect(_show_row_menu)
            lay.addWidget(row)
        return host

    def _copy_to_clipboard(self, text: str) -> None:
        if not text:
            return
        copy_text_to_clipboard(text)
        self.copy_feedback.emit(tr("ext.host.copied"), "ok")

    def _build_output_block(self, node: dict[str, Any]) -> QWidget:
        frame = QFrame(self)
        frame.setObjectName("ExtUiSection")
        lay = QVBoxLayout(frame)
        lay.setContentsMargins(14, 12, 14, 12)
        lay.setSpacing(8)

        hdr = QHBoxLayout()
        hdr.setContentsMargins(0, 0, 0, 0)
        hdr.setSpacing(8)
        title_col = QVBoxLayout()
        title_col.setContentsMargins(0, 0, 0, 0)
        title_col.setSpacing(2)
        title = str(node.get("title") or "").strip()
        if title:
            title_col.addWidget(_plain_label(title, "SectionTitle"))
        sub = str(node.get("subtitle") or "").strip()
        if sub:
            title_col.addWidget(_plain_label(sub, "Hint"))
        hdr.addLayout(title_col, 1)

        st = str(node.get("status") or "").strip()
        if st:
            hdr.addWidget(Badge(st, variant=_tone_badge_variant(str(node.get("tone") or "neutral")), parent=frame))

        lay.addLayout(hdr)
        tools = QWidget(frame)
        actions = FlowLayout(tools, margin=0, spacing=6)
        copy_txt = str(node.get("copy_text") or "").strip()
        if copy_txt:
            copy_btn = QPushButton(str(node.get("copy_label") or tr("ext.host.copy")), frame)
            copy_btn.setObjectName("Ghost")
            copy_btn.setFixedHeight(28)
            copy_btn.setIcon(icons.vector_icon("copy", theme.TEXT_MUTED, 14))
            copy_btn.setIconSize(QSize(14, 14))
            copy_btn.clicked.connect(partial(self._copy_to_clipboard, copy_txt))
            actions.addWidget(copy_btn)
        for act in node.get("actions") or []:
            actions.addWidget(self._build_action_button(act))
        if actions.count():
            lay.addWidget(tools)
        else:
            tools.hide()

        turns = list(node.get("turns") or [])
        for turn in turns:
            t_frame = QFrame(frame)
            t_frame.setObjectName("ExtUiTurnItem")
            t_lay = QVBoxLayout(t_frame)
            t_lay.setContentsMargins(10, 8, 10, 8)
            t_lay.setSpacing(4)
            prompt_txt = str(turn.get("prompt") or "").strip()
            meta_txt = str(turn.get("meta") or "").strip()
            state_txt = str(turn.get("state") or "").strip()
            t_hdr = QHBoxLayout()
            t_hdr.setContentsMargins(0, 0, 0, 0)
            t_hdr.setSpacing(6)
            if prompt_txt:
                p_lbl = _plain_label(prompt_txt, "FieldLabel")
                p_lbl.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
                t_hdr.addWidget(p_lbl, 1)
            else:
                t_hdr.addStretch(1)
            if state_txt:
                t_hdr.addWidget(Badge(state_txt, variant=_tone_badge_variant(str(turn.get("tone") or "neutral")), parent=t_frame))
            t_lay.addLayout(t_hdr)
            if meta_txt:
                t_lay.addWidget(_plain_label(meta_txt, "Caption"))
            resp_txt = str(turn.get("response") or "").strip()
            if resp_txt:
                resp_lbl = _plain_label(resp_txt, "")
                resp_lbl.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
                t_lay.addWidget(resp_lbl)
            lay.addWidget(t_frame)

        plain_txt = str(node.get("text") or "").strip()
        if plain_txt and not turns:
            view = QPlainTextEdit(plain_txt, frame)
            view.setObjectName("ExtUiCode")
            view.setReadOnly(True)
            view.setMinimumHeight(88)
            view.setMaximumHeight(220)
            lay.addWidget(view)
        return frame

    def _build_status(self, node: dict[str, Any]) -> QWidget:
        row = QFrame(self)
        row.setObjectName("ExtUiStatusRow")
        lay = QHBoxLayout(row)
        lay.setContentsMargins(0, 6, 0, 6)
        lay.setSpacing(10)
        text_col = QVBoxLayout()
        text_col.setContentsMargins(0, 0, 0, 0)
        text_col.setSpacing(2)
        text_col.addWidget(_plain_label(str(node.get("label") or ""), "FieldLabel"))
        detail = str(node.get("detail") or "").strip()
        if detail:
            text_col.addWidget(_plain_label(detail, "Hint"))
        badge = Badge(str(node.get("value") or ""), variant=_tone_badge_variant(str(node.get("tone") or "neutral")), parent=row)
        lay.addLayout(text_col, 1)
        lay.addWidget(badge, 0, Qt.AlignmentFlag.AlignVCenter)
        return row

    def _build_metric_grid(self, metrics: list[dict[str, Any]]) -> QWidget:
        host = QWidget(self)
        grid = QGridLayout(host)
        grid.setContentsMargins(0, 0, 0, 0)
        grid.setSpacing(10)
        cols = min(4, max(1, len(metrics)))
        for idx, m in enumerate(metrics):
            tile = QFrame(host)
            tile.setObjectName("ExtUiMetricTile")
            lay = QVBoxLayout(tile)
            lay.setContentsMargins(12, 10, 12, 10)
            lay.setSpacing(4)
            lay.addWidget(_plain_label(str(m.get("label") or ""), "HomeMetricLabel"))
            val_lbl = _plain_label(str(m.get("value") or "—"), "ExtUiMetricValue")
            tone = str(m.get("tone") or "neutral")
            if tone in ("ok", "warn", "err", "accent"):
                val_lbl.setStyleSheet(f"color: {_tone_color(tone)};")
            lay.addWidget(val_lbl)
            prog_val = m.get("progress")
            if isinstance(prog_val, (int, float)):
                bar = QProgressBar(tile)
                bar.setRange(0, 100)
                bar.setValue(max(0, min(100, int(round(float(prog_val))))))
                lay.addWidget(bar)
            hint = str(m.get("hint") or "").strip()
            if hint:
                lay.addWidget(_plain_label(hint, "Caption"))
            grid.addWidget(tile, idx // cols, idx % cols)
        return host

    def _build_table(self, node: dict[str, Any]) -> QWidget:
        cols = [str(c) for c in (node.get("columns") or [])]
        rows = list(node.get("rows") or [])
        if not rows:
            empty_msg = str(node.get("empty_message") or tr("ext.host.empty_title"))
            return EmptyState("extensions", empty_msg, "", parent=self)
        tbl = DataTable(cols, self)
        tbl.setSelectionMode(DataTable.SelectionMode.SingleSelection)
        tbl.setRowCount(len(rows))
        for r_idx, row in enumerate(rows):
            cells = list(row.get("cells") or [])
            tone = str(row.get("tone") or "")
            for c_idx, cell_text in enumerate(cells):
                item = QTableWidgetItem(str(cell_text))
                if tone in ("ok", "warn", "err") and c_idx == 0:
                    item.setData(Qt.ItemDataRole.UserRole, _tone_color(tone))
                tbl.setItem(r_idx, c_idx, item)
        hdr = tbl.horizontalHeader()
        if hdr is not None and cols:
            for idx in range(len(cols) - 1):
                hdr.setSectionResizeMode(idx, QHeaderView.ResizeMode.ResizeToContents)
            hdr.setSectionResizeMode(len(cols) - 1, QHeaderView.ResizeMode.Stretch)
        max_h = node.get("max_height") or min(360, max(130, 38 + len(rows) * 34))
        tbl.setMinimumHeight(min(180, int(max_h)))
        tbl.setMaximumHeight(int(max_h))
        return tbl

    def _build_notice(self, node: dict[str, Any]) -> QWidget:
        frame = QFrame(self)
        frame.setObjectName("ExtUiNotice")
        frame.setProperty("tone", _tone_badge_variant(str(node.get("tone") or "neutral")))
        lay = QVBoxLayout(frame)
        lay.setContentsMargins(12, 9, 12, 9)
        lay.setSpacing(3)
        title = str(node.get("title") or "").strip()
        if title:
            lay.addWidget(_plain_label(title, "FieldLabel"))
        lay.addWidget(_plain_label(str(node.get("message") or ""), "Hint"))
        return frame

    def _build_field_row(
        self,
        node: dict[str, Any],
        *,
        form_id: str = "",
    ) -> tuple[QWidget, Any, QWidget | None]:
        host = QWidget(self)
        lay = QVBoxLayout(host)
        lay.setContentsMargins(0, 2, 0, 2)
        lay.setSpacing(4)
        fid = str(node.get("id") or "")
        draft_key = f"{form_id}:{fid}" if form_id else fid
        if not node.get("hide_label", False):
            label_text = str(node.get("label") or "")
            if node.get("required"):
                label_text = f"{label_text} *"
            lay.addWidget(_plain_label(label_text, "FieldLabel"))

        ftype = str(node.get("field_type") or "text")
        disabled = bool(node.get("disabled", False))
        val = self._draft_values.get(draft_key, node.get("value")) if draft_key in self._dirty_fields else node.get("value")
        placeholder = str(node.get("placeholder") or "")
        ctrl_widget: QWidget | None = None

        def _mark_draft(new_val: Any) -> None:
            self._dirty_fields.add(draft_key)
            self._draft_values[draft_key] = new_val

        if ftype == "toggle":
            sw = ToggleSwitch(parent=host)
            sw.setChecked(bool(val))
            sw.setEnabled(not disabled)
            sw.toggled.connect(_mark_draft)
            lay.addWidget(sw, 0, Qt.AlignmentFlag.AlignLeft)
            ctrl_widget = sw
            getter = sw.isChecked
        elif ftype == "select":
            combo = SafeComboBox(host)
            combo.setObjectName("UiInput")
            combo.setSizeAdjustPolicy(SafeComboBox.SizeAdjustPolicy.AdjustToMinimumContentsLengthWithIcon)
            combo.setMinimumContentsLength(5)
            combo.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Fixed)
            for opt in node.get("options") or []:
                combo.addItem(str(opt.get("label") or opt.get("value") or ""), str(opt.get("value") or ""))
            idx = combo.findData(str(val or ""))
            if idx >= 0:
                combo.setCurrentIndex(idx)
            combo.setEnabled(not disabled)
            combo.currentIndexChanged.connect(lambda _i, c=combo: _mark_draft(str(c.currentData() or "")))
            lay.addWidget(combo)
            ctrl_widget = combo
            getter = lambda c=combo: str(c.currentData() or "")  # noqa: E731
        elif ftype == "number":
            spin = SafeSpinBox(host)
            spin.setObjectName("UiInput")
            min_v = node.get("min_value")
            max_v = node.get("max_value")
            spin.setRange(int(min_v) if min_v is not None else -1_000_000, int(max_v) if max_v is not None else 1_000_000)
            if node.get("step"):
                spin.setSingleStep(int(node["step"]))
            spin.setValue(int(val or 0))
            spin.setEnabled(not disabled)
            spin.valueChanged.connect(_mark_draft)
            lay.addWidget(spin)
            ctrl_widget = spin
            getter = spin.value
        elif ftype == "textarea":
            te = QPlainTextEdit(str(val or ""), host)
            te.setObjectName("UiInput")
            te.setFixedHeight(88)
            if placeholder:
                te.setPlaceholderText(placeholder)
            te.setReadOnly(disabled)
            te.textChanged.connect(lambda t=te: _mark_draft(t.toPlainText()))
            lay.addWidget(te)
            ctrl_widget = te
            getter = te.toPlainText
        elif ftype == "path_readonly":
            le = QLineEdit(str(val or ""), host)
            le.setObjectName("Mono")
            le.setReadOnly(True)
            lay.addWidget(le)
            ctrl_widget = le
            getter = le.text
        else:
            le = QLineEdit(str(val or ""), host)
            le.setObjectName("UiInput")
            if placeholder:
                le.setPlaceholderText(placeholder)
            if node.get("max_length"):
                le.setMaxLength(int(node["max_length"]))
            le.setReadOnly(disabled)
            le.textChanged.connect(_mark_draft)
            lay.addWidget(le)
            ctrl_widget = le
            getter = le.text

        if ctrl_widget is not None:
            ctrl_widget.setAccessibleName(str(node.get("label") or placeholder or fid))
        help_text = str(node.get("help_text") or "").strip()
        if help_text:
            lay.addWidget(_plain_label(help_text, "Caption"))
        return host, getter, ctrl_widget

    def _build_form(self, node: dict[str, Any]) -> QWidget:
        flat = bool(node.get("flat", False))
        columns = 1 if self.property("compactForms") else int(node.get("columns") or 1)
        form_id = str(node.get("id") or node.get("action_id") or "")
        frame = QFrame(self)
        frame.setObjectName("ExtUiSection")
        if flat:
            frame.setProperty("flat", True)
        lay = QVBoxLayout(frame)
        lay.setContentsMargins(*(0, 2, 0, 2) if flat else (14, 12, 14, 12))
        lay.setSpacing(8)
        title = str(node.get("title") or "").strip()
        if title:
            lay.addWidget(_plain_label(title, "SectionTitle"))

        field_getters: list[tuple[dict[str, Any], Any]] = []
        field_widgets: dict[str, QWidget] = {}
        fields = list(node.get("fields") or [])
        if columns == 2:
            grid = QGridLayout()
            grid.setContentsMargins(0, 0, 0, 0)
            grid.setHorizontalSpacing(10)
            grid.setVerticalSpacing(6)
            grid.setColumnStretch(0, 1)
            grid.setColumnStretch(1, 1)
            row_idx = 0
            col_idx = 0
            for fnode in fields:
                fw, getter, ctrl = self._build_field_row(fnode, form_id=form_id)
                span = int(fnode.get("col_span") or (2 if fnode.get("field_type") == "textarea" else 1))
                if span == 2 and col_idx > 0:
                    row_idx += 1
                    col_idx = 0
                grid.addWidget(fw, row_idx, col_idx, 1, span)
                if span == 2 or col_idx == 1:
                    row_idx += 1
                    col_idx = 0
                else:
                    col_idx = 1
                field_getters.append((fnode, getter))
                if ctrl is not None:
                    field_widgets[str(fnode.get("id") or "")] = ctrl
            lay.addLayout(grid)
        else:
            for fnode in fields:
                fw, getter, ctrl = self._build_field_row(fnode, form_id=form_id)
                lay.addWidget(fw)
                field_getters.append((fnode, getter))
                if ctrl is not None:
                    field_widgets[str(fnode.get("id") or "")] = ctrl

        # Wire depends_on + options_map for cascading SafeComboBox fields
        for fnode in fields:
            dep_id = str(fnode.get("depends_on") or "").strip()
            opts_map = fnode.get("options_map")
            fid = str(fnode.get("id") or "")
            if not dep_id or not isinstance(opts_map, dict):
                continue
            parent_w = field_widgets.get(dep_id)
            child_w = field_widgets.get(fid)
            if not isinstance(parent_w, SafeComboBox) or not isinstance(child_w, SafeComboBox):
                continue

            def _sync_dependent(
                _idx: int | None = None,
                p_combo: SafeComboBox = parent_w,
                c_combo: SafeComboBox = child_w,
                omap: dict[str, list[dict[str, str]]] = opts_map,
                child_key: str = f"{form_id}:{fid}" if form_id else fid,
                locked: bool = bool(fnode.get("disabled")),
            ) -> None:
                pval = str(p_combo.currentData() or "")
                new_opts = omap.get(pval) or omap.get("*") or []
                prev_val = str(c_combo.currentData() or "")
                if _idx is None:
                    prev_val = str(self._draft_values.get(child_key, prev_val))
                else:
                    # A different route cannot inherit the destination from the previous route.
                    self._draft_values.pop(child_key, None)
                    self._dirty_fields.discard(child_key)
                    prev_val = ""
                with QSignalBlocker(c_combo):
                    c_combo.clear()
                    for opt in new_opts:
                        c_combo.addItem(str(opt.get("label") or opt.get("value") or ""), str(opt.get("value") or ""))
                    found = c_combo.findData(prev_val)
                    c_combo.setCurrentIndex(found if found >= 0 else 0)
                c_combo.setEnabled(not locked and len(new_opts) > 1)

            parent_w.currentIndexChanged.connect(_sync_dependent)
            _sync_dependent()

        submit_btn = QPushButton(str(node.get("submit_label") or tr("common.save")), frame)
        variant = str(node.get("variant") or "primary")
        submit_btn.setObjectName(
            "Danger" if variant == "danger" else "Accent" if variant == "primary" else "Ghost" if variant == "ghost" else "Secondary"
        )
        submit_icon = str(node.get("submit_icon") or "").strip()
        if submit_icon:
            icon_col = "#FFFFFF" if variant in ("primary", "danger") else theme.TEXT_STRONG
            submit_btn.setIcon(icons.vector_icon(submit_icon, icon_col, 14))
            submit_btn.setIconSize(QSize(14, 14))
        submit_btn.setEnabled(not bool(node.get("submit_disabled", False)))
        submit_btn.clicked.connect(
            partial(
                self._on_form_submit,
                form_id,
                str(node.get("action_id") or ""),
                str(node.get("submit_label") or tr("common.save")),
                bool(node.get("dangerous", False)),
                node.get("confirm"),
                field_getters,
            )
        )
        if not flat:
            lay.addWidget(Divider(frame))
        footer_row = QHBoxLayout()
        footer_row.setContentsMargins(0, 2, 0, 0)
        footer_row.setSpacing(8)
        footer_hint = str(node.get("footer_hint") or "").strip()
        if footer_hint:
            footer_row.addWidget(_plain_label(footer_hint, "Hint"), 1)
        else:
            footer_row.addStretch(1)
        for sec_act in node.get("secondary_actions") or []:
            footer_row.addWidget(self._build_action_button(sec_act))
        footer_row.addWidget(submit_btn, 0)
        lay.addLayout(footer_row)
        return frame

    def _on_form_submit(
        self,
        form_id: str,
        action_id: str,
        label: str,
        dangerous: bool,
        confirm: dict[str, str] | None,
        field_getters: list[tuple[dict[str, Any], Any]],
    ) -> None:
        payload: dict[str, Any] = {}
        for fnode, getter in field_getters:
            fid = str(fnode.get("id") or "")
            val = getter()
            if isinstance(val, str):
                val = val.strip()
            if fnode.get("required") and (val == "" or val is None):
                SilentMessageBox.warning(self, self._extension_name or tr("extensions.title"), tr("ext.host.required_field", field=fnode.get("label") or fid))
                return
            payload[fid] = val
        self._dispatch_action(action_id, label, payload, dangerous=dangerous, confirm=confirm, form_id=form_id)

    def _build_action_button(self, node: dict[str, Any]) -> QPushButton:
        icon_only = bool(node.get("icon_only", False))
        label = str(node.get("label") or "")
        btn = QPushButton("" if icon_only else label, self)
        variant = str(node.get("variant") or "secondary")
        if icon_only:
            btn.setObjectName("ExtUiIconBtn")
        else:
            btn.setObjectName(
                "Danger" if variant == "danger" else "Accent" if variant == "primary" else "Ghost" if variant == "ghost" else "Secondary"
            )
        icon_name = str(node.get("icon") or "").strip()
        if icon_name:
            ic_color = "#FFFFFF" if variant in ("primary", "danger") and not icon_only else (theme.TEXT_MUTED if icon_only else theme.TEXT_STRONG)
            btn.setIcon(icons.vector_icon(icon_name, ic_color, 15 if icon_only else 14))
            btn.setIconSize(QSize(15 if icon_only else 14, 15 if icon_only else 14))
        tooltip = str(node.get("tooltip") or "").strip() or (label if icon_only else "")
        if tooltip:
            btn.setToolTip(tooltip)
        if icon_only and label:
            btn.setAccessibleName(label)
        btn.setEnabled(not bool(node.get("disabled", False)))
        btn.clicked.connect(
            partial(
                self._dispatch_action,
                str(node.get("id") or ""),
                label,
                dict(node.get("payload") or {}),
                dangerous=bool(node.get("dangerous", False)),
                confirm=node.get("confirm"),
            )
        )
        return btn

    def _dispatch_action(
        self,
        action_id: str,
        label: str,
        payload: dict[str, Any],
        *,
        dangerous: bool = False,
        confirm: dict[str, str] | None = None,
        form_id: str | None = None,
    ) -> None:
        confirmed = False
        if confirm is not None or dangerous:
            title = (confirm or {}).get("title") or self._extension_name or tr("extensions.title")
            msg = (confirm or {}).get("message") or tr(
                "ext.host.confirm_action",
                label=label,
                ext=self._extension_name or tr("extensions.title"),
            )
            folder = payload.get("root_path") or payload.get("project_path")
            if isinstance(folder, str) and folder:
                headline = msg.removesuffix("\n" + folder).strip() or label
                choice = _DirectoryConfirmation.question(self, title, headline, detailed_text=folder)
            else:
                choice = SilentMessageBox.question(self, title, msg)
            if choice != SilentMessageBox.StandardButton.Yes:
                return
            confirmed = True
        self._submitted_form = form_id or None
        self.action_triggered.emit(action_id, payload, confirmed)

    def _build_progress(self, node: dict[str, Any]) -> QWidget:
        frame = QFrame(self)
        frame.setObjectName("ExtUiSection")
        lay = QVBoxLayout(frame)
        lay.setContentsMargins(12, 10, 12, 10)
        lay.setSpacing(6)
        lay.addWidget(_plain_label(str(node.get("label") or ""), "FieldLabel"))
        bar = QProgressBar(frame)
        val = node.get("value")
        if val is None:
            bar.setRange(0, 0)
        else:
            bar.setRange(0, 100)
            bar.setValue(max(0, min(100, int(round(float(val))))))
        lay.addWidget(bar)
        detail = str(node.get("detail") or "").strip()
        if detail:
            lay.addWidget(_plain_label(detail, "Hint"))
        return frame

    def _build_log_view(self, node: dict[str, Any]) -> QWidget:
        frame = QFrame(self)
        frame.setObjectName("ExtUiSection")
        lay = QVBoxLayout(frame)
        lay.setContentsMargins(12, 10, 12, 10)
        lay.setSpacing(6)
        title = str(node.get("title") or "").strip()
        if title:
            lay.addWidget(_plain_label(title, "SectionTitle"))
        lines = list(node.get("lines") or [])
        if not lines:
            lay.addWidget(_plain_label(str(node.get("empty_message") or tr("ext.host.empty_title")), "Hint"))
            return frame
        view = QPlainTextEdit("\n".join(str(line) for line in lines), frame)
        view.setObjectName("ExtUiCode")
        view.setReadOnly(True)
        view.setMinimumHeight(110)
        view.setMaximumHeight(260)
        lay.addWidget(view)
        return frame

    def _build_error(self, node: dict[str, Any]) -> QWidget:
        banner = ErrorBanner("", parent=self)
        title = str(node.get("title") or "").strip()
        msg = str(node.get("message") or "").strip()
        banner.message_label.setText(f"{title}: {msg}" if title and msg else (msg or title))
        banner.message_label.setTextFormat(Qt.TextFormat.PlainText)
        act = node.get("action")
        if isinstance(act, dict):
            banner.actions_layout.addWidget(self._build_action_button(act))
        banner.apply_theme()
        return banner


class HomeExtensionWidgetCard(QFrame):
    """Compact, bounded owner-opted-in widget card shown below Home N08 telemetry (never uses Card class)."""

    open_requested = pyqtSignal(str)

    def __init__(self, spec: dict[str, Any], parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("ExtUiSection")
        self._spec = dict(spec)
        self._nav_page_id = str(spec.get("default_nav_page_id") or "extensions")

        lay = QVBoxLayout(self)
        lay.setContentsMargins(12, 10, 12, 10)
        lay.setSpacing(6)

        hdr = QHBoxLayout()
        hdr.setContentsMargins(0, 0, 0, 0)
        hdr.setSpacing(6)
        self._title_lbl = _plain_label(str(spec.get("title") or spec.get("extension_name") or ""), "SectionTitle", wrap=False)
        self._status_badge = Badge(tr("ext.host.loading"), variant="neutral", parent=self)
        self._open_btn = QPushButton(tr("extensions.btn.open_page"), self)
        self._open_btn.setObjectName("Ghost")
        self._open_btn.setFixedHeight(24)
        self._open_btn.clicked.connect(lambda: self.open_requested.emit(self._nav_page_id))
        hdr.addWidget(self._title_lbl, 1)
        hdr.addWidget(self._status_badge, 0)
        hdr.addWidget(self._open_btn, 0)
        lay.addLayout(hdr)

        self._metrics_row = QHBoxLayout()
        self._metrics_row.setContentsMargins(0, 0, 0, 0)
        self._metrics_row.setSpacing(8)
        lay.addLayout(self._metrics_row)

    def apply_payload(self, payload: dict[str, Any]) -> None:
        self._title_lbl.setText(str(payload.get("title") or self._spec.get("title") or ""))
        self._status_badge.setText(str(payload.get("status") or "OK"))
        self._status_badge.set_variant(_tone_badge_variant(str(payload.get("tone") or "neutral")))
        while self._metrics_row.count():
            item = self._metrics_row.takeAt(0)
            w = item.widget() if item is not None else None
            if w is not None:
                w.hide()
                w.deleteLater()
        for m in list(payload.get("metrics") or [])[:4]:
            box = QWidget(self)
            col = QVBoxLayout(box)
            col.setContentsMargins(0, 2, 0, 2)
            col.setSpacing(2)
            col.addWidget(_plain_label(str(m.get("label") or ""), "Caption", wrap=False))
            col.addWidget(_plain_label(str(m.get("value") or "—"), "SettingTitle", wrap=False))
            self._metrics_row.addWidget(box, 1)

    def apply_error(self, message: str) -> None:
        self._status_badge.setText(tr("ext.host.unavailable_title"))
        self._status_badge.set_variant("err")
        while self._metrics_row.count():
            item = self._metrics_row.takeAt(0)
            w = item.widget() if item is not None else None
            if w is not None:
                w.hide()
                w.deleteLater()
        self._metrics_row.addWidget(_plain_label(message, "Caption"), 1)


class _Reply(QObject):
    """Parentless: a finishing pool job must never touch a deleted widget."""

    ready = pyqtSignal(object, str)


_Work = Callable[[], dict[str, Any]]
_Receive = Callable[[dict[str, Any], str], None]


class ExtensionRequests(QObject):
    """One running request per surface, plus the latest replacement after invalidation."""

    def __init__(self, owner: QWidget) -> None:
        super().__init__(owner)
        self.owner = owner
        self._active: Event | None = None
        self._receive: _Receive | None = None
        self._next: tuple[_Work, _Receive] | None = None
        self._closed = False
        self._action = False
        self.dialog: ExtensionDeclarativeDialog | None = None
        owner.installEventFilter(self)

    def eventFilter(self, obj: QObject | None, event: QEvent | None) -> bool:  # noqa: N802
        if event is not None and event.type() == QEvent.Type.Hide:
            self.invalidate()
        return False

    @property
    def busy(self) -> bool:
        return self._receive is not None or self._next is not None or self.dialog is not None

    def invalidate(self, *, close: bool = False) -> None:
        self._closed |= close
        self._set_action(False)
        if self._active:
            self._active.set()
        self._receive = None
        self._next = None
        if self.dialog is not None:
            dlg, self.dialog = self.dialog, None
            dlg.reject()

    def _set_action(self, action: bool) -> None:
        if action != self._action and isinstance(self.owner, ExtensionUiRenderer):
            self.owner.setEnabled(not action)
        self._action = action

    def submit(self, work: _Work, receive: _Receive, *, action: bool = False) -> bool:
        if self._closed or not self.owner.isVisible() or self.dialog is not None or self._action:
            return False
        if self.busy:
            if not action:
                return False
            # Never lose an explicit click to a passive poll. Replace its result,
            # but serialize the action behind any IPC already in progress.
            self.invalidate()
        self._set_action(action)
        if self._active is not None:
            self._next = work, receive
            return True
        self._start(work, receive)
        return True

    def _start(self, work: _Work, receive: _Receive) -> None:
        cancelled = self._active = Event()
        self._receive = receive
        reply = _Reply()
        reply.ready.connect(self._finish, Qt.ConnectionType.QueuedConnection)

        def run() -> None:
            try:
                result = {} if cancelled.is_set() else work()
            except Exception as exc:  # noqa: BLE001
                reply.ready.emit({}, str(exc) or type(exc).__name__)
            else:
                reply.ready.emit(result if isinstance(result, dict) else {}, "")

        QThreadPool.globalInstance().start(run)

    @pyqtSlot(object, str)
    def _finish(self, result: dict[str, Any], error: str) -> None:
        self._active = None
        receive, self._receive = self._receive, None
        replacement, self._next = self._next, None
        if replacement:
            self._start(*replacement)
            return
        self._set_action(False)
        if receive is not None and not self._closed and self.owner.isVisible():
            receive(result, error)


class ExtensionDeclarativeDialog(SilentDialog):
    """Universal modal dialog rendering a declarative SDK 1.5 dialog payload."""

    navigate_requested = pyqtSignal(str)
    copy_feedback = pyqtSignal(str, str)

    def __init__(
        self,
        dialog_spec: dict[str, Any],
        *,
        action_invoker: Callable[[str, dict[str, Any], bool], dict[str, Any]] | None = None,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.setModal(True)
        self._action_invoker = action_invoker
        self._requests = ExtensionRequests(self)
        self.was_mutated = False
        self.last_result: dict[str, Any] | None = None

        root = QVBoxLayout(self)
        root.setContentsMargins(0, 0, 0, 0)
        root.setSpacing(0)

        self._scroll = QScrollArea(self)
        self._scroll.setWidgetResizable(True)
        self._scroll.setFrameShape(QFrame.Shape.NoFrame)
        self._scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        content = QWidget()
        content_layout = QVBoxLayout(content)
        content_layout.setContentsMargins(0, 0, 0, 0)
        content_layout.setSpacing(0)
        self._header_host = QWidget(content)
        self._header_layout = QVBoxLayout(self._header_host)
        self._header_layout.setContentsMargins(20, 16, 20, 8)
        self._header_layout.setSpacing(0)
        content_layout.addWidget(self._header_host)
        self._notice_lbl = QLabel("", content)
        self._notice_lbl.setObjectName("Caption")
        self._notice_lbl.setWordWrap(True)
        self._notice_lbl.setTextFormat(Qt.TextFormat.PlainText)
        self._notice_lbl.setContentsMargins(20, 8, 20, 4)
        self._notice_lbl.setVisible(False)
        content_layout.addWidget(self._notice_lbl)
        self.renderer = ExtensionUiRenderer(parent=content)
        self.renderer.setContentsMargins(20, 8, 20, 12)
        self.renderer.action_triggered.connect(self._on_action_triggered)
        self.renderer.copy_feedback.connect(self._on_copy_feedback)
        content_layout.addWidget(self.renderer, 1)
        self._scroll.setWidget(content)
        root.addWidget(self._scroll, 1)

        footer = ModalFooter(primary_text=tr("ext.host.close"), parent=self)
        footer.setContentsMargins(20, 4, 20, 16)
        footer.cancel_btn.setVisible(False)
        footer.primary_btn.clicked.connect(self.accept)
        self._footer = footer
        root.addWidget(footer)

        self.apply_dialog_spec(dialog_spec)

    def apply_dialog_spec(self, dialog_spec: dict[str, Any]) -> None:
        title = str(dialog_spec.get("title") or "")
        self.setWindowTitle(title or "Extension")
        width = max(420, min(760, int(dialog_spec.get("width") or 560)))
        bounds = self.content_bounds()
        self.setMinimumWidth(min(width, bounds.width()))
        self.setMaximumWidth(min(860, width + 120, bounds.width()))
        self.setMaximumHeight(min(720, bounds.height()))

        while self._header_layout.count():
            item = self._header_layout.takeAt(0)
            w = item.widget() if item is not None else None
            if w is not None:
                w.hide()
                w.deleteLater()

        status = dialog_spec.get("status")
        badge_text = str(status.get("text") or status.get("label") or "") if isinstance(status, dict) else ""
        badge_variant = _tone_badge_variant(str(status.get("tone") or "neutral")) if isinstance(status, dict) else "neutral"
        header = ModalHeaderBar(
            icon_name=str(dialog_spec.get("icon") or "bot"),
            title=title,
            subtitle=str(dialog_spec.get("subtitle") or ""),
            badge_text=badge_text,
            badge_variant=badge_variant,
            parent=self._header_host,
        )
        self._header_layout.addWidget(header)
        if badge_text and header.minimumSizeHint().width()+64>min(width,bounds.width()):
            header.badge.hide()
            self._header_layout.addWidget(Badge(badge_text,variant=badge_variant,parent=self._header_host),
                                          0, Qt.AlignmentFlag.AlignLeft)

        children = list(dialog_spec.get("children") or dialog_spec.get("nodes") or [])
        self.renderer.setProperty("compactForms", min(width, bounds.width()) < 560)
        self._notice_lbl.hide()
        self.renderer.render_tree(
            {
                "ui_schema_version": "1.5",
                "version": "1.5",
                "page_id": "dialog",
                "title": title,
                "children": children,
            },
            preserve_drafts=False,
        )
        # The QScrollArea hint is unrelated to the size of the rendered form.
        # Size the viewport from the current content and reserve a fixed, reachable footer.
        body = self._scroll.widget()
        target_width = min(width, bounds.width())
        body.ensurePolished()
        body.layout().invalidate()
        inner = max(1, target_width - self._scroll.verticalScrollBar().sizeHint().width())
        # Before first show the scroll child can still cache its empty 44px height.
        measured = 0
        for section in (self._header_host, self.renderer):
            section.layout().invalidate()
            height = section.heightForWidth(inner)
            measured += height if height > 0 else section.sizeHint().height()
        target_height = max(260, measured + self._footer.sizeHint().height() + 8)
        self.resize(target_width, min(self.maximumHeight(), target_height))
        self._scroll.verticalScrollBar().setValue(0)

    def _on_copy_feedback(self, message: str, level: str = "ok") -> None:
        self._notice_lbl.setText(message)
        self._notice_lbl.setVisible(bool(message))
        self.copy_feedback.emit(message, level)

    def _on_action_triggered(self, action_id: str, payload: dict[str, Any], confirmed: bool = False) -> None:
        if self._action_invoker is None:
            return
        invoke = partial(self._action_invoker, action_id, dict(payload), confirmed)
        if self._requests.submit(invoke, self._on_action_reply, action=True):
            self.renderer.setEnabled(False)

    def _on_action_reply(self, result: dict[str, Any], error: str) -> None:
        self.renderer.setEnabled(True)
        if error:
            self._notice_lbl.setText(tr("ext.host.action_err", reason=error))
            self._notice_lbl.show()
            self._scroll.verticalScrollBar().setValue(0)
            return
        self.last_result = result
        ok = result.get("ok", True) is True
        self.was_mutated |= bool(result.get("refresh", ok))
        if ok and result.get("clear_drafts"):
            self.renderer.clear_submitted_drafts()
        tone = str(result.get("tone") or ("ok" if ok else "err"))
        copy_text = str(result.get("copy_text") or "")
        if copy_text and ok:
            copy_text_to_clipboard(copy_text)
        msg = str(result.get("message") or (tr("ext.host.copied") if copy_text and ok else ""))
        replacement = result.get("dialog")
        if isinstance(replacement, dict):
            self.apply_dialog_spec(replacement)
        if msg:
            self._notice_lbl.setText(msg)
            self._notice_lbl.show()
            self._scroll.verticalScrollBar().setValue(0)
            if result.get("close_dialog") or result.get("navigate_page") or copy_text:
                self.copy_feedback.emit(msg, tone)
        if isinstance(replacement, dict):
            return

        if result.get("navigate_page"):
            target = str(result["navigate_page"])
            self.accept()
            self.navigate_requested.emit(target)
            return

        if ok and result.get("close_dialog"):
            self.accept()


def invoke_extension_action(
    requests: ExtensionRequests,
    manager: Any,
    spec: Any,
    action_id: str,
    payload: dict[str, Any],
    confirmed: bool,
    *,
    context: dict[str, Any],
    timeout: float,
    status: Callable[[str, str], None],
    navigate: Callable[[str], None],
    refresh: Callable[[], None],
    reset_form: Callable[[], None] | None = None,
) -> None:
    """Only the already-authorized manager dispatch runs off the GUI thread."""
    locale, mode = i18n.language, theme.manager().resolved
    ext_id, page_id = spec.extension_id, spec.page_id or spec.id

    def invoke(aid: str, data: dict[str, Any], approved: bool) -> dict[str, Any]:
        for key in ("workspace_id","root_path"):
            if key in context and key in data and context[key]!=data[key]:
                raise ValueError(tr("ext.host.unavailable_desc"))
        return manager.invoke_ui_action(
            ext_id, page_id, aid, {**context, **data}, locale=locale,
            theme_mode=mode, confirmed=approved, timeout_seconds=timeout,
        )

    def complete(result: dict[str, Any], error: str) -> None:
        if error:
            status(tr("ext.host.action_err", reason=error), "err")
            return
        if reset_form is not None and result.get("ok", True) and result.get("clear_drafts"):
            reset_form()
        if result.get("copy_text"):
            copy_text_to_clipboard(str(result["copy_text"]))
        if result.get("message"):
            status(str(result["message"]), str(result.get("tone") or ("ok" if result.get("ok", True) else "err")))
        if result.get("navigate_page"):
            navigate(str(result["navigate_page"]))
            return
        if isinstance(result.get("dialog"), dict):
            dlg = ExtensionDeclarativeDialog(result["dialog"], action_invoker=invoke, parent=requests.owner)
            requests.dialog = dlg
            dlg.navigate_requested.connect(navigate)
            dlg.copy_feedback.connect(status)
            dlg.exec()
            if requests.dialog is not dlg:
                return
            requests.dialog = None
        refresh()

    requests.submit(partial(invoke, action_id, dict(payload), confirmed), complete, action=True)


class EmbeddedExtensionPane(ExtensionUiRenderer):
    """Shared visible-only SDK mount for Settings, Tasks and Workspaces."""

    navigate_requested = pyqtSignal(str)

    def __init__(
        self, manager: Any, spec: Any, *, parent: QWidget, summary: bool = False, timeout: float = 15.0
    ) -> None:
        super().__init__(extension_name=spec.extension_name, parent=parent)
        self._manager = manager
        self._spec = spec
        self._summary = summary
        self._timeout = timeout
        self._requests = ExtensionRequests(self)
        self._params: dict[str, Any] | None = None
        self._tree: dict[str, Any] | None = None
        self.action_triggered.connect(self._act)

    def shutdown(self) -> None:
        self._requests.invalidate(close=True)

    def showEvent(self, event: QShowEvent | None) -> None:  # noqa: N802
        super().showEvent(event)
        self._tree = None
        self.refresh()

    def set_source(self, manager: Any, spec: Any) -> None:
        if manager is not self._manager or spec != self._spec:
            self._manager, self._spec = manager, spec
            self._reset_source()
        self.refresh()

    def set_workspace(self, params: dict[str, Any]) -> None:
        if self._params != params:
            self._params = dict(params)
            self._reset_source()
        self.refresh()

    def _reset_source(self) -> None:
        self._requests.invalidate()
        self._reset_form()

    def _reset_form(self) -> None:
        # A cleared draft changes the displayed form even if the SDK tree is identical.
        self._tree = None
        self.clear_drafts()

    def refresh(self) -> None:
        if not self.isVisible() or self._requests.busy:
            return
        spec, manager, params = self._spec, self._manager, self._params
        locale, mode = i18n.language, theme.manager().resolved
        if self._summary:
            fetch = partial(manager.describe_extension_status, spec.extension_id, locale=locale, theme_mode=mode)
        else:
            fetch = partial(
                manager.render_ui_page, spec.extension_id, spec.page_id or spec.id,
                locale=locale, theme_mode=mode, params=params, timeout_seconds=6.0,
            )
        if self._tree is None:
            self.render_tree({"children": [{"type": "loading"}]}, preserve_drafts=True)
        self._requests.submit(fetch, partial(self._rendered, locale, mode))

    def _rendered(self, locale: str, mode: str, tree: dict[str, Any], error: str) -> None:
        if (locale, mode) != (i18n.language, theme.manager().resolved):
            self.refresh()
            return
        if error:
            self._tree = None
            self.render_tree(
                {"children": [{"type": "error", "title": tr("ext.host.unavailable_title")}]},
                preserve_drafts=True,
            )
            retry = QPushButton(tr("ext.host.refresh"), self)
            retry.clicked.connect(self.refresh)
            self._root_layout.insertWidget(1, retry)
            return
        if tree == self._tree:
            return
        self._tree = tree
        if self._summary:
            mode = str(tree.get("mode") or "")
            text = str(tree.get("summary") or self._spec.description or "")
            self.clear()
            self._root_layout.addWidget(_plain_label(f"{text} ({mode})" if mode else text, "ServiceDetail"))
        else:
            self.render_tree(tree, extension_name=self._spec.extension_name, preserve_drafts=True)

    def _act(self, action_id: str, payload: dict[str, Any], confirmed: bool) -> None:
        context = {k: v for k, v in (self._params or {}).items() if k != "language"}
        invoke_extension_action(
            self._requests, self._manager, self._spec, action_id, payload, confirmed, context=context,
            timeout=self._timeout, status=self.copy_feedback.emit,
            navigate=self.navigate_requested.emit, refresh=self.refresh, reset_form=self._reset_form,
        )
