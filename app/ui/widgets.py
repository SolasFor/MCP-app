"""Core status, navigation, and log-view widgets (Minimalist Desktop UI)."""
from __future__ import annotations

import re
from datetime import datetime
from html import escape
from typing import Callable

from PyQt6.QtCore import QEvent, QPointF, QRectF, QSize, Qt, QTimer, pyqtSignal
from PyQt6.QtGui import QColor, QPainter, QPaintEvent, QTextOption
from PyQt6.QtWidgets import QHBoxLayout, QLabel, QPlainTextEdit, QPushButton, QSizePolicy, QStyle, QStyleOptionButton, QVBoxLayout, QWidget

from app.core.logging_manager import parse_log_line
from app.core.session_log_filter import SessionAuthNoiseFilter, split_legacy_prefix
from app.ui import icons, theme
from app.ui.i18n import tr

_ERR_RE = re.compile(r"✖|\bERR\b|\bERROR\b|Traceback|\bCRITICAL\b", re.IGNORECASE)
_WARN_RE = re.compile(r"⚠|\bWRN\b|\bWARN(?:ING)?\b", re.IGNORECASE)


def repolish(widget: QWidget) -> None:
    """Re-apply Qt stylesheet after dynamic property changes."""
    style = widget.style()
    if style is not None:
        style.unpolish(widget)
        style.polish(widget)
    widget.update()


class StatusDot(QWidget):
    """Static crisp status indicator dot (zero idle pulsing animation)."""

    def __init__(self, diameter: int = 8, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._diameter = diameter
        self._color = QColor(theme.IDLE)
        self._pending = False
        self.setFixedSize(diameter + 6, diameter + 6)

    def set_state(self, color: str, pending: bool = False) -> None:
        self._color = QColor(color)
        self._pending = pending
        self.update()

    def paintEvent(self, _event) -> None:  # noqa: ANN001
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        painter.setPen(Qt.PenStyle.NoPen)
        center = QPointF(self.width() / 2, self.height() / 2)
        radius = self._diameter / 2
        painter.setBrush(self._color)
        painter.drawEllipse(center, radius, radius)
        painter.end()


class StatusRow(QWidget):
    """Compact component status row: title (+ optional subtitle) on left, dot + status label on right."""

    def __init__(self, name: str, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setMinimumHeight(34)
        row = QHBoxLayout(self)
        row.setContentsMargins(0, 6, 0, 6)
        row.setSpacing(10)

        left = QVBoxLayout()
        left.setContentsMargins(0, 0, 0, 0)
        left.setSpacing(1)
        self._title = QLabel(name)
        self._title.setObjectName("ServiceName")
        self._title.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Preferred)
        left.addWidget(self._title)
        self._subtitle = QLabel("")
        self._subtitle.setObjectName("Caption")
        self._subtitle.setWordWrap(True)
        self._subtitle.hide()
        left.addWidget(self._subtitle)
        row.addLayout(left, 1)

        self._detail = QLabel("")
        self._detail.setObjectName("ServiceDetail")
        self._detail.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        self._detail.hide()
        row.addWidget(self._detail, 0)

        right = QHBoxLayout()
        right.setContentsMargins(0, 0, 0, 0)
        right.setSpacing(6)
        self._dot = StatusDot(diameter=8)
        right.addWidget(self._dot, 0, Qt.AlignmentFlag.AlignVCenter)
        self._state = QLabel("")
        self._state.setObjectName("ServiceState")
        right.addWidget(self._state, 0, Qt.AlignmentFlag.AlignVCenter)
        row.addLayout(right, 0)

    def set_title(self, text: str) -> None:
        self._title.setText(text)

    def set_subtitle(self, text: str) -> None:
        clean = str(text or "").strip()
        self._subtitle.setText(clean)
        self._subtitle.setVisible(bool(clean))

    def subtitle_text(self) -> str:
        return self._subtitle.text()

    def set_state(self, text: str, color: str, pending: bool = False) -> None:
        self._dot.set_state(color, pending)
        self._state.setText(text)
        # Keep running/stopped text crisp neutral; only warn/error tint the label
        if color in (theme.WARN, theme.ERR):
            self._state.setStyleSheet(f"color: {color};")
        elif color == theme.IDLE:
            self._state.setStyleSheet(f"color: {theme.TEXT_MUTED};")
        else:
            self._state.setStyleSheet("")

    def set_detail(self, text: str, *, show_inline: bool = False) -> None:
        self._detail.setText(text)
        self._detail.setVisible(show_inline and bool(text))
        if text:
            self.setToolTip(text)


class NavButton(QPushButton):
    """Sidebar navigation item with 16px vector icon, collapsible label, and optional badge."""

    def __init__(
        self,
        text: str,
        icon_name: str = "home",
        tag_text: str = "",
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(text, parent)
        self._full_text = text
        self._icon_name = icon_name
        self._tag_text = tag_text
        self._collapsed = False
        self._badge_count = 0
        self._activity_state = "none"

        self.setObjectName("Nav")
        self.setCheckable(True)
        self.setAutoExclusive(True)
        self.setFixedHeight(34)
        self.setIconSize(QSize(17, 17))
        self.setAccessibleName(text)
        self.setToolTip(text)

        self._badge = QLabel(self)
        self._badge.setObjectName("Badge")
        self._badge.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents)
        self._badge.hide()

        self._activity_dot = StatusDot(diameter=6, parent=self)
        self._activity_dot.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents)
        self._activity_dot.hide()

        self._tag = QLabel(tag_text, self)
        self._tag.setObjectName("Pill")
        self._tag.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents)
        if not tag_text:
            self._tag.hide()

        self.toggled.connect(lambda _checked: self.refresh_theme())
        self.refresh_theme()

    def set_label(self, text: str) -> None:
        if self.toolTip() == self._full_text:
            self.setToolTip(text)
        self._full_text = text
        self.setAccessibleName(text)
        self._sync_label()

    def set_icon_name(self, icon_name: str) -> None:
        if icon_name and icon_name != self._icon_name:
            self._icon_name = icon_name
            self.refresh_theme()

    def set_activity(self, state: str = "none", count: int = 0) -> None:
        norm = state if state in ("none", "active", "attention", "error") else "none"
        safe_count = max(0, min(99, int(count))) if norm != "none" else 0
        self._activity_state = norm
        if safe_count > 0:
            self._activity_dot.hide()
            self.set_badge(safe_count)
            return
        self.set_badge(0)
        if norm == "none":
            self._activity_dot.hide()
            return
        color = {
            "active": theme.ACCENT,
            "attention": theme.WARN,
            "error": theme.ERR,
        }.get(norm, theme.ACCENT)
        self._activity_dot.set_state(color, pending=False)
        self._activity_dot.show()
        self._place_decorations()

    def set_collapsed(self, collapsed: bool) -> None:
        self._collapsed = collapsed
        self.setProperty("collapsed", collapsed)
        self._tag.setVisible(bool(self._tag_text) and not collapsed)
        repolish(self)
        self._sync_height()
        self._place_decorations()

    def set_badge(self, count: int) -> None:
        self._badge_count = count
        self._badge.setVisible(count > 0)
        if count:
            self._badge.setText(str(count) if count < 100 else "99+")
            self._badge.adjustSize()
        self._place_decorations()

    def refresh_theme(self) -> None:
        color = theme.manager().tokens.selection_text if self.isChecked() else theme.TEXT_MUTED
        self.setIcon(icons.vector_icon(self._icon_name, color, 17))
        if self._activity_state != "none" and self._badge_count == 0:
            dot_color = {
                "active": theme.ACCENT,
                "attention": theme.WARN,
                "error": theme.ERR,
            }.get(self._activity_state, theme.ACCENT)
            self._activity_dot.set_state(dot_color, pending=False)
        desired_qss = (
            "QPushButton#Nav { padding-right: 54px; }"
            if (self._tag_text and not self._collapsed)
            else ""
        )
        if self.styleSheet() != desired_qss:
            self.setStyleSheet(desired_qss)
        self._sync_height()
        self._sync_label()

    def paintEvent(self, event: QPaintEvent | None) -> None:  # noqa: N802
        super().paintEvent(event)
        tokens = theme.manager().tokens
        if not self.isChecked() or not self.isEnabled() or tokens.forced_colors:
            return
        # Keep the selection cue inside (and distinct from) the keyboard focus ring.
        marker = QRectF(4.0, (self.height() - 16.0) / 2, 3.0, 16.0)
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(theme.island_edge_brush(marker.topLeft(), marker.bottomLeft()))
        painter.drawRoundedRect(marker, 1.5, 1.5)
        painter.end()

    def _sync_height(self) -> None:
        height = max(34, self.fontMetrics().height() + 12)
        if self.minimumHeight() != height or self.maximumHeight() != height:
            self.setFixedHeight(height)

    def _sync_label(self) -> None:
        if self._collapsed:
            shown = ""
        else:
            option = QStyleOptionButton()
            self.initStyleOption(option)
            content = self.style().subElementRect(QStyle.SubElement.SE_PushButtonContents, option, self)
            trailing = max(
                (badge.sizeHint().width() + 12 for badge in (self._badge, self._activity_dot) if not badge.isHidden()),
                default=0,
            )
            width = max(0, content.width() - self.iconSize().width() - 8 - trailing)
            shown = self.fontMetrics().elidedText(self._full_text, Qt.TextElideMode.ElideRight, width)
        if self.text() != shown:
            self.setText(shown)

    def changeEvent(self, event: QEvent | None) -> None:  # noqa: N802
        super().changeEvent(event)
        if event is not None and hasattr(self, "_tag") and event.type() in (QEvent.Type.FontChange, QEvent.Type.StyleChange):
            self._sync_height()
            self._sync_label()

    def showEvent(self, event) -> None:  # noqa: ANN001
        super().showEvent(event)
        self._place_decorations()

    def resizeEvent(self, event) -> None:  # noqa: ANN001
        super().resizeEvent(event)
        self._place_decorations()

    def _place_decorations(self) -> None:
        self._sync_label()
        if not self._badge.isHidden():
            self._badge.adjustSize()
            hint = self._badge.sizeHint()
            x = max(2, self.width() - hint.width() - (4 if self._collapsed else 8))
            y = 3 if self._collapsed else (self.height() - hint.height()) // 2
            self._badge.setGeometry(x, y, hint.width(), hint.height())
        if not self._activity_dot.isHidden():
            dw, dh = self._activity_dot.width(), self._activity_dot.height()
            x = max(2, self.width() - dw - (3 if self._collapsed else 8))
            y = 4 if self._collapsed else (self.height() - dh) // 2
            self._activity_dot.setGeometry(x, y, dw, dh)
        if not self._tag.isHidden():
            self._tag.adjustSize()
            hint = self._tag.sizeHint()
            self._tag.setGeometry(
                max(2, self.width() - hint.width() - 8),
                (self.height() - hint.height()) // 2,
                hint.width(),
                hint.height(),
            )


class LogView(QPlainTextEdit):
    """Buffered, filterable, theme-aware log viewer with secret redaction."""

    error_logged = pyqtSignal()
    counts_changed = pyqtSignal(int, int)

    MAX_LINES = 5000
    FLUSH_MS = 80
    MAX_BATCH = 400

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("Log")
        self.setReadOnly(True)
        self.setUndoRedoEnabled(False)
        self.setMaximumBlockCount(self.MAX_LINES)
        self.setLineWrapMode(QPlainTextEdit.LineWrapMode.WidgetWidth)
        self.setWordWrapMode(QTextOption.WrapMode.WrapAtWordBoundaryOrAnywhere)
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Expanding)
        self.setPlaceholderText(tr("logs.placeholder"))

        self._records: list[tuple[str, str, str, str]] = []
        self._pending: list[tuple[str, str, str, str]] = []
        self._redact: Callable[[str], str] | None = None
        self._source_filter = "all"
        self._level_filter = "ALL"
        self._query = ""
        self._auto_scroll = True
        self._auth_noise = SessionAuthNoiseFilter()

        self._timer = QTimer(self)
        self._timer.setSingleShot(True)
        self._timer.setInterval(self.FLUSH_MS)
        self._timer.timeout.connect(self._flush)

    def set_redactor(self, redact: Callable[[str], str]) -> None:
        self._redact = redact

    def set_auto_scroll(self, enabled: bool) -> None:
        self._auto_scroll = enabled

    def set_filters(
        self,
        *,
        source: str | None = None,
        level: str | None = None,
        query: str | None = None,
    ) -> None:
        if source is not None:
            norm = (source or "all").strip().lower()
            self._source_filter = "backend" if norm == "server" else norm
        if level is not None:
            self._level_filter = (level or "ALL").strip()
        if query is not None:
            self._query = query.strip().lower()
        self.re_render()

    @staticmethod
    def _infer_level(line: str, explicit: str | None = None) -> str:
        if explicit and explicit.upper() in ("DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"):
            return explicit.upper()
        if line.startswith("ℹ "):
            return "INFO"
        if line.startswith("⚠ ") and "✖" not in line:
            return "WARNING"
        if "[CRITICAL]" in line or "CRITICAL" in line:
            return "CRITICAL"
        if _ERR_RE.search(line):
            return "ERROR"
        if _WARN_RE.search(line):
            return "WARNING"
        if "[DEBUG]" in line or " DEBUG " in line:
            return "DEBUG"
        return "INFO"

    def append_line(self, source: str, line: str, *, level: str | None = None, stamp: str | None = None) -> None:
        if self._redact is not None:
            line = self._redact(line)
        norm_source = "backend" if source == "server" else source
        if norm_source == "backend":
            parsed = parse_log_line(line, fallback_component=norm_source)
            if parsed.get("pid"):
                norm_source = parsed["component"]
                level = level or parsed["level"]
                timestamp = parsed.get("timestamp", "")
                if len(timestamp) >= 19:
                    stamp = stamp or timestamp[11:19]
                line = parsed["message"]
            else:
                legacy = split_legacy_prefix(line)
                if legacy is not None:
                    legacy_stamp, legacy_level, line = legacy
                    stamp = stamp or legacy_stamp
                    level = level or legacy_level
        lvl = self._infer_level(line, level)
        if source in ("backend", "server"):
            show, lvl = self._auth_noise.decide(line, lvl)
            if not show:
                return
        record = (stamp or datetime.now().strftime("%H:%M:%S"), norm_source, lvl, line)
        self._records.append(record)
        if len(self._records) > self.MAX_LINES:
            del self._records[: len(self._records) - self.MAX_LINES]
        self._pending.append(record)
        if lvl in ("ERROR", "CRITICAL"):
            self.error_logged.emit()
        if not self._timer.isActive():
            self._timer.start()

    def load_records(self, items: list[dict[str, str]], *, prepend: bool = False) -> None:
        converted: list[tuple[str, str, str, str]] = []
        for item in items:
            raw_msg = str(item.get("raw") or item.get("message") or "")
            if self._redact is not None:
                raw_msg = self._redact(raw_msg)
            src = str(item.get("component") or "app")
            if src == "server":
                src = "backend"
            ts = str(item.get("timestamp") or "")
            stamp = ts[11:19] if len(ts) >= 19 else (ts[:8] or datetime.now().strftime("%H:%M:%S"))
            lvl = self._infer_level(raw_msg, item.get("level"))
            converted.append((stamp, src, lvl, raw_msg))
        self._pending.clear()
        if prepend:
            self._records = (converted + self._records)[-self.MAX_LINES :]
        else:
            self._records = converted[-self.MAX_LINES :]
        self.re_render()

    def plain_text(self) -> str:
        return self.toPlainText().replace("\u00a0", " ")

    def clear_log(self) -> None:
        self._auth_noise.clear()
        self._pending.clear()
        self._records.clear()
        self.clear()
        self.counts_changed.emit(0, 0)

    def error_count(self) -> int:
        return sum(1 for _st, _sr, lvl, _ln in self._records if lvl in ("ERROR", "CRITICAL"))

    def visible_records(self) -> list[tuple[str, str, str, str]]:
        """Filtered, already-redacted records for the structured viewer."""
        return [record for record in self._records if self._matches(record)]

    def records_count(self) -> tuple[int, int]:
        shown = sum(1 for r in self._records if self._matches(r))
        return shown, len(self._records)

    def flush_now(self) -> None:
        if self._pending:
            self._flush()

    def re_render(self) -> None:
        self._pending.clear()
        self.setPlaceholderText(tr("logs.placeholder"))
        bar = self.verticalScrollBar()
        old_scroll = bar.value()
        at_bottom = old_scroll >= bar.maximum() - 4
        self.clear()
        matched = [r for r in self._records if self._matches(r)]
        if matched:
            self.appendHtml("<br>".join(self._format(*r) for r in matched))
            if self._auto_scroll and at_bottom:
                bar.setValue(bar.maximum())
            else:
                bar.setValue(min(old_scroll, bar.maximum()))
        self.counts_changed.emit(len(matched), len(self._records))

    def _matches(self, record: tuple[str, str, str, str]) -> bool:
        _stamp, source, lvl, line = record
        if self._source_filter != "all":
            if self._source_filter == "errors":
                if lvl not in ("ERROR", "CRITICAL") and source != "errors":
                    return False
            elif source != self._source_filter:
                return False
        lf = self._level_filter.upper()
        if lf == "ERR":
            if lvl not in ("ERROR", "CRITICAL"):
                return False
        elif lf == "WARN":
            if lvl not in ("WARNING", "ERROR", "CRITICAL"):
                return False
        elif lf in ("DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"):
            if lvl != lf:
                return False
        if self._query and self._query not in line.lower() and self._query not in source.lower():
            return False
        return True

    def _flush(self) -> None:
        batch = self._pending[: self.MAX_BATCH]
        del self._pending[: self.MAX_BATCH]
        bar = self.verticalScrollBar()
        old_scroll = bar.value()
        at_bottom = old_scroll >= bar.maximum() - 4
        filtered = [r for r in batch if self._matches(r)]
        if filtered:
            self.appendHtml("<br>".join(self._format(*r) for r in filtered))
        if self._auto_scroll and at_bottom:
            bar.setValue(bar.maximum())
        else:
            bar.setValue(min(old_scroll, bar.maximum()))
        shown, total = self.records_count()
        self.counts_changed.emit(shown, total)
        if self._pending:
            self._timer.start()

    @staticmethod
    def _format(stamp: str, source: str, level: str, line: str) -> str:
        label, label_color = theme.LOG_SOURCES.get(source, (source, theme.TEXT_MUTED))
        if level in ("ERROR", "CRITICAL"):
            color = theme.ERR
        elif level == "WARNING":
            color = theme.WARN
        elif level == "DEBUG":
            color = theme.TEXT_FAINT
        elif line.startswith("✔"):
            color = theme.OK
        else:
            color = theme.TEXT_MUTED
        pad = "&nbsp;" * max(1, 9 - len(label))
        lvl_tag = (
            f'<span style="color:{color}; font-weight:600">{escape(level[:4]):4s}</span>&nbsp;'
            if level in ("ERROR", "CRITICAL", "WARNING")
            else ""
        )
        return (
            f'<span style="color:{theme.TEXT_FAINT}">{escape(stamp)}</span>&nbsp;&nbsp;'
            f'<span style="color:{label_color}; font-weight:600">{escape(label)}</span>{pad}'
            f'{lvl_tag}'
            f'<span style="color:{color}">{escape(line)}</span>'
        )
