"""Shared responsive page scaffold (20px content padding, 16px section rhythm)."""
from __future__ import annotations

from PyQt6.QtCore import Qt
from PyQt6.QtGui import QBrush, QColor, QGradient, QLinearGradient, QPainter, QPaintEvent, QResizeEvent
from PyQt6.QtWidgets import QFrame, QHBoxLayout, QLabel, QScrollArea, QVBoxLayout, QWidget

from app.ui import theme


class WorkspaceCanvas(QWidget):
    """Paint one window-space backdrop; scrollable children only reveal it."""

    def __init__(self) -> None:
        super().__init__()
        self.setObjectName("WorkspaceCanvas")
        self.setAttribute(Qt.WidgetAttribute.WA_OpaquePaintEvent)
        self._stops: tuple[str, str, str] | None = None
        self._brush = QBrush()

    def paintEvent(self, event: QPaintEvent | None) -> None:  # noqa: N802
        stops = theme.manager().tokens.workspace_stops
        if stops != self._stops:
            if stops[0] == stops[1] == stops[2]:
                self._brush = QBrush(QColor(stops[0]))
            else:
                gradient = QLinearGradient(0.0, 0.0, 1.0, 1.0)
                gradient.setCoordinateMode(QGradient.CoordinateMode.ObjectBoundingMode)
                for at, color in zip((0.0, 0.55, 1.0), stops, strict=True):
                    gradient.setColorAt(at, QColor(color))
                self._brush = QBrush(gradient)
            self._stops = stops
        painter = QPainter(self)
        # The paint-event clip limits work; the full rect anchors the colours even on a partial repaint.
        painter.fillRect(self.rect(), self._brush)
        painter.end()


class PageScaffold(QWidget):
    MAX_WIDTH = 16777215

    def __init__(self, *, scroll: bool = True, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("Canvas")
        self.setProperty("workspaceBackdrop", True)

        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.setSpacing(0)

        column = QWidget()
        column.setMaximumWidth(self.MAX_WIDTH)
        self.content = QVBoxLayout(column)
        self._reference_content = self.content
        self.content.setContentsMargins(0, 20, 0, 24)
        self.content.setSpacing(18)

        header = QHBoxLayout()
        header.setSpacing(12)
        title_box = QVBoxLayout()
        title_box.setSpacing(3)
        self.title_label = QLabel("")
        self.title_label.setObjectName("PageTitle")
        self.title_label.setWordWrap(True)
        self.lead_label = QLabel("")
        self.lead_label.setObjectName("PageLead")
        self.lead_label.setWordWrap(True)
        title_box.addWidget(self.title_label)
        title_box.addWidget(self.lead_label)
        header.addLayout(title_box, 1)

        self.header_actions = QHBoxLayout()
        self.header_actions.setSpacing(8)
        header.addLayout(self.header_actions)
        header_surface = QWidget()
        self._reference_header = header_surface
        self._reference_header_layout = header
        header_surface.setObjectName("ReferencePageHeader")
        header_surface.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)
        header_surface.setLayout(header)
        header_surface.setMinimumHeight(85)
        header.setContentsMargins(24, 17, 24, 16)
        outer.addWidget(header_surface)

        canvas = QWidget()
        canvas.setObjectName("Canvas")
        canvas.setProperty("workspaceBackdrop", True)
        row = QHBoxLayout(canvas)
        self.canvas_layout = row
        row.setContentsMargins(24, 0, 24, 0)
        row.addWidget(column, 1)

        self._reference_scroll: QScrollArea | None = None
        if scroll:
            area = QScrollArea()
            self._reference_scroll = area
            area.setObjectName("Page")
            area.setProperty("workspaceBackdrop", True)
            area.setWidgetResizable(True)
            area.setFrameShape(QFrame.Shape.NoFrame)
            area.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
            area.setWidget(canvas)
            # setWidget enables an opaque auto-fill. Nothing here should restamp a local gradient.
            area.viewport().setAutoFillBackground(False)
            canvas.setAutoFillBackground(False)
            area.verticalScrollBar().rangeChanged.connect(lambda _lo, _hi: self._sync_canvas_margin())
            outer.addWidget(area)
        else:
            outer.addWidget(canvas, 1)

    def resizeEvent(self, event: QResizeEvent | None) -> None:  # noqa: N802
        super().resizeEvent(event)
        compact = self.window().width() <= 1000
        self._reference_header.setMinimumHeight(72 if compact else 85)
        self._reference_header_layout.setContentsMargins(*( (16, 12, 16, 12) if compact else (24, 17, 24, 16)))
        self._sync_canvas_margin()
        self._reference_content.setContentsMargins(0, 14 if compact else 20, 0, 18 if compact else 24)

    def _sync_canvas_margin(self) -> None:
        margin = 16 if self.window().width() <= 1000 else 24
        scrollbar = self._reference_scroll.verticalScrollBar() if self._reference_scroll is not None else None
        reserve = scrollbar.sizeHint().width() if scrollbar is not None and scrollbar.maximum() > 0 else 0
        self.canvas_layout.setContentsMargins(margin, 0, max(0, margin - reserve), 0)

    def set_header(self, title: str, lead: str) -> None:
        self.title_label.setText(title)
        self.lead_label.setText(lead)
        self.title_label.setVisible(bool(title))
        self.lead_label.setVisible(bool(lead))

    def retranslate(self) -> None:
        pass

    def apply_theme(self) -> None:
        pass
