"""Centralized non-blocking toast notifications and silent desktop popup banners."""
from __future__ import annotations

from html import escape
from typing import Callable

from PyQt6.QtCore import QRect, QRectF, QTimer, Qt, pyqtSignal
from PyQt6.QtGui import QColor, QGuiApplication, QPainter, QPainterPath, QScreen, QTextLayout, QTextOption
from PyQt6.QtWidgets import (
    QApplication,
    QFrame,
    QHBoxLayout,
    QLayout,
    QLabel,
    QPushButton,
    QSizePolicy,
    QVBoxLayout,
    QWidget,
)

from app.core.redaction import SecretRedactor
from app.ui import icons, theme
from app.ui.i18n import tr
from app.ui.widgets import repolish

MAX_VISIBLE_TOASTS = 3

TOAST_SUCCESS = "success"
TOAST_INFO = "info"
TOAST_WARNING = "warning"
TOAST_ERROR = "error"
TOAST_PROGRESS = "progress"

_VARIANT_ALIASES: dict[str, str] = {
    "ok": TOAST_SUCCESS,
    "success": TOAST_SUCCESS,
    "info": TOAST_INFO,
    "warn": TOAST_WARNING,
    "warning": TOAST_WARNING,
    "err": TOAST_ERROR,
    "error": TOAST_ERROR,
    "progress": TOAST_PROGRESS,
}

_DEFAULT_TIMEOUTS_MS: dict[str, int] = {
    TOAST_SUCCESS: 3400,
    TOAST_INFO: 3600,
    TOAST_WARNING: 5000,
    TOAST_ERROR: 6500,
    TOAST_PROGRESS: 0,
}

_SHARED_REDACTOR = SecretRedactor()


def normalize_toast_variant(variant: str) -> str:
    """Normalize legacy ('ok', 'warn', 'err') and canonical toast variants."""
    key = (variant or "").strip().lower()
    return _VARIANT_ALIASES.get(key, TOAST_INFO)


def _variant_visuals(variant: str) -> tuple[str, str]:
    norm = normalize_toast_variant(variant)
    if norm == TOAST_SUCCESS:
        return ("check_circle", theme.OK)
    if norm == TOAST_WARNING:
        return ("warning", theme.WARN)
    if norm == TOAST_ERROR:
        return ("shield_alert", theme.ERR)
    if norm == TOAST_PROGRESS:
        return ("refresh", theme.ACCENT)
    return ("info", theme.ACCENT)


def _sanitize_text(
    raw: str,
    *,
    max_len: int,
    redactor: SecretRedactor | Callable[[str], str] | None = None,
) -> str:
    src = str(raw or "")
    target = redactor or _SHARED_REDACTOR
    if callable(target) and not hasattr(target, "redact_text"):
        text = str(target(src))
    else:
        text = target.redact_text(src)  # type: ignore[union-attr]
    # Collapse noisy multi-line stack traces or error dumps into compact readable text.
    lines = [ln.strip() for ln in text.replace("\r\n", "\n").splitlines() if ln.strip()]
    compact = " ".join(lines) if lines else ""
    if len(compact) > max_len:
        compact = compact[: max_len - 1].rstrip() + "…"
    return compact


def _split_title_description(
    message: str,
    variant: str,
    *,
    title: str = "",
    description: str = "",
    redactor: SecretRedactor | Callable[[str], str] | None = None,
) -> tuple[str, str]:
    norm = normalize_toast_variant(variant)
    clean_title = _sanitize_text(title, max_len=90, redactor=redactor)
    clean_desc = _sanitize_text(description, max_len=240, redactor=redactor)
    if clean_title or clean_desc:
        if not clean_title:
            clean_title = tr(f"toast.title.{norm}")
        return clean_title, clean_desc

    target = redactor or _SHARED_REDACTOR
    raw_msg = str(message or "")
    redacted = (
        str(target(raw_msg)).strip()
        if callable(target) and not hasattr(target, "redact_text")
        else target.redact_text(raw_msg).strip()  # type: ignore[union-attr]
    )
    lines = [ln.strip() for ln in redacted.replace("\r\n", "\n").splitlines() if ln.strip()]
    if not lines:
        return "", ""
    if len(lines) >= 2:
        first = _sanitize_text(lines[0], max_len=84, redactor=redactor)
        rest = _sanitize_text(" ".join(lines[1:]), max_len=240, redactor=redactor)
        return first, rest

    single = lines[0]
    if len(single) <= 68:
        return _sanitize_text(single, max_len=68, redactor=redactor), ""
    return tr(f"toast.title.{norm}"), _sanitize_text(single, max_len=240, redactor=redactor)


def _fit_label(label: QLabel, text: str, width: int, limit: int) -> None:
    """Break long identifiers too. Qt indexes UTF-16, not Python code points."""
    options = QTextOption()
    options.setWrapMode(QTextOption.WrapMode.WrapAtWordBoundaryOrAnywhere)
    layout = QTextLayout(text, label.font(), label)
    layout.setTextOption(options)
    raw = text.encode("utf-16-le", errors="replace")
    lines = []
    clipped = False
    layout.beginLayout()
    for index in range(limit):
        line = layout.createLine()
        if not line.isValid():
            break
        line.setLineWidth(width)
        start = line.textStart() * 2
        end = start + line.textLength() * 2
        if index == limit - 1 and end < len(raw):
            tail = raw[start:].decode("utf-16-le")
            lines.append(label.fontMetrics().elidedText(tail, Qt.TextElideMode.ElideRight, width))
            clipped = True
        else:
            lines.append(raw[start:end].decode("utf-16-le").rstrip())
    layout.endLayout()
    label.setText("\n".join(lines))
    label.setAccessibleName(text)
    label.setToolTip(f"<qt>{escape(text)}</qt>" if clipped else "")


class _ToastButton(QPushButton):
    """Do not rearm a cancelled press when the pointer moves over replacement content."""

    _cancelled = False

    def cancel_press(self) -> None:
        self._cancelled = True
        self.setDown(False)

    def mousePressEvent(self, event) -> None:  # noqa: N802, ANN001
        self._cancelled = False
        super().mousePressEvent(event)

    def mouseMoveEvent(self, event) -> None:  # noqa: N802, ANN001
        if not self._cancelled:
            super().mouseMoveEvent(event)


class _ToastItem(QFrame):
    """Single compact neutral-surface notification card with timer/progress indicator."""

    def __init__(
        self,
        *,
        toast_id: str,
        title: str,
        description: str,
        variant: str,
        timeout_ms: int,
        progress: int | None,
        action_label: str,
        on_action: Callable[[], None] | None,
        on_close: Callable[["_ToastItem"], None],
        on_expire: Callable[["_ToastItem"], None],
        parent: QWidget | None,
    ) -> None:
        super().__init__(parent)
        self.toast_id = toast_id
        self.variant = normalize_toast_variant(variant)
        self.title_text = title
        self.desc_text = description
        self.progress: int | None = progress
        self.closing = False
        self._hovered = False
        self._revision = 0
        self._on_close = on_close
        self._on_expire = on_expire
        self._on_action = on_action
        self._action_label_raw = action_label

        self._total_ms = max(0, int(timeout_ms))
        self._remaining_ms = self._total_ms
        self._pulse_pos = 0.0
        self._pulse_dir = 1.0

        self.setObjectName("Toast")
        self.setProperty("variant", self.variant)
        self.setFocusPolicy(Qt.FocusPolicy.NoFocus)
        self.setAttribute(Qt.WidgetAttribute.WA_ShowWithoutActivating, True)
        self.setSizePolicy(QSizePolicy.Policy.Fixed, QSizePolicy.Policy.Minimum)

        self._row = root = QHBoxLayout(self)
        root.setContentsMargins(11, 9, 9, 10)
        root.setSpacing(9)

        self._icon_lbl = QLabel(self)
        self._icon_lbl.setFixedSize(16, 16)
        self._icon_lbl.setAlignment(Qt.AlignmentFlag.AlignTop | Qt.AlignmentFlag.AlignHCenter)
        root.addWidget(self._icon_lbl, 0, Qt.AlignmentFlag.AlignTop)

        body = QVBoxLayout()
        body.setContentsMargins(0, 0, 0, 0)
        body.setSpacing(2)

        self._title_lbl = QLabel(self)
        self._title_lbl.setObjectName("ToastTitle")
        self._title_lbl.setTextFormat(Qt.TextFormat.PlainText)
        self._title_lbl.setTextInteractionFlags(Qt.TextInteractionFlag.NoTextInteraction)
        self._title_lbl.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Fixed)
        body.addWidget(self._title_lbl)

        self._desc_lbl = QLabel(self)
        self._desc_lbl.setObjectName("ToastDesc")
        self._desc_lbl.setTextFormat(Qt.TextFormat.PlainText)
        self._desc_lbl.setTextInteractionFlags(Qt.TextInteractionFlag.NoTextInteraction)
        self._desc_lbl.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Fixed)
        body.addWidget(self._desc_lbl)

        action_row = QHBoxLayout()
        action_row.setContentsMargins(0, 3, 0, 0)
        action_row.setSpacing(6)
        self._action_btn = _ToastButton(self)
        self._action_btn.setObjectName("ToastActionBtn")
        self._action_btn.setFocusPolicy(Qt.FocusPolicy.NoFocus)
        self._action_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self._action_btn.clicked.connect(self._handle_action_clicked)
        action_row.addWidget(self._action_btn, 0, Qt.AlignmentFlag.AlignLeft)
        action_row.addStretch(1)
        body.addLayout(action_row)
        self._action_row = action_row

        root.addLayout(body, 1)

        self._close_btn = _ToastButton("", self)
        self._close_btn.setObjectName("ToastCloseBtn")
        self._close_btn.setFocusPolicy(Qt.FocusPolicy.NoFocus)
        self._close_btn.setFixedSize(20, 20)
        self._close_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self._close_btn.clicked.connect(self._handle_close_clicked)
        root.addWidget(self._close_btn, 0, Qt.AlignmentFlag.AlignTop)

        self._auto_timer = QTimer(self)
        self._auto_timer.setSingleShot(True)
        self._auto_timer.timeout.connect(self._handle_timeout)

        self._tick_timer = QTimer(self)
        self._tick_timer.setInterval(40)
        self._tick_timer.timeout.connect(self._on_tick)

        self.update_content(
            title=title,
            description=description,
            variant=self.variant,
            timeout_ms=timeout_ms,
            progress=progress,
            action_label=action_label,
            on_action=on_action,
        )

    def measure_card(self, width: int, max_height: int) -> int:
        """Measure polished controls at the final width, before making the frame visible."""
        self.ensurePolished()
        margins = self._row.contentsMargins() + self.contentsMargins()
        available = width - margins.left() - margins.right() - 2 * self._row.spacing()
        body = max(1, available - self._icon_lbl.width() - self._close_btn.width() - 2)
        height = max_height - margins.top() - margins.bottom() - 5
        if not self._action_btn.isHidden():
            action = self._action_btn.fontMetrics().elidedText(
                self._action_label_raw, Qt.TextElideMode.ElideRight, max(1, body - 24),
            )
            self._action_btn.setText(action)
            self._action_btn.setAccessibleName(self._action_label_raw)
            height -= self._action_btn.sizeHint().height() + 4
        line = self._desc_lbl.fontMetrics().lineSpacing()
        title_lines = 1 if self.desc_text and height < 2 * self._title_lbl.fontMetrics().height() + line else 2
        _fit_label(self._title_lbl, self.title_text, body, title_lines)
        if self.desc_text:
            count = max(1, (height - self._title_lbl.sizeHint().height()) // max(1, line))
            _fit_label(self._desc_lbl, self.desc_text, body, count)
        self._row.invalidate()
        self._row.activate()
        return self._row.totalSizeHint().height()

    def _handle_action_clicked(self) -> None:
        revision = self._revision
        cb = self._on_action
        if cb is not None:
            cb()
        if not self.closing and self._revision == revision and self.variant != TOAST_PROGRESS:
            self._on_close(self)

    def _handle_close_clicked(self) -> None:
        if not self.closing:
            self._on_close(self)

    def _handle_timeout(self) -> None:
        self._tick_timer.stop()
        if not self.closing:
            self._on_expire(self)

    def _on_tick(self) -> None:
        if self.closing or self._hovered or not theme.animations_enabled():
            self._tick_timer.stop()
            return
        if self.variant == TOAST_PROGRESS and self.progress is None and self._total_ms <= 0:
            self._pulse_pos += 0.04 * self._pulse_dir
            if self._pulse_pos >= 1.0:
                self._pulse_pos = 1.0
                self._pulse_dir = -1.0
            elif self._pulse_pos <= 0.0:
                self._pulse_pos = 0.0
                self._pulse_dir = 1.0
            self.update()
            return
        if self._total_ms > 0:
            self._remaining_ms = max(0, self._auto_timer.remainingTime())
            self.update()

    @property
    def remaining_ms(self) -> int:
        return self._remaining_ms

    @property
    def is_timer_active(self) -> bool:
        return self._auto_timer.isActive()

    @property
    def is_hovered(self) -> bool:
        return self._hovered

    def update_content(
        self,
        *,
        title: str,
        description: str,
        variant: str,
        timeout_ms: int,
        progress: int | None,
        action_label: str,
        on_action: Callable[[], None] | None,
    ) -> None:
        self._revision += 1
        norm = normalize_toast_variant(variant)
        # A press that began on the old notification must not activate its replacement.
        if (self.variant, self.title_text, self.desc_text) != (norm, title, description):
            self._action_btn.cancel_press()
            self._close_btn.cancel_press()
        elif self._on_action is not on_action or self._action_label_raw != action_label:
            self._action_btn.cancel_press()
        if norm != self.variant:
            self.variant = norm
            self.setProperty("variant", norm)
            repolish(self)

        self.title_text = title
        self.desc_text = description
        self._desc_lbl.setVisible(bool(description))

        if progress is not None:
            self.progress = max(0, min(100, int(progress)))
        else:
            self.progress = None

        self._action_label_raw = action_label
        self._on_action = on_action
        has_action = bool(action_label and on_action is not None)
        self._action_btn.setText(action_label)
        self._action_btn.setVisible(has_action)

        self._total_ms = max(0, int(timeout_ms))
        self._remaining_ms = self._total_ms
        self._auto_timer.stop()
        if not self.closing and not self._hovered and self._total_ms > 0:
            self._auto_timer.start(self._remaining_ms)
        self.apply_theme()

    def _sync_visual_timer(self) -> None:
        """Changing motion settings must never reset the auto-dismiss deadline."""
        indeterminate = self.variant == TOAST_PROGRESS and self.progress is None
        animate = not self.closing and not self._hovered and (self._auto_timer.isActive() or indeterminate)
        if not animate or not theme.animations_enabled():
            self._tick_timer.stop()
        elif not self._tick_timer.isActive():
            self._tick_timer.start()

    def apply_theme(self) -> None:
        icon_name, color = _variant_visuals(self.variant)
        self._icon_lbl.setPixmap(icons.vector_icon(icon_name, color, 16).pixmap(16, 16))
        self._close_btn.setIcon(icons.vector_icon("close", theme.TEXT_MUTED, 11))
        self._close_btn.setToolTip(tr("common.close"))
        self._close_btn.setAccessibleName(tr("common.close"))
        self._accent_color = QColor(color)
        self._sync_visual_timer()
        self.update()

    def start_enter_animation(self) -> None:
        return

    def start_exit_animation(self, on_finished: Callable[["_ToastItem"], None]) -> None:
        if self.closing:
            return
        self.closing = True
        self._auto_timer.stop()
        self._tick_timer.stop()
        on_finished(self)

    def enterEvent(self, event) -> None:  # noqa: N802, ANN001
        self._hovered = True
        if self._auto_timer.isActive():
            rem = self._auto_timer.remainingTime()
            if rem >= 0:
                self._remaining_ms = max(1, rem)
            self._auto_timer.stop()
        self._tick_timer.stop()
        super().enterEvent(event)

    def leaveEvent(self, event) -> None:  # noqa: N802, ANN001
        self._hovered = False
        if not self.closing and self._total_ms > 0 and self._remaining_ms > 0:
            self._auto_timer.start(max(200, self._remaining_ms))
        self._sync_visual_timer()
        super().leaveEvent(event)

    def paintEvent(self, event) -> None:  # noqa: N802, ANN001
        super().paintEvent(event)
        w = self.width()
        h = self.height()
        if w <= 12 or h <= 8:
            return
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        clip = QPainterPath()
        clip.addRoundedRect(QRectF(1.0, 1.0, float(w) - 2.0, float(h) - 2.0), 7.0, 7.0)
        painter.setClipPath(clip)
        bar_h = 2.5
        y = float(h) - bar_h - 0.5
        color = getattr(self, "_accent_color", QColor(theme.ACCENT))
        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(color)
        if self.variant == TOAST_PROGRESS:
            if self.progress is not None:
                frac = max(0.0, min(1.0, float(self.progress) / 100.0))
                painter.drawRect(QRectF(0.0, y, float(w) * frac, bar_h))
            else:
                seg_w = float(w) * 0.34
                x = (float(w) - seg_w) * self._pulse_pos
                painter.drawRect(QRectF(x, y, seg_w, bar_h))
        elif self._total_ms > 0:
            frac = max(0.0, min(1.0, float(self._remaining_ms) / float(self._total_ms)))
            painter.drawRect(QRectF(0.0, y, float(w) * frac, bar_h))
        painter.end()

    def cleanup(self) -> None:
        self.closing = True
        self._auto_timer.stop()
        self._tick_timer.stop()
        self._on_action = None
        self.hide()
        self.deleteLater()


class ToastManager:
    """Positions up to 3 transient toast banners inside a host parent widget."""

    def __init__(
        self,
        host: QWidget,
        timeout_ms: int = 3600,
        *,
        redactor: SecretRedactor | None = None,
    ) -> None:
        self._host = host
        self._default_timeout_ms = max(0, int(timeout_ms))
        self._redactor = redactor or _SHARED_REDACTOR
        self._container = QWidget(host)
        self._container.setObjectName("ToastContainer")
        self._container.setFocusPolicy(Qt.FocusPolicy.NoFocus)
        self._container.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents, False)
        self._layout = QVBoxLayout(self._container)
        self._layout.setContentsMargins(0, 0, 0, 0)
        self._layout.setSpacing(8)
        self._items: list[_ToastItem] = []
        self._container.hide()
        self._seq = 0
        self._shut_down = False

    def _card_width(self) -> int:
        return max(1, min(370, self._host.width() - 36))

    def _resolve_timeout(self, norm_variant: str, timeout_ms: int | None) -> int:
        if timeout_ms is not None:
            return max(0, int(timeout_ms))
        if norm_variant == TOAST_PROGRESS:
            return 0
        base = _DEFAULT_TIMEOUTS_MS.get(norm_variant, self._default_timeout_ms)
        return max(base, self._default_timeout_ms) if norm_variant == TOAST_INFO else base

    def show_toast(
        self,
        message: str,
        variant: str = TOAST_INFO,
        *,
        title: str = "",
        description: str = "",
        toast_id: str = "",
        timeout_ms: int | None = None,
        progress: int | None = None,
        action_label: str = "",
        on_action: Callable[[], None] | None = None,
    ) -> str:
        """Show, coalesce by `toast_id`, or deduplicate a compact non-blocking toast."""
        if self._shut_down:
            return ""
        norm = normalize_toast_variant(variant)
        clean_title, clean_desc = _split_title_description(
            message,
            norm,
            title=title,
            description=description,
            redactor=self._redactor,
        )
        if not clean_title and not clean_desc:
            return ""

        resolved_timeout = self._resolve_timeout(norm, timeout_ms)
        if toast_id:
            existing = self._find_by_id(toast_id)
            if existing is not None:
                existing.update_content(
                    title=clean_title,
                    description=clean_desc,
                    variant=norm,
                    timeout_ms=resolved_timeout,
                    progress=progress,
                    action_label=action_label,
                    on_action=on_action,
                )
                self.reposition()
                return toast_id
        else:
            # Deduplicate identical active notifications.
            for item in self._active_items():
                if (
                    item.variant == norm
                    and item.title_text == clean_title
                    and item.desc_text == clean_desc
                ):
                    item.update_content(
                        title=clean_title,
                        description=clean_desc,
                        variant=norm,
                        timeout_ms=resolved_timeout,
                        progress=progress,
                        action_label=action_label or item._action_label_raw,
                        on_action=on_action or item._on_action,
                    )
                    self.reposition()
                    return item.toast_id

        active = self._active_items()
        while len(active) >= MAX_VISIBLE_TOASTS:
            # Prefer evicting non-progress items first so live progress stays visible.
            victim = next((x for x in active if x.variant != TOAST_PROGRESS), active[0])
            self._remove_immediately(victim, reposition=False)
            active = self._active_items()

        if not toast_id:
            self._seq += 1
            toast_id = f"toast-{self._seq}"

        item = _ToastItem(
            toast_id=toast_id,
            title=clean_title,
            description=clean_desc,
            variant=norm,
            timeout_ms=resolved_timeout,
            progress=progress,
            action_label=action_label,
            on_action=on_action,
            on_close=self._dismiss,
            on_expire=self._dismiss,
            parent=self._container,
        )
        self._items.append(item)
        self._layout.addWidget(item)
        theme.apply_to_widget(self._container)
        # Qt normally defers showing an inserted child of an already visible layout.
        # The stack must include this card on its first frame, not on the next event.
        item.show()
        self.reposition()
        self._container.show()
        item.start_enter_animation()
        return toast_id

    def update_toast(
        self,
        toast_id: str,
        message: str = "",
        variant: str | None = None,
        *,
        title: str = "",
        description: str = "",
        timeout_ms: int | None = None,
        progress: int | None = None,
        action_label: str = "",
        on_action: Callable[[], None] | None = None,
    ) -> str:
        """Update an active toast by `toast_id`, or create one if not currently visible."""
        existing = self._find_by_id(toast_id)
        next_variant = normalize_toast_variant(variant) if variant is not None else (
            existing.variant if existing is not None else TOAST_INFO
        )
        return self.show_toast(
            message or (existing.desc_text or existing.title_text if existing else ""),
            next_variant,
            title=title,
            description=description,
            toast_id=toast_id,
            timeout_ms=timeout_ms,
            progress=progress,
            action_label=action_label,
            on_action=on_action,
        )

    def dismiss_toast(self, toast_id: str) -> bool:
        """Dismiss an active toast matching `toast_id` if present."""
        item = self._find_by_id(toast_id)
        if item is None:
            return False
        self._dismiss(item)
        return True

    def active_toasts(self) -> list[_ToastItem]:
        """Return currently active (non-closing) toast widgets."""
        return self._active_items()

    def _active_items(self) -> list[_ToastItem]:
        return [item for item in self._items if not item.closing]

    def _find_by_id(self, toast_id: str) -> _ToastItem | None:
        if not toast_id:
            return None
        for item in self._items:
            if not item.closing and item.toast_id == toast_id:
                return item
        return None

    def _dismiss(self, item: _ToastItem) -> None:
        if item not in self._items:
            return
        if not theme.animations_enabled():
            self._remove_immediately(item)
            return
        item.start_exit_animation(self._finalize_remove)

    def _finalize_remove(self, item: _ToastItem) -> None:
        self._remove_immediately(item)

    def _remove_immediately(self, item: _ToastItem, *, reposition: bool = True) -> None:
        if item not in self._items:
            return
        self._items.remove(item)
        self._layout.removeWidget(item)
        item.cleanup()
        if not self._items:
            self._container.hide()
        elif reposition:
            self.reposition()

    def clear_all(self) -> None:
        for item in list(self._items):
            self._remove_immediately(item, reposition=False)

    def shutdown(self) -> None:
        """Stop all timers/animations and dispose every toast widget."""
        self._shut_down = True
        self.clear_all()
        self._container.hide()

    def apply_theme(self) -> None:
        theme.apply_to_widget(self._container)
        for item in self._items:
            item.apply_theme()
        self.reposition()

    def reposition(self) -> None:
        if not self._items:
            return
        card_w = self._card_width()
        count = len(self._items)
        gaps = self._layout.spacing() * (count - 1)
        bottom = 38 if self._host.height() >= 240 else 14
        budget = max(1, self._host.height() - bottom - 12 - gaps)
        for item in self._items:
            item.setFixedSize(card_w, item.measure_card(card_w, budget // count))
        height = sum(item.height() for item in self._items) + gaps
        x = max(12, self._host.width() - card_w - 18)
        y = max(12, self._host.height() - height - bottom)
        self._container.setGeometry(x, y, card_w, height)
        self._layout.activate()
        self._container.raise_()


def silent_popup_available() -> bool:
    """Return False in offscreen/minimal test backends where top-level OS popups are not needed."""
    return QApplication.platformName() not in ("offscreen", "minimal")


class SilentNotificationPopup(_ToastItem):
    """A single passive desktop window; reuse the card's sizing and hover rules."""

    dismissed = pyqtSignal()

    def __init__(
        self,
        title: str,
        message: str,
        *,
        variant: str = TOAST_INFO,
        timeout_ms: int = 4000,
        on_activate: Callable[[], None] | None = None,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(
            toast_id="desktop",
            title=_sanitize_text(title, max_len=84),
            description=_sanitize_text(message, max_len=240),
            variant=variant,
            timeout_ms=max(1000, timeout_ms),
            progress=None,
            action_label="",
            on_action=None,
            on_close=lambda _: self.dismiss(),
            on_expire=lambda _: self.dismiss(),
            parent=parent,
        )
        # Never let a new layout minimum pre-resize the native window at its old origin.
        self._row.setSizeConstraint(QLayout.SizeConstraint.SetNoConstraint)
        self.setWindowFlags(
            Qt.WindowType.Tool
            | Qt.WindowType.FramelessWindowHint
            | Qt.WindowType.WindowStaysOnTopHint
            | Qt.WindowType.WindowDoesNotAcceptFocus
        )
        self._on_activate = on_activate
        self._timer = self._auto_timer
        self._target_screen: QScreen | None = None
        theme.apply_to_widget(self)
        self.follow_screen(QGuiApplication.primaryScreen())
        app = QGuiApplication.instance()
        if isinstance(app, QGuiApplication):
            app.screenRemoved.connect(self._screen_removed)

    def _screen_removed(self, removed: QScreen) -> None:
        if self._target_screen is removed:
            self.follow_screen(QGuiApplication.primaryScreen())

    def update_notification(
        self, title: str, message: str, *, variant: str, timeout_ms: int, screen: QScreen | None = None,
    ) -> None:
        self.update_content(
            title=_sanitize_text(title, max_len=84),
            description=_sanitize_text(message, max_len=240),
            variant=variant,
            timeout_ms=max(1000, timeout_ms),
            progress=None,
            action_label="",
            on_action=None,
        )
        self.follow_screen(screen or self._target_screen or QGuiApplication.primaryScreen())

    def refresh_theme(self) -> None:
        theme.apply_to_widget(self)
        self.apply_theme()
        self._reposition_bottom_right()

    def follow_screen(self, screen: QScreen | None) -> None:
        if screen is None or self.closing:
            return
        if screen is not self._target_screen:
            if self._target_screen is not None:
                try:
                    self._target_screen.availableGeometryChanged.disconnect(self._reposition_bottom_right)
                except (RuntimeError, TypeError):
                    pass  # Monitor was removed.
            self._target_screen = screen
            screen.availableGeometryChanged.connect(self._reposition_bottom_right)
        self._reposition_bottom_right()

    def _reposition_bottom_right(self) -> None:
        if self._target_screen is not None and not self.closing:
            self._fit_area(self._target_screen.availableGeometry())

    def _fit_area(self, area: QRect) -> None:
        width = max(1, min(370, area.width() - 36))
        height = self.measure_card(width, area.height() - 36)
        self.setGeometry(
            area.x() + max(12, area.width() - width - 18),
            area.y() + max(12, area.height() - height - 18),
            width, height,
        )

    def mousePressEvent(self, event) -> None:  # noqa: N802, ANN001
        callback = self._on_activate
        self.dismiss()
        if callback is not None:
            callback()
        super().mousePressEvent(event)

    def dismiss(self) -> None:
        if self.closing:
            return
        self._on_activate = None
        self.cleanup()
        self.dismissed.emit()

    def closeEvent(self, event) -> None:  # noqa: N802, ANN001
        self.dismiss()
        super().closeEvent(event)
