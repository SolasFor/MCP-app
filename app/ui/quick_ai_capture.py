"""Quick AI Agent Prompt & Safe Opt-In Screen Region Capture with Explicit Consent (LH-03, LH-08).

Security & privacy guarantees:
- Zero hardcoded extension IDs: discovers capabilities and dispatches solely via the declarative
  ``workspace_agent_provider`` Service Provider contract.
- Screen capture occurs ONLY on explicit user click; zero background capture, zero clipboard mutation,
  zero disk persistence by default, and deterministic ``bytearray`` memory wipe on cancel/close/send.
- Protected/elevated/credential windows (``GetWindowDisplayAffinity != 0``, UIPI elevation,
  Windows Security / password managers / secret dialogs) are detected and blacked out in memory
  before preview or transmission.
- If the selected AI provider reports ``supports_images=False`` (``unavailable``), image submission
  is blocked fail-closed and never uploaded to any third-party endpoint.
"""
from __future__ import annotations

from collections.abc import Callable
import ctypes
from ctypes import wintypes
from dataclasses import dataclass
import sys
import threading
from typing import Any

from PyQt6.QtCore import QBuffer, QIODevice, QPoint, QRect, QRectF, Qt, QTimer, pyqtSignal
from PyQt6.QtGui import (
    QColor,
    QFont,
    QGuiApplication,
    QImage,
    QKeyEvent,
    QMouseEvent,
    QPainter,
    QPen,
    QPixmap,
)
from PyQt6.QtWidgets import (
    QComboBox,
    QFrame,
    QHBoxLayout,
    QLabel,
    QPlainTextEdit,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from app.ui.components.cards import ErrorBanner
from app.ui.components.modal_shell import ModalFooter, ModalHeaderBar, WrappedCheckBox, make_field_label
from app.ui.components.safe_combo import SafeComboBox
from app.ui.components.silent_dialog import SilentDialog
from app.ui.i18n import i18n, tr

MAX_CAPTURE_PNG_BYTES = 1_572_864
_SENSITIVE_WINDOW_TOKENS = (
    "windows security",
    "безопасность windows",
    "credential",
    "1password",
    "bitwarden",
    "keepass",
    "lastpass",
    "secret",
    "секрет",
    "token",
    "токен",
)


@dataclass
class CapturedScreenRegion:
    """Ephemeral in-memory PNG capture with deterministic zero-wipe."""

    png_buffer: bytearray
    width: int
    height: int
    masked_window_count: int = 0

    @property
    def size_bytes(self) -> int:
        return len(self.png_buffer)

    def wipe(self) -> None:
        """Overwrite PNG bytes with zeros in place and release memory."""
        for idx in range(len(self.png_buffer)):
            self.png_buffer[idx] = 0
        self.png_buffer.clear()


def _is_win32_window_protected(hwnd: int) -> bool:
    """Return True if ``hwnd`` sets DisplayAffinity, runs elevated (UIPI), or matches credential UI."""
    if sys.platform != "win32" or not hwnd:
        return False
    try:
        u32 = ctypes.windll.user32
        k32 = ctypes.windll.kernel32
        adv = ctypes.windll.advapi32
        h = wintypes.HWND(hwnd)

        # 1. GetWindowDisplayAffinity (WDA_MONITOR=1, WDA_EXCLUDEFROMCAPTURE=0x11)
        affinity = wintypes.DWORD(0)
        if hasattr(u32, "GetWindowDisplayAffinity"):
            if u32.GetWindowDisplayAffinity(h, ctypes.byref(affinity)) and affinity.value != 0:
                return True

        # 2. Title / class check for credential & secret dialogs
        cls_buf = ctypes.create_unicode_buffer(128)
        u32.GetClassNameW(h, cls_buf, 128)
        cls_low = (cls_buf.value or "").lower()
        if "credential" in cls_low or "consent" in cls_low:
            return True

        t_len = int(u32.GetWindowTextLengthW(h) or 0)
        if t_len > 0:
            t_buf = ctypes.create_unicode_buffer(min(256, t_len + 2))
            u32.GetWindowTextW(h, t_buf, len(t_buf))
            title_low = (t_buf.value or "").lower()
            if any(tok in title_low for tok in _SENSITIVE_WINDOW_TOKENS):
                return True

        # 3. UIPI elevation check (if current process is non-elevated and target is elevated / PPL)
        pid = wintypes.DWORD(0)
        u32.GetWindowThreadProcessId(h, ctypes.byref(pid))
        if pid.value:
            proc = k32.OpenProcess(0x1000, False, pid.value)
            if not proc:
                return True
            try:
                tok = wintypes.HANDLE()
                if not adv.OpenProcessToken(proc, 0x0008, ctypes.byref(tok)):
                    return True
                try:
                    elev = wintypes.DWORD(0)
                    ret = wintypes.DWORD(0)
                    if adv.GetTokenInformation(tok, 20, ctypes.byref(elev), ctypes.sizeof(elev), ctypes.byref(ret)):
                        if bool(elev.value):
                            # Check own elevation
                            own_tok = wintypes.HANDLE()
                            own_elev = wintypes.DWORD(0)
                            if adv.OpenProcessToken(k32.GetCurrentProcess(), 0x0008, ctypes.byref(own_tok)):
                                try:
                                    adv.GetTokenInformation(
                                        own_tok, 20, ctypes.byref(own_elev), ctypes.sizeof(own_elev), ctypes.byref(ret)
                                    )
                                finally:
                                    k32.CloseHandle(own_tok)
                            if not bool(own_elev.value):
                                return True
                finally:
                    k32.CloseHandle(tok)
            finally:
                k32.CloseHandle(proc)
    except Exception:  # noqa: BLE001
        return False
    return False


def detect_protected_window_rects(*, extra_protected_hwnds: set[int] | None = None) -> list[QRect]:
    """Enumerate visible Win32 windows that must be masked out of screen captures."""
    out: list[QRect] = []
    if sys.platform != "win32":
        return out
    extra = {int(h) & 0xFFFFFFFFFFFFFFFF for h in (extra_protected_hwnds or set())}
    try:
        u32 = ctypes.windll.user32
        cb_type = getattr(ctypes, "WINFUNCTYPE", ctypes.CFUNCTYPE)(
            wintypes.BOOL, wintypes.HWND, wintypes.LPARAM
        )

        def _enum_cb(hwnd: int, _lp: int) -> bool:
            norm = int(hwnd or 0) & 0xFFFFFFFFFFFFFFFF
            if not norm:
                return True
            h = wintypes.HWND(norm)
            if not u32.IsWindowVisible(h) or u32.IsIconic(h):
                return True
            if norm in extra or _is_win32_window_protected(norm):
                r = wintypes.RECT()
                if u32.GetWindowRect(h, ctypes.byref(r)):
                    w = int(r.right - r.left)
                    ht = int(r.bottom - r.top)
                    if w > 4 and ht > 4:
                        out.append(QRect(int(r.left), int(r.top), w, ht))
            return True

        u32.EnumWindows(cb_type(_enum_cb), 0)
    except Exception:  # noqa: BLE001
        pass
    return out


def capture_safe_screen_region(
    logical_rect: QRect,
    *,
    protected_rects: list[QRect] | None = None,
    source_image_override: QImage | None = None,
) -> CapturedScreenRegion:
    """Capture ``logical_rect`` into memory, masking protected windows without touching disk or clipboard."""
    norm = logical_rect.normalized()
    if norm.width() < 8 or norm.height() < 8:
        raise ValueError("Selected screen region is too small")

    if source_image_override is not None:
        canvas = source_image_override.copy(norm) if source_image_override.rect().contains(norm) else source_image_override.copy()
    else:
        canvas = QImage(norm.size(), QImage.Format.Format_ARGB32_Premultiplied)
        canvas.fill(QColor("#08090F"))
        painter = QPainter(canvas)
        for scr in QGuiApplication.screens():
            s_geo = scr.geometry()
            inter = norm.intersected(s_geo)
            if inter.isEmpty():
                continue
            pix = scr.grabWindow(
                0,
                inter.x() - s_geo.x(),
                inter.y() - s_geo.y(),
                inter.width(),
                inter.height(),
            )
            painter.drawPixmap(inter.x() - norm.x(), inter.y() - norm.y(), pix)
        painter.end()

    p_rects = protected_rects if protected_rects is not None else detect_protected_window_rects()
    masked_count = 0
    if p_rects:
        mp = QPainter(canvas)
        font = QFont("Segoe UI", 9)
        font.setWeight(QFont.Weight.DemiBold)
        mp.setFont(font)
        for pr in p_rects:
            hit = norm.intersected(pr)
            if hit.isEmpty():
                continue
            masked_count += 1
            local_r = QRectF(
                float(hit.x() - norm.x()),
                float(hit.y() - norm.y()),
                float(hit.width()),
                float(hit.height()),
            )
            mp.fillRect(local_r, QColor("#08090F"))
            mp.setPen(QPen(QColor("#FF526E"), 1.0))
            mp.drawRect(local_r.adjusted(0.5, 0.5, -0.5, -0.5))
            if local_r.width() >= 90 and local_r.height() >= 24:
                mp.drawText(local_r, int(Qt.AlignmentFlag.AlignCenter), "PROTECTED")
        mp.end()

    # Scale down cleanly if capture exceeds bounded dimension / byte budget
    out_img = canvas
    if out_img.width() > 1440:
        out_img = out_img.scaledToWidth(1440, Qt.TransformationMode.SmoothTransformation)

    qbuf = QBuffer()
    qbuf.open(QIODevice.OpenModeFlag.WriteOnly)
    out_img.save(qbuf, "PNG")
    raw_bytes = bytes(qbuf.data())
    qbuf.close()

    if len(raw_bytes) > MAX_CAPTURE_PNG_BYTES:
        smaller = out_img.scaledToWidth(max(480, out_img.width() * 2 // 3), Qt.TransformationMode.SmoothTransformation)
        qbuf2 = QBuffer()
        qbuf2.open(QIODevice.OpenModeFlag.WriteOnly)
        smaller.save(qbuf2, "PNG")
        raw_bytes = bytes(qbuf2.data())
        qbuf2.close()
        out_img = smaller

    return CapturedScreenRegion(
        png_buffer=bytearray(raw_bytes),
        width=out_img.width(),
        height=out_img.height(),
        masked_window_count=masked_count,
    )


class ScreenRegionSelectorOverlay(QWidget):
    """Interactive rubber-band virtual-desktop region selector (explicit user action only)."""

    region_selected = pyqtSignal(QRect)
    selection_cancelled = pyqtSignal()

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(None)
        self._parent_ref = parent
        self.setWindowFlags(
            Qt.WindowType.FramelessWindowHint
            | Qt.WindowType.WindowStaysOnTopHint
            | Qt.WindowType.Tool
        )
        self.setAttribute(Qt.WidgetAttribute.WA_TranslucentBackground, True)
        self.setCursor(Qt.CursorShape.CrossCursor)
        self._origin: QPoint | None = None
        self._current: QPoint | None = None

        v_rect = QRect()
        for scr in QGuiApplication.screens():
            v_rect = v_rect.united(scr.geometry()) if not v_rect.isNull() else QRect(scr.geometry())
        if v_rect.isNull():
            v_rect = QRect(0, 0, 1280, 720)
        self.setGeometry(v_rect)

    def _selected_global_rect(self) -> QRect:
        if self._origin is None or self._current is None:
            return QRect()
        local_r = QRect(self._origin, self._current).normalized()
        return local_r.translated(self.geometry().topLeft())

    def mousePressEvent(self, event: QMouseEvent | None) -> None:  # noqa: N802
        if event is None:
            return
        if event.button() == Qt.MouseButton.RightButton:
            self.close()
            self.selection_cancelled.emit()
            return
        if event.button() == Qt.MouseButton.LeftButton:
            self._origin = event.position().toPoint()
            self._current = self._origin
            self.update()

    def mouseMoveEvent(self, event: QMouseEvent | None) -> None:  # noqa: N802
        if event is not None and self._origin is not None:
            self._current = event.position().toPoint()
            self.update()

    def mouseReleaseEvent(self, event: QMouseEvent | None) -> None:  # noqa: N802
        if event is not None and event.button() == Qt.MouseButton.LeftButton and self._origin is not None:
            self._current = event.position().toPoint()
            g_rect = self._selected_global_rect()
            self.close()
            if g_rect.width() >= 12 and g_rect.height() >= 12:
                self.region_selected.emit(g_rect)
            else:
                self.selection_cancelled.emit()

    def keyPressEvent(self, event: QKeyEvent | None) -> None:  # noqa: N802
        if event is not None and event.key() == Qt.Key.Key_Escape:
            self.close()
            self.selection_cancelled.emit()
            return
        super().keyPressEvent(event)

    def paintEvent(self, _event: Any) -> None:  # noqa: N802
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        painter.fillRect(self.rect(), QColor(8, 9, 15, 115))

        banner = QRectF(float(self.width() // 2 - 260), 28.0, 520.0, 32.0)
        painter.setPen(QPen(QColor("#45DFFF"), 1.0))
        painter.setBrush(QColor("#08090F"))
        painter.drawRoundedRect(banner, 8.0, 8.0)
        painter.setPen(QColor("#F1F3FA"))
        painter.drawText(banner, int(Qt.AlignmentFlag.AlignCenter), tr("quick_ai.capture_banner"))

        if self._origin is not None and self._current is not None:
            sel = QRectF(QRect(self._origin, self._current).normalized())
            painter.setCompositionMode(QPainter.CompositionMode.CompositionMode_Clear)
            painter.fillRect(sel, Qt.GlobalColor.transparent)
            painter.setCompositionMode(QPainter.CompositionMode.CompositionMode_SourceOver)
            painter.setPen(QPen(QColor("#45DFFF"), 1.6))
            painter.setBrush(Qt.BrushStyle.NoBrush)
            painter.drawRect(sel)
        painter.end()


class QuickAiPromptDialog(SilentDialog):
    """Non-blocking Quick AI Prompt & Explicit-Consent Screen Region dialog (LH-03, LH-08)."""

    prompt_submitted = pyqtSignal(dict)
    _dispatch_done = pyqtSignal(bool, object)

    def __init__(
        self,
        *,
        capabilities: dict[str, Any],
        sessions: list[dict[str, Any]],
        provider_caller: Callable[[str, dict[str, Any]], dict[str, Any]],
        unapproved_candidate: tuple[str, str] | None = None,
        candidate_approver: Callable[[str], dict[str, Any]] | None = None,
        initial_capture: CapturedScreenRegion | None = None,
        start_with_capture: bool = False,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self._caps = dict(capabilities or {})
        self._sessions = list(sessions or [])
        self._provider_caller = provider_caller
        self._unapproved_candidate = unapproved_candidate
        self._candidate_approver = candidate_approver
        self._capture: CapturedScreenRegion | None = initial_capture
        self._preview_recipient: tuple[str, str] | None = None
        self._selector: ScreenRegionSelectorOverlay | None = None
        self._sending = False

        self.setWindowTitle(tr("quick_ai.title"))
        self.setMinimumSize(540, 460)
        self.resize(580, 520)

        root = QVBoxLayout(self)
        root.setContentsMargins(20, 16, 20, 16)
        root.setSpacing(8)

        root.addWidget(
            ModalHeaderBar(
                icon_name="bot",
                title=tr("quick_ai.title"),
                subtitle=tr("quick_ai.subtitle"),
                parent=self,
            )
        )

        self.error_banner = ErrorBanner("")
        self.error_banner.hide()
        root.addWidget(self.error_banner)

        form = QVBoxLayout()
        form.setSpacing(8)

        if self._unapproved_candidate is not None and not self._caps.get("available"):
            ext_id, ext_title = self._unapproved_candidate
            cand_row = QHBoxLayout()
            cand_lbl = QLabel(f"{tr('island.hub.agents_no_provider')} ({ext_title})", self)
            cand_lbl.setObjectName("ServiceDetail")
            cand_lbl.setWordWrap(True)
            cand_btn = QPushButton(ext_title, self)
            cand_btn.setObjectName("Secondary")
            cand_btn.clicked.connect(lambda _c=False, eid=ext_id: self._approve_candidate(eid))
            cand_row.addWidget(cand_lbl, 1)
            cand_row.addWidget(cand_btn, 0)
            form.addLayout(cand_row)

        grid_top = QHBoxLayout()
        grid_top.setSpacing(8)

        col_agent = QVBoxLayout()
        col_agent.addWidget(make_field_label(tr("quick_ai.agent_label")))
        self.agent_combo = SafeComboBox(self)
        self.agent_combo.setSizeAdjustPolicy(QComboBox.SizeAdjustPolicy.AdjustToMinimumContentsLengthWithIcon)
        self.agent_combo.currentIndexChanged.connect(lambda _i: self._sync_dependent_Selectors())
        col_agent.addWidget(self.agent_combo)
        grid_top.addLayout(col_agent, 1)

        col_model = QVBoxLayout()
        col_model.addWidget(make_field_label(tr("quick_ai.model_label")))
        self.model_combo = SafeComboBox(self)
        self.model_combo.setSizeAdjustPolicy(QComboBox.SizeAdjustPolicy.AdjustToMinimumContentsLengthWithIcon)
        col_model.addWidget(self.model_combo)
        grid_top.addLayout(col_model, 1)
        form.addLayout(grid_top)

        grid_mid = QHBoxLayout()
        grid_mid.setSpacing(8)

        col_ws = QVBoxLayout()
        col_ws.addWidget(make_field_label(tr("quick_ai.workspace_label")))
        self.ws_combo = SafeComboBox(self)
        self.ws_combo.setSizeAdjustPolicy(QComboBox.SizeAdjustPolicy.AdjustToMinimumContentsLengthWithIcon)
        col_ws.addWidget(self.ws_combo)
        grid_mid.addLayout(col_ws, 1)

        col_mode = QVBoxLayout()
        col_mode.addWidget(make_field_label(tr("quick_ai.mode_label")))
        self.mode_combo = SafeComboBox(self)
        col_mode.addWidget(self.mode_combo)
        grid_mid.addLayout(col_mode, 1)
        form.addLayout(grid_mid)

        form.addWidget(make_field_label(tr("quick_ai.prompt_label")))
        self.prompt_edit = QPlainTextEdit(self)
        self.prompt_edit.setPlaceholderText(tr("quick_ai.prompt_placeholder"))
        self.prompt_edit.setMinimumHeight(96)
        form.addWidget(self.prompt_edit, 1)

        cap_bar = QHBoxLayout()
        self.capture_btn = QPushButton(tr("quick_ai.capture_btn"), self)
        self.capture_btn.setObjectName("Secondary")
        self.capture_btn.clicked.connect(self.start_interactive_region_capture)
        cap_bar.addWidget(self.capture_btn)

        self.clear_capture_btn = QPushButton(tr("quick_ai.clear_capture_btn"), self)
        self.clear_capture_btn.setObjectName("Ghost")
        self.clear_capture_btn.clicked.connect(self.clear_capture)
        cap_bar.addWidget(self.clear_capture_btn)
        cap_bar.addStretch(1)
        form.addLayout(cap_bar)

        self.preview_box = QFrame(self)
        self.preview_box.setObjectName("Card")
        p_lay = QVBoxLayout(self.preview_box)
        p_lay.setContentsMargins(10, 8, 10, 8)
        p_lay.setSpacing(6)
        self.preview_img_lbl = QLabel(self.preview_box)
        self.preview_img_lbl.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.preview_meta_lbl = QLabel(self.preview_box)
        self.preview_meta_lbl.setObjectName("Hint")
        self.preview_meta_lbl.setWordWrap(True)
        self.consent_chk = WrappedCheckBox(parent=self.preview_box)
        self.image_unavail_lbl = QLabel(tr("quick_ai.image_unsupported"), self.preview_box)
        self.image_unavail_lbl.setWordWrap(True)
        self.image_unavail_lbl.setObjectName("ModalStatusWarn")
        p_lay.addWidget(self.preview_img_lbl)
        p_lay.addWidget(self.preview_meta_lbl)
        p_lay.addWidget(self.consent_chk)
        p_lay.addWidget(self.image_unavail_lbl)
        form.addWidget(self.preview_box)
        self.form_scroll = self.scroll_body(form)
        root.addWidget(self.form_scroll, 1)

        self.footer = ModalFooter(primary_text=tr("quick_ai.send_btn"), parent=self)
        self.footer.cancel_btn.clicked.connect(self.reject)
        self.footer.primary_btn.clicked.connect(self._on_submit)
        root.addWidget(self.footer)

        self._dispatch_done.connect(self._on_dispatch_finished)
        self._populate_selectors()
        self._refresh_capture_preview()

        if start_with_capture:
            self.start_interactive_region_capture()

    def _approve_candidate(self, ext_id: str) -> None:
        if self._candidate_approver is None:
            return
        try:
            new_caps = self._candidate_approver(ext_id)
            if isinstance(new_caps, dict):
                self._caps = new_caps
                self._populate_selectors()
        except Exception as exc:  # noqa: BLE001
            self._show_error(str(exc))

    def _populate_selectors(self) -> None:
        self.agent_combo.blockSignals(True)
        self.agent_combo.clear()
        for sess in self._sessions:
            sid = str(sess.get("session_id") or "")
            if sid and str(sess.get("state") or "") == "ready":
                self.agent_combo.addItem(
                    f"↪ {sess.get('agent', 'agent')} · {sess.get('title') or sid[:8]}",
                    {"kind": "session", "session": sess},
                )
        for raw_ag in list(self._caps.get("agents") or []):
            if isinstance(raw_ag, str) and raw_ag.strip():
                ag: dict[str, Any] = {"id": raw_ag.strip(), "name": raw_ag.strip(), "readiness": "installed"}
            elif isinstance(raw_ag, dict):
                ag = raw_ag
            else:
                continue
            aid = str(ag.get("id") or "")
            r_st = str(ag.get("readiness") or "unavailable")
            r_lbl = tr(f"island.agent_state.{r_st}")
            self.agent_combo.addItem(f"{ag.get('name', aid)} [{r_lbl}]", {"kind": "agent", "agent": ag})
        self.agent_combo.blockSignals(False)

        self.ws_combo.clear()
        self.ws_combo.addItem(tr("quick_ai.workspace_none"), {"id": "", "path": ""})
        for ws in list(self._caps.get("workspaces") or []):
            if isinstance(ws, dict) and ws.get("id"):
                self.ws_combo.addItem(f"{ws['id']} ({ws.get('mode_ceiling', 'plan_only')})", ws)

        self._sync_dependent_Selectors()
        self.footer.primary_btn.setEnabled(bool(self._caps.get("available")) and self.agent_combo.count() > 0)

    def _selected_target(self) -> dict[str, Any]:
        raw = self.agent_combo.currentData()
        return raw if isinstance(raw, dict) else {}

    def _selected_supports_images(self) -> bool:
        if not bool(self._caps.get("supports_image_attachments", False)):
            return False
        target = self._selected_target()
        if target.get("kind") == "agent":
            return bool((target.get("agent") or {}).get("supports_images", False))
        return False

    def _selected_agent_label(self) -> str:
        target = self._selected_target()
        if target.get("kind") == "session":
            s = target.get("session") or {}
            return str(s.get("agent") or "session")
        if target.get("kind") == "agent":
            a = target.get("agent") or {}
            return str(a.get("name") or a.get("id") or "AI")
        return "AI"

    def _sync_dependent_Selectors(self) -> None:
        target = self._selected_target()
        self.model_combo.clear()
        self.mode_combo.clear()
        if target.get("kind") == "session":
            s = target.get("session") or {}
            mdl = str(s.get("model") or "session-default")
            self.model_combo.addItem(mdl, mdl)
            self.model_combo.setEnabled(False)
            em = str(s.get("execution_mode") or "plan_only")
            self.mode_combo.addItem(em, em)
            self.mode_combo.setEnabled(False)
            self.ws_combo.setEnabled(False)
        else:
            ag = target.get("agent") or {}
            models = list(ag.get("models") or [])
            if not models:
                self.model_combo.addItem("default", "")
            else:
                for m in models:
                    self.model_combo.addItem(str(m), str(m))
                def_m = str(ag.get("default_model") or "")
                idx = self.model_combo.findData(def_m)
                if idx >= 0:
                    self.model_combo.setCurrentIndex(idx)
            self.model_combo.setEnabled(len(models) > 1)
            modes = list(ag.get("supported_modes") or self._caps.get("allowed_modes") or ["plan_only"])
            for em in modes:
                self.mode_combo.addItem(str(em), str(em))
            def_em = str(self._caps.get("default_mode") or "plan_only")
            e_idx = self.mode_combo.findData(def_em)
            if e_idx >= 0:
                self.mode_combo.setCurrentIndex(e_idx)
            self.mode_combo.setEnabled(len(modes) > 1)
            self.ws_combo.setEnabled(bool(ag.get("requires_workspace", True)))
            if bool(ag.get("requires_workspace", True)) and self.ws_combo.currentIndex() == 0 and self.ws_combo.count() > 1:
                self.ws_combo.setCurrentIndex(1)
        self._refresh_capture_preview()

    def start_interactive_region_capture(self) -> None:
        self.hide()
        QGuiApplication.processEvents()
        self._selector = ScreenRegionSelectorOverlay(self)
        self._selector.region_selected.connect(self._on_region_selected)
        self._selector.selection_cancelled.connect(self._on_region_cancelled)
        self._selector.show()
        self._selector.raise_()
        self._selector.activateWindow()

    def _on_region_cancelled(self) -> None:
        self._selector = None
        self.show()
        self.raise_()
        self.activateWindow()

    def _on_region_selected(self, rect: QRect) -> None:
        self._selector = None
        self.clear_capture()
        try:
            self._capture = capture_safe_screen_region(rect)
        except Exception as exc:  # noqa: BLE001
            self._show_error(str(exc))
        self._refresh_capture_preview()
        self.show()
        self.raise_()
        self.activateWindow()

    def attach_capture_for_review(self, capture: CapturedScreenRegion) -> None:
        self.clear_capture()
        self._capture = capture
        self.consent_chk.setChecked(False)
        self._refresh_capture_preview()

    def clear_capture(self) -> None:
        if self._capture is not None:
            self._capture.wipe()
            self._capture = None
        self.consent_chk.setChecked(False)
        self._refresh_capture_preview()

    def _capture_recipient(self) -> tuple[str, str]:
        target = self._selected_target()
        if target.get("kind") == "session":
            return "session", str((target.get("session") or {}).get("session_id") or "")
        agent = target.get("agent") or {}
        return "agent", str(agent.get("id") or agent.get("name") or "auto")

    def _reveal_preview(self) -> None:
        if self.preview_box.isVisible():
            # At large text sizes the preview can exceed the viewport. Keep consent visible.
            bar = self.form_scroll.verticalScrollBar()
            bar.setValue(bar.maximum())

    def _refresh_capture_preview(self) -> None:
        has_cap = self._capture is not None and self._capture.size_bytes > 0
        self.clear_capture_btn.setVisible(has_cap)
        self.preview_box.setVisible(has_cap)
        if not has_cap or self._capture is None:
            self.preview_img_lbl.clear()
            self._preview_recipient = None
            return

        recipient = self._capture_recipient()
        if self._preview_recipient != recipient:
            self.consent_chk.setChecked(False)
            self._preview_recipient = recipient
            QTimer.singleShot(0, self._reveal_preview)

        pix = QPixmap()
        pix.loadFromData(bytes(self._capture.png_buffer), "PNG")
        if not pix.isNull():
            self.preview_img_lbl.setPixmap(
                pix.scaled(420, 140, Qt.AspectRatioMode.KeepAspectRatio, Qt.TransformationMode.SmoothTransformation)
            )
        kb = max(1, self._capture.size_bytes // 1024)
        meta = f"{self._capture.width}×{self._capture.height} px · {kb} KB (RAM only)"
        if self._capture.masked_window_count > 0:
            meta += " · " + tr("quick_ai.protected_masked", count=self._capture.masked_window_count)
        self.preview_meta_lbl.setText(meta)
        self.consent_chk.setText(tr("quick_ai.consent_chk", agent=self._selected_agent_label()))
        img_ok = self._selected_supports_images()
        if not img_ok:
            self.consent_chk.setChecked(False)
        self.consent_chk.setVisible(img_ok)
        self.image_unavail_lbl.setVisible(not img_ok)

    def _show_error(self, msg: str) -> None:
        self.error_banner.message_label.setText(msg)
        self.error_banner.setVisible(bool(msg))

    def _on_submit(self) -> None:
        if self._sending:
            return
        self._show_error("")
        prompt = self.prompt_edit.toPlainText().strip()
        if not prompt:
            self._show_error(tr("quick_ai.err_empty_prompt"))
            return

        payload: dict[str, Any] = {
            "prompt": prompt,
            "locale": i18n.language,
        }
        if self._capture is not None and self._capture.size_bytes > 0:
            if self._preview_recipient != self._capture_recipient():
                self._refresh_capture_preview()
            if not self._selected_supports_images():
                self._show_error(tr("quick_ai.image_unsupported"))
                QTimer.singleShot(0, self._reveal_preview)
                return
            if not self.consent_chk.isChecked():
                self._show_error(tr("quick_ai.err_no_consent"))
                self.consent_chk.setFocus()
                QTimer.singleShot(0, self._reveal_preview)
                return
            import base64

            payload["image_attachment"] = {
                "mime_type": "image/png",
                "width": self._capture.width,
                "height": self._capture.height,
                "data_b64": base64.b64encode(bytes(self._capture.png_buffer)).decode("ascii"),
                "owner_confirmed": True,
            }

        target = self._selected_target()
        if target.get("kind") == "session":
            s = target.get("session") or {}
            payload["session_id"] = str(s.get("session_id") or "")
        else:
            ag = target.get("agent") or {}
            ws = self.ws_combo.currentData() if isinstance(self.ws_combo.currentData(), dict) else {}
            payload["agent"] = str(ag.get("id") or "auto")
            payload["model"] = str(self.model_combo.currentData() or "")
            payload["workspace_id"] = str(ws.get("id") or "")
            payload["root_path"] = str(ws.get("path") or "")
            payload["execution_mode"] = str(self.mode_combo.currentData() or "plan_only")

        self._sending = True
        self.footer.primary_btn.setEnabled(False)

        def _worker() -> None:
            try:
                res = self._provider_caller("send_prompt", payload)
                self._dispatch_done.emit(True, res)
            except Exception as exc:  # noqa: BLE001
                self._dispatch_done.emit(False, str(exc) or type(exc).__name__)

        threading.Thread(target=_worker, name="mcp-quick-ai-submit", daemon=True).start()

    def _on_dispatch_finished(self, ok: bool, data: object) -> None:
        self._sending = False
        self.footer.primary_btn.setEnabled(True)
        if not ok:
            self._show_error(str(data))
            return
        self.clear_capture()
        res_dict = dict(data) if isinstance(data, dict) else {}
        self.prompt_submitted.emit(res_dict)
        self.accept()

    def reject(self) -> None:
        self.clear_capture()
        super().reject()

    def closeEvent(self, event: Any) -> None:  # noqa: N802
        self.clear_capture()
        super().closeEvent(event)
